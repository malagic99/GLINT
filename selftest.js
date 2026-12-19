(function () {
  'use strict';
  var log = document.getElementById('log');
  var button = document.getElementById('run');

  function line(state, text) {
    var row = document.createElement('div');
    row.className = 'row';
    var mark = document.createElement('span');
    mark.className = state;
    mark.textContent = state === 'ok' ? 'PASS' : state === 'bad' ? 'FAIL' : '····';
    var label = document.createElement('span');
    label.textContent = text;
    row.appendChild(mark);
    row.appendChild(label);
    log.appendChild(row);
    return row;
  }

  var failures = 0;
  function check(condition, text) {
    if (!condition) failures++;
    line(condition ? 'ok' : 'bad', text);
  }

  var hex = function (bytes) {
    return Array.from(bytes).map(function (b) { return b.toString(16).padStart(2, '0'); }).join('');
  };

  button.addEventListener('click', function () {
    button.disabled = true;
    log.innerHTML = '';
    failures = 0;
    run().catch(function (error) {
      line('bad', 'Stopped: ' + error.message);
      failures++;
    }).then(function () {
      line('info', failures ? failures + ' problem(s) — do not trust real data to this yet.'
                            : 'Everything passed. Recovery works without the key.');
      button.disabled = false;
    });
  });

  function run() {
    var passphrase = 'dry-run-' + Math.random().toString(36).slice(2);
    var message = 'GLINT dry run ' + new Date().toISOString();
    var payload = new TextEncoder().encode(message);
    var credential, sealed, shares;

    check(GLINTToken.isAvailable(), 'WebAuthn available in a secure context');

    line('info', 'Touch your key to enrol…');
    return GLINTToken.register({ userName: 'glint-dry-run' })
      .then(function (result) {
        credential = result;
        check(result.prfEnabled, 'Key supports the PRF extension (hmac-secret)');
        check(result.credentialId.length > 0, 'Credential id received (' + result.credentialId.length + ' bytes)');

        line('info', 'Touch your key to seal…');
        return GLINTBox.seal(payload, {
          passphrase: passphrase,
          credentialId: credential.credentialId,
          tokenSecret: function (slotSalt) {
            return GLINTToken.prfSalt(slotSalt).then(function (salt) {
              return GLINTToken.evaluate(credential.credentialId, salt);
            });
          },
          profile: 'fast'
        });
      })
      .then(function (result) {
        sealed = result;
        var info = GLINTBox.inspect(sealed.file);
        check(info.needsToken, 'Sealed file records that a security key is required');
        check(hex(info.credentialId) === hex(credential.credentialId), 'File points at the right credential');
        check(info.hasRecoverySlot, 'Recovery slot present');

        line('info', 'Touch your key to open…');
        return GLINTBox.open(sealed.file, {
          passphrase: passphrase,
          tokenSecret: function (slotSalt) {
            return GLINTToken.prfSalt(slotSalt).then(function (salt) {
              return GLINTToken.evaluate(credential.credentialId, salt);
            });
          }
        });
      })
      .then(function (opened) {
        check(new TextDecoder().decode(opened) === message, 'Opened with passphrase + key');

        // The passphrase alone must not be enough.
        return GLINTBox.open(sealed.file, { passphrase: passphrase })
          .then(function () { return false; }, function () { return true; });
      })
      .then(function (rejected) {
        check(rejected, 'Passphrase alone is refused (the key truly binds it)');

        shares = GLINTShamir.split(sealed.recoveryKey, 2, 3);
        check(shares.length === 3, 'Recovery key split into 3 shares, any 2 needed');

        var pairs = [[0, 1], [0, 2], [1, 2]];
        return pairs.reduce(function (chain, pair) {
          return chain.then(function () {
            var key = GLINTShamir.combine([shares[pair[0]], shares[pair[1]]]);
            return GLINTBox.open(sealed.file, { recoveryKey: key }).then(function (out) {
              check(new TextDecoder().decode(out) === message,
                'Recovered with shares ' + (pair[0] + 1) + '+' + (pair[1] + 1) + ' — no key, no passphrase');
            });
          });
        }, Promise.resolve());
      })
      .then(function () {
        // One share must be useless.
        return GLINTBox.open(sealed.file, { recoveryKey: shares[0].subarray(1) })
          .then(function () { return false; }, function () { return true; });
      })
      .then(function (rejected) {
        check(rejected, 'A single share opens nothing');
      });
  }
})();
