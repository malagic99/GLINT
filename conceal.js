(function () {
  'use strict';
  var $ = function (id) { return document.getElementById(id); };
  var state = { photo: null, payloadFile: null, output: null, reveal: null, revealedFile: null };

  var ENVELOPE = 0x47463101;

  function wrap(name, bytes) {
    var n = new TextEncoder().encode(name || '');
    var out = new Uint8Array(6 + n.length + bytes.length);
    var v = new DataView(out.buffer);
    v.setUint32(0, ENVELOPE); v.setUint16(4, n.length);
    out.set(n, 6); out.set(bytes, 6 + n.length);
    return out;
  }

  function unwrap(bytes) {
    if (bytes.length < 6) return { name: null, bytes: bytes };
    var v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    if (v.getUint32(0) !== ENVELOPE) return { name: null, bytes: bytes };
    var len = v.getUint16(4);
    return {
      name: new TextDecoder().decode(bytes.subarray(6, 6 + len)) || null,
      bytes: bytes.slice(6 + len)
    };
  }

  function status(el, text, kind) {
    el.textContent = text;
    el.className = 'status' + (kind ? ' ' + kind : '');
  }

  function loadPixels(file) {
    return new Promise(function (resolve, reject) {
      var url = URL.createObjectURL(file);
      var img = new Image();
      img.onload = function () {
        var c = document.createElement('canvas');
        c.width = img.naturalWidth; c.height = img.naturalHeight;
        var ctx = c.getContext('2d');
        ctx.drawImage(img, 0, 0);
        URL.revokeObjectURL(url);
        resolve(ctx.getImageData(0, 0, c.width, c.height));
      };
      img.onerror = function () { URL.revokeObjectURL(url); reject(new Error('Could not read that image.')); };
      img.src = url;
    });
  }

  function draw(canvas, imageData) {
    canvas.width = imageData.width; canvas.height = imageData.height;
    canvas.getContext('2d').putImageData(imageData, 0, 0);
  }

  function readBytes(file) {
    return new Promise(function (resolve, reject) {
      var r = new FileReader();
      r.onload = function () { resolve(new Uint8Array(r.result)); };
      r.onerror = function () { reject(new Error('Could not read that file.')); };
      r.readAsArrayBuffer(file);
    });
  }

  function download(bytes, name, type) {
    var url = URL.createObjectURL(new Blob([bytes], { type: type || 'application/octet-stream' }));
    var a = document.createElement('a');
    a.href = url; a.download = name;
    document.body.appendChild(a); a.click(); document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  /* ------------------------------------------------------------- staging */

  function stagePhoto(file) {
    loadPixels(file).then(function (data) {
      state.photo = data;
      var room = GLINT.capacity(data.width, data.height, 64);
      $('photo-drop').textContent = file.name;
      $('photo-drop').classList.add('loaded');
      $('photo-facts').hidden = false;
      $('photo-facts').textContent = data.width + '×' + data.height +
        ' · room for about ' + (room > 1024 ? (room / 1024).toFixed(1) + ' KB' : room + ' bytes') +
        ' of hidden data';
      status($('hide-status'), '');
    }).catch(function (e) { status($('hide-status'), e.message, 'bad'); });
  }

  function stagePayload(file) {
    readBytes(file).then(function (bytes) {
      state.payloadFile = { name: file.name, bytes: bytes };
      $('file-drop').textContent = file.name + ' · ' + bytes.length + ' bytes will be hidden';
      $('file-drop').classList.add('loaded');
    }).catch(function (e) { status($('hide-status'), e.message, 'bad'); });
  }

  function stageReveal(file) {
    loadPixels(file).then(function (data) {
      state.reveal = data;
      $('reveal-drop').textContent = file.name + ' · ' + data.width + '×' + data.height;
      $('reveal-drop').classList.add('loaded');
      status($('reveal-status'), '');
    }).catch(function (e) { status($('reveal-status'), e.message, 'bad'); });
  }

  $('photo').addEventListener('change', function (e) { if (e.target.files[0]) stagePhoto(e.target.files[0]); });
  $('payload-file').addEventListener('change', function (e) { if (e.target.files[0]) stagePayload(e.target.files[0]); });
  $('reveal-file').addEventListener('change', function (e) { if (e.target.files[0]) stageReveal(e.target.files[0]); });

  [['photo-drop', stagePhoto], ['file-drop', stagePayload], ['reveal-drop', stageReveal]].forEach(function (pair) {
    var zone = $(pair[0]);
    ['dragenter', 'dragover'].forEach(function (n) {
      zone.addEventListener(n, function (e) { e.preventDefault(); zone.classList.add('over'); });
    });
    ['dragleave', 'drop'].forEach(function (n) {
      zone.addEventListener(n, function (e) { e.preventDefault(); zone.classList.remove('over'); });
    });
    zone.addEventListener('drop', function (e) { if (e.dataTransfer.files[0]) pair[1](e.dataTransfer.files[0]); });
  });

  /* -------------------------------------------------------------- hiding */

  // Amplified difference, so you can see exactly what changed and where.
  function differenceView(before, after) {
    var out = new ImageData(before.width, before.height);
    for (var i = 0; i < before.data.length; i += 4) {
      for (var c = 0; c < 3; c++) {
        out.data[i + c] = Math.min(255, Math.abs(after.data[i + c] - before.data[i + c]) * 20);
      }
      out.data[i + 3] = 255;
    }
    return out;
  }

  function quality(before, after) {
    var mse = 0, worstFlat = 0, count = 0;
    var w = before.width, h = before.height;
    for (var by = 0; by + 8 <= h; by += 8) {
      for (var bx = 0; bx + 8 <= w; bx += 8) {
        var sum = 0, y, x, i;
        for (y = 0; y < 8; y++) for (x = 0; x < 8; x++) sum += before.data[((by + y) * w + bx + x) * 4];
        var mean = sum / 64, dev = 0;
        for (y = 0; y < 8; y++) for (x = 0; x < 8; x++) {
          dev += Math.abs(before.data[((by + y) * w + bx + x) * 4] - mean);
        }
        var flat = dev / 64 < 2;
        for (y = 0; y < 8; y++) for (x = 0; x < 8; x++) {
          i = ((by + y) * w + bx + x) * 4;
          var d = after.data[i] - before.data[i];
          mse += d * d; count++;
          if (flat && Math.abs(d) > worstFlat) worstFlat = Math.abs(d);
        }
      }
    }
    return {
      psnr: 10 * Math.log10(255 * 255 / (mse / Math.max(1, count))),
      worstFlat: worstFlat
    };
  }

  $('pass').addEventListener('input', function () {
    var r = GLINTPassphrase.estimate(this.value);
    $('pass-strength').textContent = r.verdict === 'empty'
      ? r.advice : '~' + r.bits + ' bits · ' + r.verdict + ' — ' + r.advice;
  });

  $('generate').addEventListener('click', function () {
    var g = GLINTPassphrase.generate(5);
    $('pass').value = g.text;
    $('pass').type = 'text';
    $('generated').hidden = false;
    $('generated').textContent = g.text + '  —  write this down now, it is stored nowhere';
    $('pass').dispatchEvent(new Event('input'));
  });

  $('hide').addEventListener('click', function () {
    if (!state.photo) return status($('hide-status'), 'Drop a photograph first.', 'bad');
    var text = $('secret').value;
    if (!text && !state.payloadFile) {
      return status($('hide-status'), 'Type a message or drop a file to hide.', 'bad');
    }
    var passphrase = $('pass').value;
    // A concealed photo has one factor and no recovery path, so it needs a
    // higher floor than a container — and gets an offer of a strong one.
    var strength = GLINTPassphrase.estimate(passphrase);
    if (strength.bits < GLINTPassphrase.MIN_BITS_PHOTO) {
      return status($('hide-status'), 'A photo needs a stronger passphrase (about ' +
        strength.bits + ' bits; at least ' + GLINTPassphrase.MIN_BITS_PHOTO + ' needed). ' +
        'It has no security key or recovery shares behind it, so this is the only ' +
        'thing protecting the payload. Use the generate button.', 'bad');
    }

    var payload = state.payloadFile
      ? wrap(state.payloadFile.name, state.payloadFile.bytes)
      : wrap('', new TextEncoder().encode(text));

    $('hide').disabled = true;
    status($('hide-status'), 'Encrypting and hiding…');

    GLINT.encode(payload, passphrase, {
      carrier: { rgba: state.photo.data, width: state.photo.width, height: state.photo.height },
      amplitude: Number($('strength').value),
      adaptive: true
    }).then(function (result) {
      var after = new ImageData(result.rgba, result.width, result.height);
      state.output = after;
      draw($('before'), state.photo);
      draw($('after'), after);
      draw($('diff'), differenceView(state.photo, after));
      var q = quality(state.photo, after);
      $('metrics').textContent =
        'PSNR ' + q.psnr.toFixed(1) + ' dB  (above 35 is generally imperceptible)\n' +
        'Worst change in a flat area: ' + q.worstFlat + ' of 255\n' +
        'Hidden: ' + payload.length + ' bytes in a ' + result.width + '×' + result.height + ' image';
      $('result').hidden = false;
      status($('hide-status'), 'Done. Save it as PNG — never as JPEG from here, or you ' +
        'stack one compression on another.', 'good');
    }).catch(function (e) {
      status($('hide-status'), e.message, 'bad');
    }).then(function () { $('hide').disabled = false; });
  });

  $('save').addEventListener('click', function () {
    var c = document.createElement('canvas');
    c.width = state.output.width; c.height = state.output.height;
    c.getContext('2d').putImageData(state.output, 0, 0);
    c.toBlob(function (blob) {
      var r = new FileReader();
      r.onload = function () { download(new Uint8Array(r.result), 'concealed.png', 'image/png'); };
      r.readAsArrayBuffer(blob);
    }, 'image/png');
  });

  // Read it straight back out of the pixels we just produced.
  $('verify').addEventListener('click', function () {
    $('verify').disabled = true;
    status($('hide-status'), 'Reading it back…');
    GLINT.decode(state.output, $('pass').value)
      .then(function (result) {
        var original = state.payloadFile
          ? state.payloadFile.bytes.length
          : new TextEncoder().encode($('secret').value).length;
        var got = unwrap(result.bytes);
        status($('hide-status'),
          'Verified: ' + got.bytes.length + ' of ' + original + ' bytes read back' +
          (result.corrected ? ' (' + result.corrected + ' repaired)' : ' cleanly') + '.',
          got.bytes.length === original ? 'good' : 'bad');
      })
      .catch(function (e) { status($('hide-status'), 'Verify failed: ' + e.message, 'bad'); })
      .then(function () { $('verify').disabled = false; });
  });

  /* ------------------------------------------------------------ revealing */

  $('reveal').addEventListener('click', function () {
    if (!state.reveal) return status($('reveal-status'), 'Drop an image first.', 'bad');
    $('reveal').disabled = true;
    status($('reveal-status'), 'Looking…');
    GLINT.decode(state.reveal, $('reveal-pass').value)
      .then(function (result) {
        var got = unwrap(result.bytes);
        if (got.name) {
          state.revealedFile = got;
          $('save-revealed').hidden = false;
          $('revealed').hidden = true;
          status($('reveal-status'), 'Found a hidden file: ' + got.name +
            ' (' + got.bytes.length + ' bytes)' +
            (result.corrected ? ', repairing ' + result.corrected + ' damaged bytes' : ''), 'good');
        } else {
          $('save-revealed').hidden = true;
          $('revealed').hidden = false;
          $('revealed').value = new TextDecoder().decode(got.bytes);
          status($('reveal-status'), result.corrected
            ? 'Found it, repairing ' + result.corrected + ' damaged bytes on the way.'
            : 'Found it, undamaged.', 'good');
        }
      })
      .catch(function (e) {
        $('revealed').hidden = true;
        $('save-revealed').hidden = true;
        status($('reveal-status'), e.message, 'bad');
      })
      .then(function () { $('reveal').disabled = false; });
  });

  $('save-revealed').addEventListener('click', function () {
    download(state.revealedFile.bytes, state.revealedFile.name);
  });
})();
