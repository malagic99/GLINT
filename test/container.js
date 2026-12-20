require('../crypto.js'); require('../shamir.js'); require('../container.js');
const B = GLINTBox, S = GLINTShamir;
const hex = a => Array.from(a).map(b=>b.toString(16).padStart(2,'0')).join('');
let pass=0, fail=0;
const check=(n,c)=>{ if(c){pass++; console.log('  PASS  '+n);} else {fail++; console.log('  FAIL  '+n);} };
// getRandomValues caps at 64 KiB per call, so fill big buffers in slices.
const randomBuffer = (n) => {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i += 65536) crypto.getRandomValues(out.subarray(i, Math.min(i + 65536, n)));
  return out;
};

(async () => {
  const pass1 = 'correct horse battery staple';

  // round-trip across sizes and chunk boundaries (chunk = 1 MiB)
  console.log('Round-trip, profile=fast');
  for (const size of [0, 1, 255, 4096, 1048575, 1048576, 1048577, 3*1048576+7]) {
    const payload = randomBuffer(size);
    const { file } = await B.seal(payload, { passphrase: pass1, profile: 'fast' });
    const out = await B.open(file, { passphrase: pass1 });
    check(`size ${size} (${file.length - size} bytes overhead)`, hex(out) === hex(payload));
  }

  // cascade profile
  console.log('Cascade (profile=strong)');
  const payload = randomBuffer(200000);
  const strong = await B.seal(payload, { passphrase: pass1, profile: 'strong' });
  check('cascade round-trip', hex(await B.open(strong.file, { passphrase: pass1 })) === hex(payload));

  // wrong passphrase
  let rejected = false;
  try { await B.open(strong.file, { passphrase: 'wrong' }); } catch (e) { rejected = /Wrong passphrase/.test(e.message); }
  check('wrong passphrase rejected', rejected);

  // recovery via Shamir: any 2 of 3
  console.log('Shamir recovery path');
  const shares = S.split(strong.recoveryKey, 2, 3);
  for (const [a,b] of [[0,1],[0,2],[1,2]]) {
    const key = S.combine([shares[a], shares[b]]);
    const out = await B.open(strong.file, { recoveryKey: key });
    check(`recovered with shares ${a+1}+${b+1} (no passphrase)`, hex(out) === hex(payload));
  }
  let oneShareFails = false;
  try {
    await B.open(strong.file, { recoveryKey: shares[0].subarray(1) });
  } catch (e) { oneShareFails = true; }
  check('a single share does not open it', oneShareFails);

  // tamper detection at several offsets
  console.log('Tamper detection');
  for (const spot of ['header-flags', 'slot', 'body', 'last-byte']) {
    const bad = Uint8Array.from(strong.file);
    const idx = { 'header-flags': 12, 'slot': 40, 'body': 2000, 'last-byte': bad.length - 1 }[spot];
    bad[idx] ^= 0x01;
    let caught = false;
    try { await B.open(bad, { passphrase: pass1 }); } catch (e) { caught = true; }
    check('flip at ' + spot + ' rejected', caught);
  }

  // truncation
  let truncCaught = false;
  try { await B.open(strong.file.subarray(0, strong.file.length - 100), { passphrase: pass1 }); }
  catch (e) { truncCaught = true; }
  check('truncation rejected', truncCaught);

  // downgrade attack: rewrite scrypt cost in the header
  const downgraded = Uint8Array.from(strong.file);
  downgraded[8] = 2;              // logN 17 -> 2
  let downgradeCaught = false;
  try { await B.open(downgraded, { passphrase: pass1 }); } catch (e) { downgradeCaught = true; }
  check('KDF downgrade rejected', downgradeCaught);

  // Header binding: a correct recovery key must NOT open a file whose header
  // was edited. Without AAD the unwrap would succeed and only fail later.
  const edited = Uint8Array.from(strong.file);
  edited[21] ^= 0x01;             // inside the nonce prefix / length region
  let bindingHeld = false;
  try {
    await B.open(edited, { recoveryKey: S.combine([shares[0], shares[1]]) });
  } catch (e) { bindingHeld = true; }
  check('header edit breaks a VALID recovery key (AAD binding)', bindingHeld);

  // Chunk size byte: every header byte must be checked. It used to go
  // unchecked, and 31 overflowed the streaming reader's buffer size.
  console.log('Chunk-size byte');
  const multi = await B.seal(randomBuffer(3 * 1048576), { passphrase: pass1, profile: 'fast' });
  for (const v of [19, 21, 30, 31]) {
    const bad = Uint8Array.from(multi.file);
    bad[11] = v;
    let message = '';
    try { await B.open(bad, { passphrase: pass1 }); } catch (e) { message = e.message; }
    check(`chunk size ${v} rejected up front`, /chunk size/.test(message));
  }

  // Unicode normalisation: "č" can be one character (NFC) or "c" + combining
  // caron (NFD). Same on screen, different bytes; both must open the file.
  console.log('Unicode passphrases');
  const fx = JSON.parse(require('fs').readFileSync(__dirname + '/legacy-nfd.json', 'utf8'));
  const nfd = fx.passphraseNFD, nfcForm = nfd.normalize('NFC');
  check('fixture really is decomposed', nfd !== nfcForm);
  const fresh = await B.seal(new TextEncoder().encode('fresh'), { passphrase: nfd, profile: 'fast' });
  check('new files record normalisation', B.inspect(fresh.file).normalised);
  check('new file sealed with NFD opens with NFC',
    new TextDecoder().decode(await B.open(fresh.file, { passphrase: nfcForm })) === 'fresh');
  const freshNfc = await B.seal(new TextEncoder().encode('fresh'), { passphrase: nfcForm, profile: 'fast' });
  check('new file sealed with NFC opens with NFD',
    new TextDecoder().decode(await B.open(freshNfc.file, { passphrase: nfd })) === 'fresh');
  const unflagged = Uint8Array.from(fresh.file); unflagged[12] &= ~8;
  let nfcBound = false;
  try { await B.open(unflagged, { passphrase: nfcForm }); } catch (e) { nfcBound = true; }
  check('normalisation flag cannot be edited out (AAD binding)', nfcBound);

  const old = new Uint8Array(require('fs').readFileSync(__dirname + '/legacy-nfd.glintbox'));
  check('a file sealed before normalisation is marked as such', !B.inspect(old).normalised);
  for (const [label, form] of [['as typed (NFD)', nfd], ['the other form (NFC)', nfcForm]]) {
    const out = await B.open(old, { passphrase: form });
    check('pre-normalisation file opens with the passphrase ' + label,
      new TextDecoder().decode(out) === fx.payload);
  }
  const oldKey = new Uint8Array(require('fs').readFileSync(__dirname + '/legacy-nfd-key.glintbox'));
  let keyTouches = 0;
  const touch = () => { keyTouches++; return Promise.resolve(new Uint8Array(32).fill(fx.keySecretFill)); };
  const viaKey = await B.open(oldKey, { passphrase: nfcForm, tokenSecret: touch });
  check('pre-normalisation key file opens with the other form, one key touch',
    new TextDecoder().decode(viaKey) === fx.payload && keyTouches === 1);
  let stillRefused = false;
  try { await B.open(old, { passphrase: nfcForm + 'x' }); } catch (e) { stillRefused = /Wrong passphrase/.test(e.message); }
  check('a wrong passphrase is still refused on old files', stillRefused);

  // Security key: user verification is recorded, and old files get a fallback
  console.log('Security key handling');
  const tokenA = new Uint8Array(32).fill(7), tokenB = new Uint8Array(32).fill(9);
  const small = randomBuffer(5000);
  const pinned = await B.seal(small, { passphrase: pass1, tokenSecret: tokenA, tokenUv: true, profile: 'fast' });
  const pinnedInfo = B.inspect(pinned.file);
  check('new key files record that the PIN is required', pinnedInfo.needsToken && pinnedInfo.tokenUv);
  check('opens with the right key response',
    hex(await B.open(pinned.file, { passphrase: pass1, tokenSecret: tokenA })) === hex(small));

  const stripped = Uint8Array.from(pinned.file);
  stripped[12] &= ~4;             // clear the PIN-required flag
  let flagBound = false;
  try { await B.open(stripped, { passphrase: pass1, tokenSecret: tokenA }); } catch (e) { flagBound = true; }
  check('PIN-required flag cannot be edited out (AAD binding)', flagBound);

  const legacy = await B.seal(small, { passphrase: pass1, tokenSecret: tokenA, profile: 'fast' });
  check('files without tokenUv are marked as legacy', !B.inspect(legacy.file).tokenUv);
  let touches = 0;
  const counted = bytes => () => { touches++; return Promise.resolve(bytes); };
  const viaFallback = await B.open(legacy.file,
    { passphrase: pass1, tokenSecret: counted(tokenB), tokenSecretFallback: counted(tokenA) });
  check('legacy file opens through the fallback response (2 touches)',
    hex(viaFallback) === hex(small) && touches === 2);
  touches = 0;
  await B.open(legacy.file,
    { passphrase: pass1, tokenSecret: counted(tokenA), tokenSecretFallback: counted(tokenB) });
  check('fallback is not used when the first response fits (1 touch)', touches === 1);
  let bothWrong = false;
  try {
    await B.open(legacy.file, { passphrase: pass1, tokenSecret: tokenB, tokenSecretFallback: tokenB });
  } catch (e) { bothWrong = /Wrong passphrase/.test(e.message); }
  check('wrong key with wrong fallback is still refused', bothWrong);

  let cancelName = null;
  const cancelled = () => { const e = new Error('cancelled'); e.name = 'AbortError'; return Promise.reject(e); };
  try { await B.open(pinned.file, { passphrase: pass1, tokenSecret: cancelled }); }
  catch (e) { cancelName = e.name; }
  check('a cancelled key touch is reported as cancelled, not as a wrong passphrase',
    cancelName === 'AbortError');

  console.log('\n' + pass + ' passed, ' + fail + ' failed');
  process.exit(fail ? 1 : 0);
})();
