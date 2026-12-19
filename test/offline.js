/*
 * offline.js — the offline cache must change whenever the app does.
 *
 * sw.js serves cached files first, and a browser re-installs it only when
 * sw.js itself changes. So its CACHE_VERSION carries a hash of every cached
 * file: if the app changes and the hash does not, installed copies keep
 * running the old code indefinitely. That happened once already.
 *
 *   node test/offline.js          check (CI)
 *   node test/offline.js --write  refresh the hash in sw.js
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const ROOT = path.join(__dirname, '..');
const SW = path.join(ROOT, 'sw.js');
const source = fs.readFileSync(SW, 'utf8');

const list = source.match(/const FILES = \[([\s\S]*?)\];/);
if (!list) { console.error('  FAIL  could not find FILES in sw.js'); process.exit(1); }
const files = [...list[1].matchAll(/'([^']+)'/g)].map(m => m[1]).filter(f => f !== './');

// Hash name and contents of each file, in the order sw.js lists them.
const hash = crypto.createHash('sha256');
let missing = [];
for (const f of files) {
  const full = path.join(ROOT, f);
  if (!fs.existsSync(full)) { missing.push(f); continue; }
  hash.update(f + '\n');
  hash.update(fs.readFileSync(full));
  hash.update('\n');
}
if (missing.length) {
  console.error('  FAIL  sw.js caches files that do not exist: ' + missing.join(', '));
  process.exit(1);
}
const expected = 'glint-' + hash.digest('hex').slice(0, 12);
const current = (source.match(/const CACHE_VERSION = '([^']+)'/) || [])[1];

if (process.argv.includes('--write')) {
  fs.writeFileSync(SW, source.replace(/const CACHE_VERSION = '[^']+'/, `const CACHE_VERSION = '${expected}'`));
  console.log('sw.js CACHE_VERSION set to ' + expected);
  process.exit(0);
}

if (current === expected) {
  console.log('  PASS  offline cache version matches the files (' + expected + ')');
  console.log('\n1 passed, 0 failed');
} else {
  console.log('  FAIL  sw.js CACHE_VERSION is ' + current + ' but the files hash to ' + expected);
  console.log('        Installed copies would keep the old code. Run: node test/offline.js --write');
  console.log('\n0 passed, 1 failed');
  process.exit(1);
}
