/*
 * scrypt-worker.js — runs scrypt off the page's main thread.
 *
 * crypto.js starts one of these per derivation and discards it afterwards,
 * so the page stays responsive and the (up to 1 GB) memory is freed at once.
 */
importScripts('crypto.js');

self.onmessage = function (event) {
  var m = event.data;
  GLINTCrypto.scrypt(m.password, m.salt, m.N, m.r, m.p, m.dkLen).then(
    function (key) { self.postMessage({ key: key.buffer }, [key.buffer]); },
    function (error) { self.postMessage({ error: String(error && error.message || error) }); }
  );
};
