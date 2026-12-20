/*
 * scrypt-worker.js — runs scrypt off the page's main thread.
 *
 * crypto.js starts one of these per derivation and discards it afterwards,
 * so the page stays responsive and the (up to 1 GB) memory is freed at once.
 */
importScripts('crypto.js');

// Says the worker loaded. crypto.js falls back to running scrypt itself only
// if this never arrives: a worker that fails AFTER starting (out of memory,
// say) is a real error, and retrying on the main thread would freeze the page
// on the very derivation that just failed.
self.postMessage({ ready: true });

self.onmessage = function (event) {
  var m = event.data;
  GLINTCrypto.scrypt(m.password, m.salt, m.N, m.r, m.p, m.dkLen).then(
    function (key) { self.postMessage({ key: key.buffer }, [key.buffer]); },
    function (error) { self.postMessage({ error: String(error && error.message || error) }); }
  );
};
