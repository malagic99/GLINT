/*
 * sw.js — makes GLINT work with the network unplugged.
 *
 * Everything is cached on first visit and served from the cache thereafter,
 * so the tool keeps running offline and does not silently change underneath
 * you.
 *
 * A browser only installs an update when THIS file's bytes change, so the
 * cache name is a hash of every file below: change any of them and this file
 * changes with it. test/offline.js fails CI when the hash is stale; refresh it
 * with:  node test/offline.js --write
 */
const CACHE_VERSION = 'glint-b18feeff2278';
const FILES = [
  './',
  './index.html',
  './app.js',
  './app.css',
  './container.js',
  './crypto.js',
  './scrypt-worker.js',
  './shamir.js',
  './passphrase.js',
  './webauthn.js',
  './glint.js',
  './qrcode.js',
  './conceal.html',
  './conceal.js',
  './conceal.css',
  './selftest.html',
  './selftest.js',
  './selftest.css',
  './sw-register.js',
  './manifest.webmanifest',
  './icon.svg'
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_VERSION)
      // 'reload' skips the HTTP cache, so an update cannot be built from
      // stale copies of the very files it is meant to replace.
      .then((cache) => cache.addAll(FILES.map((f) => new Request(f, { cache: 'reload' }))))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((names) => Promise.all(
        names.filter((n) => n !== CACHE_VERSION).map((n) => caches.delete(n))
      ))
      .then(() => self.clients.claim())
  );
});

// Cache first: the point is that the code cannot change without a deliberate
// update, and that pulling the network cable changes nothing.
self.addEventListener('fetch', (event) => {
  if (event.request.method !== 'GET') return;
  event.respondWith(
    caches.match(event.request).then((hit) => hit || fetch(event.request))
  );
});
