  // Cached for offline use, so the tool keeps working with no network and the
  // code cannot change between sessions without an explicit update.
  if ('serviceWorker' in navigator) {
    window.addEventListener('load', function () {
      navigator.serviceWorker.register('sw.js').catch(function () { /* fine without it */ });
    });
  }
