const CACHE_NAME = 'dwaya-v32';
const ASSETS_TO_CACHE = [
  './',
  './start.html',
  './index.html',
  './pro.html',
  './legal.html',
  './pro.js',
  './style.css',
  './ui-prefs.js',
  './consent.js',
  './app.js',
  './scheduleEngine.js',
  './v5-crypto.js',
  './v5-ui.js',
  './v5/qrcode.js',
  './sw-register.js',
  './i18n.js',
  './medical-records.js',
  './support.js',
  './maps.js',
  './push-notifications.js',
  './icon.svg',
  './manifest.json'
];

// Fichiers hors ligne facultatifs : leur absence ne doit pas faire échouer l'installation.
const OPTIONAL_ASSETS = ['./v5/revoked.json'];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then(async (cache) => {
      await cache.addAll(ASSETS_TO_CACHE);
      await Promise.all(OPTIONAL_ASSETS.map(async (asset) => {
        try {
          const response = await fetch(asset, { cache: 'reload' });
          if (response.ok) await cache.put(asset, response);
        } catch (_) {
          // Facultatif : ignoré.
        }
      }));
    }).then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keyList) => {
      return Promise.all(
        keyList.map((key) => {
          if (key !== CACHE_NAME) {
            return caches.delete(key);
          }
        })
      );
    }).then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const reqUrl = new URL(event.request.url);
  const scopePath = new URL(self.registration.scope).pathname;
  if (event.request.method !== 'GET' || reqUrl.origin !== self.location.origin || !reqUrl.pathname.startsWith(scopePath)) return;

  // La liste de révocation doit rester fraîche : réseau d'abord, cache en secours.
  if (reqUrl.pathname.endsWith('/v5/revoked.json')) {
    event.respondWith((async () => {
      const cache = await caches.open(CACHE_NAME);
      try {
        const fresh = await fetch(event.request);
        if (fresh.ok) await cache.put(event.request, fresh.clone());
        return fresh;
      } catch (_) {
        const cached = await cache.match(event.request);
        return cached || new Response('{"v":0,"entries":[]}', {
          status: 200,
          headers: { 'Content-Type': 'application/json; charset=utf-8' }
        });
      }
    })());
    return;
  }

  event.respondWith((async () => {
    const cache = await caches.open(CACHE_NAME);
    const cached = await cache.match(event.request);

    if (event.request.mode === 'navigate') {
      try {
        const fresh = await fetch(event.request);
        if (fresh.ok) await cache.put(event.request, fresh.clone());
        return fresh;
      } catch (_) {
        return cached || await cache.match('./index.html');
      }
    }

    if (cached) return cached;
    try {
      const response = await fetch(event.request);
      if (response.ok) await cache.put(event.request, response.clone());
      return response;
    } catch (_) {
      return new Response('Offline: resource not available in cache.', {
        status: 503,
        statusText: 'Offline',
        headers: { 'Content-Type': 'text/plain; charset=utf-8' }
      });
    }
  })());
});
