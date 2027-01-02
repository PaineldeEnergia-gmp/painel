/* Sem internet, abre a última versão baixada (os dados continuam criptografados no aparelho). */
const C = 'painel-v1', ARQ = ['./', 'app.js', 'app.webmanifest', 'icone.png', 'dados.bin'];
self.addEventListener('install', e => { e.waitUntil(caches.open(C).then(c => c.addAll(ARQ)).then(() => self.skipWaiting())); });
self.addEventListener('activate', e => { e.waitUntil(self.clients.claim()); });
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || u.origin !== location.origin) return;
  e.respondWith(fetch(e.request, { cache: 'no-store' }).then(r => {
    if (r.ok) { const k = r.clone(); e.waitUntil(caches.open(C).then(c => c.put(u.origin + u.pathname, k))); }
    return r;
  }).catch(async er => { const r = await caches.match(u.origin + u.pathname); if (r) return r; throw er; }));
});
