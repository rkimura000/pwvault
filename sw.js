'use strict';
// 画面のファイルだけをキャッシュする（金庫の中身は扱わない）。
// 一度読み込んだ版を使い続け、新しい版は利用者が「更新」を押したときだけ切り替える。
// 新しい版を出すときは VERSION と app.js の APP_VERSION を同じ値に上げる。
const VERSION = '1.3.0';
const CACHE = 'pwvault-shell-' + VERSION;
const FILES = ['./', 'index.html', 'app.js', 'style.css', 'manifest.webmanifest', 'icon.svg'];

self.addEventListener('install', (e) => {
  // HTTP キャッシュを使わず、配信元から取り直して保存する
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(FILES.map((f) => new Request(f, { cache: 'reload' })))));
  // skipWaiting はしない（利用者の操作を待つ）
});

self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches.keys()
      .then((ks) => Promise.all(ks.filter((k) => k.startsWith('pwvault-shell-') && k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('message', (e) => {
  if (e.data === 'skipWaiting') self.skipWaiting();
});

// キャッシュ優先: 保存済みの版を返し、ネットには取りに行かない
self.addEventListener('fetch', (e) => {
  const req = e.request;
  if (req.method !== 'GET' || new URL(req.url).origin !== location.origin) return;
  e.respondWith((async () => {
    const cache = await caches.open(CACHE);
    const hit = req.mode === 'navigate'
      ? (await cache.match('./')) || (await cache.match('index.html'))
      : await cache.match(req, { ignoreSearch: true });
    return hit || fetch(req);
  })());
});
