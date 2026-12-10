// Service worker: makes Unmask installable and receives things shared to it from
// other apps (Android "Share" menu). Shared content is held only in this device's
// browser storage until the Phish Check page picks it up, then deleted.
const SHARE_CACHE = 'unmask-share';

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));

self.addEventListener('fetch', event => {
  const url = new URL(event.request.url);
  if (event.request.method === 'POST' && url.pathname === '/share-target') {
    event.respondWith((async () => {
      const form = await event.request.formData();
      const cache = await caches.open(SHARE_CACHE);
      const image = form.get('image');
      if (image && image.size) {
        await cache.put('/shared/image', new Response(image, { headers: { 'content-type': image.type, 'x-name': encodeURIComponent(image.name || 'shared.png') } }));
      } else {
        const text = [form.get('title'), form.get('text'), form.get('url')].filter(Boolean).join('\n');
        await cache.put('/shared/text', new Response(text));
      }
      return Response.redirect('/phish?shared=1', 303);
    })());
  }
});
