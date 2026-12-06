const CACHE_NAME = "cftriage-v3";

addEventListener("install", (e) => {
  e.waitUntil(caches.open(CACHE_NAME).then((cache) => cache.add("/")));
  self.skipWaiting();
});

addEventListener("fetch", (e) => {
  if (e.request.url.includes("/api/")) {
    return;
  }

  e.respondWith(
    fetch(e.request).then((res) => {
      if (res.ok) {
        caches.open(CACHE_NAME).then((cache) => cache.put(e.request, res.clone()));
      }
      return res;
    }).catch(() => {
      return caches.open(CACHE_NAME).then((cache) => cache.match(e.request));
    })
  );
});