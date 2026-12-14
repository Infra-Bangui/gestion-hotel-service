/* SIGCH — Service Worker : fonctionnement hors ligne (cache de l\'application + moteur OCR) */
const CACHE = "sigch-v3";
const ASSETS = [
  "/", "/manifest.webmanifest",
  "/icon-192.png", "/icon-512.png",
  "/sigch-app.js",
  "/vendor/tesseract/tesseract.min.js",
  "/vendor/tesseract/worker.min.js",
  "/vendor/tesseract/tesseract-core-simd.wasm.js",
  "/vendor/tesseract/tesseract-core-simd.wasm",
  "/vendor/tesseract/eng.traineddata.wasm"
];
self.addEventListener("install", (e) => {
  self.skipWaiting();
  e.waitUntil(caches.open(CACHE).then((c) => Promise.allSettled(ASSETS.map((u) => c.add(u)))));
});
self.addEventListener("activate", (e) => {
  e.waitUntil(caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener("fetch", (e) => {
  const req = e.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  // Ne pas cacher les API dynamiques
  if (url.pathname.startsWith("/api/")) return;
  // Réseau d'abord pour l'application (évite de servir une version périmée après mise à jour)
  if (req.mode === "navigate" || url.pathname === "/" || url.pathname === "/sigch-app.js" || url.pathname.startsWith("/_next/")) {
    e.respondWith(
      fetch(req).then((res) => {
        try { if (res && res.ok && res.type === "basic") { const copy = res.clone(); caches.open(CACHE).then((c) => c.put(req, copy)); } } catch (_) {}
        return res;
      }).catch(() => caches.match(req).then((hit) => hit || caches.match("/")))
    );
    return;
  }
  e.respondWith(
    caches.match(req).then((hit) => hit || fetch(req).then((res) => {
      try {
        if (res && res.ok && (res.type === "basic" || res.type === "cors")) {
          const copy = res.clone(); caches.open(CACHE).then((c) => c.put(req, copy));
        }
      } catch (_) {}
      return res;
    }).catch(() => caches.match("/")))
  );
});
