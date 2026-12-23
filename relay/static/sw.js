// Stores the exact app files listed below after checking each SHA-256. Relay responses,
// keys and transfers are never cached. scripts/build_client.py updates the list.
/* assets:start */
const VERSION = "0.2.0-c57cfc048219";
const ASSETS = {
  "/": "2514428870b4bc766dedf40db1127e900dcb74930bb406578f9aec6a719dbd0d",
  "/manifest.webmanifest": "7c27e0aaba2c02b20eaa577a3fed8823727319d7c75786299a0a291aeaad9894",
  "/static/app.css": "1573178ca31cfd705dc3708eff276f1028b1b0bedd3de882f4262e16dd3d4914",
  "/static/app.js": "be9fe9888c0eaa2d0cf334cf20bfdc627ace70fc30542a43887526a30f6e5435",
  "/static/crypto.js": "f657558adc0c827e80d176e34d5423061e90cd9a57795fc0b4a2a741aa5915d1",
  "/static/files.js": "d67a9cec37885024405708fcdfd46a6638c7b5deeb825eccf68cab050cc734e3",
  "/static/i18n.js": "9d75504d74a004dec024998a1ba0bb6bff5aa9e8fd0c2a352b08eedef101f2aa",
  "/static/icons/icon-192.png": "59879ade400d706ad92204e1010de09c9caabc0150cc8383d408763bc7eda429",
  "/static/icons/icon-512.png": "db46c84b9161f06946069ba3b7b204f73de3d1e4371785c9eae5794f864c7b70",
  "/static/icons/maskable-512.png": "8c744a311f355c5c9cf22f761eef8b9092712540fe4ed797e6ff9bdada5661b0",
  "/static/ledger.js": "fff5f9185f3accc77311c3924aaaeb9448491aa1c3e5f8f46a0ab36b01a6b76d",
  "/static/mark.svg": "db87607e4bd30352650725dc87c1fa394fb02378ac6a4e5e6281046aab9a9b7e",
  "/static/ne.js": "d6ce9315dc1a0ffff743076b8c4fce4503904e6caedd5e3cc29415ec3837bb6d",
  "/static/pairing.js": "8ca121942f9f243c1aa9ad33c4443bd91844d90a4b8b85b451d23a775f645f40",
  "/static/pwa.js": "02198dcc3451ee6e53afa10c6112b925157151d6f749bcc5540900561bd937d7",
  "/static/route.svg": "19915ca1be17155200bb9ffeee8fc63cc9c79c893b100d2dea91cd89a88d3f08",
  "/static/security.js": "a29a60d6b023f0eb01ce0b2de19f7a8f2bd683fed43de89dd8038ba129b1cf94",
  "/static/sha256.js": "c2aab0c6340f8715a6b406d78014e404a58d1eb85df1778a9d04336c8bf4d78e",
  "/static/theme.js": "e8d06005ab872bfd1e55f661eccf49c65e9cbecd2eab86d46bfa36722c7ee929",
  "/static/vendor/anek-devanagari.woff2": "4bdaada4341337f03789937df9dcbc0d848fffb94cf39b763732c9af3dd64e89",
  "/static/vendor/anek-latin.woff2": "37b52178d8585025a86185e01b6a4bbd80b968c979010b786fa07e7058e99ed5",
  "/static/vendor/jetbrains-mono.woff2": "18be452724bfdc236c074ca94a249a7f41a86752c7d04ab258ce9ed5651f6a7e",
  "/static/vendor/qr-decode.js": "1ef6dd82540ed0c171562b4bb69772f10b65195c2d362b6a2e241e9c210c2e96",
  "/static/vendor/qr.js": "3e3d38c37ecc5691b1edcc5b0dd6882b78280dc7f2130168bd7df074d1b21e47",
  "/static/x509.js": "63463a8a1ebddc3a0b4ed44d334030ef148df4e7b890274797bdde9b1fad7046"
};
/* assets:end */
const CACHE = "pairright-" + VERSION;

async function store(cache, path, expected) {
  const response = await fetch(path, { cache: "no-store" });
  if (!response.ok || response.redirected) throw new Error("Unavailable: " + path);
  const digest = await crypto.subtle.digest("SHA-256", await response.clone().arrayBuffer());
  const actual = Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
  if (actual !== expected) throw new Error("Unexpected content: " + path);
  await cache.put(path, response);
}

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE).then((cache) =>
      Promise.all(Object.entries(ASSETS).map(([path, digest]) => store(cache, path, digest))),
    ),
  );
});
self.addEventListener("message", (event) => {
  if (event.data === "activate") self.skipWaiting();
});
self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((names) =>
        Promise.all(
          names
            .filter((name) => name.startsWith("pairright-") && name !== CACHE)
            .map((name) => caches.delete(name)),
        ),
      ),
  );
});
self.addEventListener("fetch", (event) => {
  const { request } = event;
  const url = new URL(request.url);
  // The security page asks for no-store copies to compare what the relay serves now.
  if (
    request.method !== "GET" ||
    url.origin !== location.origin ||
    !(url.pathname in ASSETS) ||
    (request.cache === "no-store" && request.mode !== "navigate")
  )
    return;
  event.respondWith(
    caches.open(CACHE).then(async (cache) => (await cache.match(url.pathname)) || fetch(request)),
  );
});
