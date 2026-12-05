// Decrypts the showcase on the fly. The key only exists after a correct password is entered.
const SCOPE = new URL(self.registration.scope).pathname; // e.g. /birdsland-preview/
const SITE = SCOPE + "site/";
const TTL = 7 * 24 * 3600 * 1000; // stay unlocked for 7 days on this device
let key = null;

const db = () => new Promise((res, rej) => { const r = indexedDB.open("bl-showcase", 1); r.onupgradeneeded = () => r.result.createObjectStore("k"); r.onsuccess = () => res(r.result); r.onerror = rej; });
const idb = async (mode, fn) => { const d = await db(); return new Promise((res, rej) => { const tx = d.transaction("k", mode); const q = fn(tx.objectStore("k")); tx.oncomplete = () => res(q?.result); tx.onerror = rej; }); };
async function getKey() {
  if (key) return key;
  const rec = await idb("readonly", s => s.get("key"));
  if (!rec || Date.now() > rec.exp) return null;
  return (key = await crypto.subtle.importKey("raw", rec.raw, "AES-GCM", false, ["decrypt"]));
}

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", e => e.waitUntil(self.clients.claim()));
self.addEventListener("message", e => {
  const { type, raw } = e.data || {};
  e.waitUntil((async () => {
    if (type === "unlock") { await idb("readwrite", s => s.put({ raw, exp: Date.now() + TTL }, "key")); key = null; await getKey(); }
    if (type === "lock") { await idb("readwrite", s => s.delete("key")); key = null; plainCache.clear(); }
    e.source?.postMessage({ type: "done" });
  })());
});

const TYPES = { html: "text/html; charset=utf-8", js: "text/javascript", css: "text/css", json: "application/json", ico: "image/x-icon", png: "image/png", svg: "image/svg+xml", ttf: "font/ttf", woff2: "font/woff2", jpg: "image/jpeg", jpeg: "image/jpeg", webp: "image/webp", mp4: "video/mp4", wav: "audio/wav" };
const plainCache = new Map(); // rel -> ArrayBuffer (decrypted once, so video seeking stays fast)
async function hash(s) { const h = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)); return [...new Uint8Array(h)].map(b => b.toString(16).padStart(2, "0")).join("").slice(0, 32); }

self.addEventListener("fetch", e => {
  const url = new URL(e.request.url);
  if (url.origin !== location.origin || !url.pathname.startsWith(SITE)) return;
  e.respondWith((async () => {
    const k = await getKey();
    if (!k) return Response.redirect(SCOPE, 302);
    let rel = decodeURIComponent(url.pathname.slice(SITE.length));
    if (rel === "" || rel.endsWith("/")) rel += "index.html";
    let plain = plainCache.get(rel);
    if (!plain) {
      let r = await fetch(SCOPE + "enc/" + (await hash(rel)) + ".bin", { cache: "no-cache" });
      if (!r.ok && !/\.[a-z0-9]+$/i.test(rel)) { rel = rel.replace(/\/?$/, "/index.html"); r = await fetch(SCOPE + "enc/" + (await hash(rel)) + ".bin"); }
      if (!r.ok) return new Response("Not found", { status: 404 });
      const buf = new Uint8Array(await r.arrayBuffer());
      try { plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: buf.slice(0, 12) }, k, buf.slice(12)); }
      catch { return Response.redirect(SCOPE, 302); }
      if (plain.byteLength > 1e6) { plainCache.clear(); plainCache.set(rel, plain); }
    }
    const headers = { "content-type": TYPES[rel.split(".").pop()] || "application/octet-stream", "cache-control": "no-store", "x-robots-tag": "noindex", "accept-ranges": "bytes" };
    // Safari only plays video when the server answers byte-range requests.
    const m = /bytes=(\d*)-(\d*)/.exec(e.request.headers.get("range") || "");
    if (m) {
      const size = plain.byteLength;
      let start = m[1] ? +m[1] : size - +m[2], end = m[1] && m[2] ? Math.min(+m[2], size - 1) : size - 1;
      if (start >= size || start < 0) return new Response(null, { status: 416, headers: { "content-range": `bytes */${size}` } });
      return new Response(plain.slice(start, end + 1), { status: 206, headers: { ...headers, "content-range": `bytes ${start}-${end}/${size}`, "content-length": String(end - start + 1) } });
    }
    return new Response(plain, { headers });
  })());
});
