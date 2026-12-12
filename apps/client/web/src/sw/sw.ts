/// <reference lib="webworker" />
import { LOCAL_API_PREFIX } from "@nerdmail/client-contract";
import { createSwApp } from "./router.ts";

declare const self: ServiceWorkerGlobalScope;

const app = createSwApp();

const STATIC_CACHE = "nerdmail-l0-v3";

self.addEventListener("install", (event) => {
  event.waitUntil(self.skipWaiting());
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    (async () => {
      const keys = await caches.keys();
      await Promise.all(keys.filter((k) => k !== STATIC_CACHE).map((k) => caches.delete(k)));
      await self.clients.claim();
    })(),
  );
});

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith(LOCAL_API_PREFIX)) {
    event.respondWith(app.fetch(event.request));
    return;
  }
  // §4 Pass-through network for /api/*, /ws, /health; cache-first for static SPA bundle assets
  if (
    url.pathname.startsWith("/api/") ||
    url.pathname === "/ws" ||
    url.pathname === "/health" ||
    event.request.method !== "GET"
  ) {
    return;
  }
  event.respondWith(
    (async () => {
      const cache = await caches.open(STATIC_CACHE);
      const cached = await cache.match(event.request);
      if (cached) return cached;
      const resp = await fetch(event.request);
      if (resp.ok && resp.type === "basic") {
        await cache.put(event.request, resp.clone());
      }
      return resp;
    })(),
  );
});
