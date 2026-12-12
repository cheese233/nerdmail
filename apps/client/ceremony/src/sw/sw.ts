/// <reference lib="webworker" />
import { createCeremonyApp } from "./router.ts";

declare const self: ServiceWorkerGlobalScope;

const app = createCeremonyApp(self.location.origin);

self.addEventListener("install", (event) => {
  event.waitUntil(self.skipWaiting());
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (url.origin === self.location.origin && url.pathname.startsWith("/ceremony-api/")) {
    event.respondWith(app.fetch(event.request));
  }
});
