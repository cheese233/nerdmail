/// <reference lib="webworker" />
import { LOCAL_API_PREFIX } from "@nerdmail/client-contract";
import { createSwApp } from "./router.ts";

declare const self: ServiceWorkerGlobalScope;

const app = createSwApp();

self.addEventListener("install", (event) => {
  event.waitUntil(self.skipWaiting());
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (url.origin === self.location.origin && url.pathname.startsWith(LOCAL_API_PREFIX)) {
    event.respondWith(app.fetch(event.request));
  }
});
