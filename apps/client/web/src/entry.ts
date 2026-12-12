import "@nerdmail/ui-templates/styles.css";
import "@nerdmail/ui-templates/htmx-nunjucks";

// Browser-only PWA bootstrap: register the local Hono Service Worker backend
// and gate initial `/local/*` htmx requests until the SW actually controls this page.
let swControlledPromise: Promise<void> = Promise.resolve();

if ("serviceWorker" in navigator) {
  const isDev = Boolean((import.meta as { env?: { DEV?: boolean } }).env?.DEV);
  const swUrl = isDev ? "/src/sw/sw.ts" : "/sw.js";

  const waitForController = (): Promise<void> => {
    if (navigator.serviceWorker.controller) return Promise.resolve();
    return new Promise((resolve) => {
      const onChange = () => {
        navigator.serviceWorker.removeEventListener("controllerchange", onChange);
        resolve();
      };
      navigator.serviceWorker.addEventListener("controllerchange", onChange);
    });
  };

  swControlledPromise = navigator.serviceWorker
    .register(swUrl, { type: "module", scope: "/", updateViaCache: "none" })
    .then(() => navigator.serviceWorker.ready)
    .then(() => waitForController())
    .then(() => {
      const es = new EventSource("/local/events");
      const triggerRefresh = () => {
        if (document.body) {
          document.body.dispatchEvent(new CustomEvent("nm:refresh"));
        }
      };
      es.addEventListener("object", triggerRefresh);
      es.addEventListener("log", triggerRefresh);
      es.addEventListener("status", triggerRefresh);
      es.addEventListener("sync", triggerRefresh);
    })
    .catch((err) => {
      console.error("[nerdmail/web] Service Worker registration failed:", err);
    });

  // Gate initial `/local/*` htmx 4 requests via `ctx.fetch` until SW claims control (without mutating global window.fetch)
  document.addEventListener("htmx:config:request", (evt: Event) => {
    const ctx = (evt as CustomEvent<{
      ctx?: {
        request?: { action?: string };
        fetch?: typeof window.fetch;
      };
    }>).detail?.ctx;
    if (!ctx?.request?.action?.startsWith("/local/")) return;
    if (navigator.serviceWorker.controller) return;
    const baseFetch = ctx.fetch ?? window.fetch.bind(window);
    ctx.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
      await swControlledPromise;
      return baseFetch(input, init);
    };
  });
}
