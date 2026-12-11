import "@nerdmail/ui-templates/styles.css";
import "@nerdmail/ui-templates/htmx-nunjucks";

// Browser-only PWA bootstrap: register the local Hono Service Worker backend.
if ("serviceWorker" in navigator) {
  const isDev = Boolean((import.meta as { env?: { DEV?: boolean } }).env?.DEV);
  const swUrl = isDev ? "/src/sw/sw.ts" : "/sw.js";
  navigator.serviceWorker
    .register(swUrl, { type: "module", scope: "/" })
    .then(() => navigator.serviceWorker.ready)
    .then(() => {
      const es = new EventSource("/local/events");
      const triggerRefresh = () => {
        if (document.body) {
          document.body.dispatchEvent(new CustomEvent("nm:refresh"));
        }
      };
      es.addEventListener("object", triggerRefresh);
      es.addEventListener("log", triggerRefresh);
    })
    .catch((err) => {
      console.error("[nerdmail/web] Service Worker registration failed:", err);
    });
}
