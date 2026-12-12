/// <reference path="./vite-env.d.ts" />
import "mdui/mdui.css";
import "mdui";
import "./styles.css";
import htmx from "htmx.org";
import nunjucks from "nunjucks";

(globalThis as unknown as { htmx: typeof htmx }).htmx = htmx;

const env = new nunjucks.Environment(null, { autoescape: true });
const rawTemplateModules = import.meta.glob<string>("./templates/*.html", {
  query: "?raw",
  import: "default",
  eager: true,
});

const templates = new Map<string, string>();
for (const [path, source] of Object.entries(rawTemplateModules)) {
  const match = path.match(/\/([^/]+)\.html$/);
  if (match?.[1]) {
    templates.set(match[1], source);
  }
}

document.addEventListener("htmx:after:request", (evt: Event) => {
  const ctx = (evt as CustomEvent<{
    ctx?: { sourceElement?: Element | null; text?: string; response?: { raw?: Response } };
  }>).detail?.ctx;
  const sourceEl = ctx?.sourceElement;
  if (!ctx || !sourceEl) return;
  const tplName =
    sourceEl.getAttribute("nunjucks-template") ??
    sourceEl.closest("[nunjucks-template]")?.getAttribute("nunjucks-template");
  if (!tplName) return;
  const source = templates.get(tplName);
  if (!source) return;
  const trimmed = (ctx.text ?? "").trim();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    ctx.text = env.renderString(source, JSON.parse(trimmed));
  }
});

// Register isolated Ceremony Service Worker and gate `/ceremony-api/*` until SW claims control
let swControlled: Promise<void> = Promise.resolve();
if ("serviceWorker" in navigator) {
  const isDev = Boolean(import.meta.env?.DEV);
  const swUrl = isDev ? "/src/sw/sw.ts" : "/sw.js";
  const waitForController = (): Promise<void> =>
    navigator.serviceWorker.controller
      ? Promise.resolve()
      : new Promise((resolve) => {
          const onChange = () => {
            navigator.serviceWorker.removeEventListener("controllerchange", onChange);
            resolve();
          };
          navigator.serviceWorker.addEventListener("controllerchange", onChange);
        });

  swControlled = navigator.serviceWorker
    .register(swUrl, { type: "module", scope: "/", updateViaCache: "none" })
    .then(() => navigator.serviceWorker.ready)
    .then(() => waitForController())
    .catch((err) => console.error("[nerdmail/ceremony] SW failed:", err));

  document.addEventListener("htmx:config:request", (evt: Event) => {
    const ctx = (evt as CustomEvent<{
      ctx?: { request?: { action?: string }; fetch?: typeof window.fetch };
    }>).detail?.ctx;
    if (!ctx?.request?.action?.startsWith("/ceremony-api/")) return;
    if (navigator.serviceWorker.controller) return;
    const baseFetch = ctx.fetch ?? window.fetch.bind(window);
    ctx.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
      await swControlled;
      return baseFetch(input, init);
    };
  });
}
