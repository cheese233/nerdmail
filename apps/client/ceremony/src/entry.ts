/// <reference path="./vite-env.d.ts" />
import "mdui/mdui.css";
import "mdui";
import "./styles.css";
import htmx from "htmx.org";
import nunjucks from "nunjucks";

(globalThis as unknown as { htmx: typeof htmx }).htmx = htmx;

const precompiledModules = import.meta.glob<{ root: (...args: unknown[]) => void }>("./templates/*.html", {
  query: "?njk",
  import: "default",
  eager: true,
});

const precompiledMap: Record<string, { root: (...args: unknown[]) => void }> = {};
for (const [path, mod] of Object.entries(precompiledModules)) {
  const match = path.match(/\/([^/]+)\.html$/);
  if (match?.[1]) {
    precompiledMap[match[1]] = mod;
  }
}

const env = new nunjucks.Environment(
  new nunjucks.PrecompiledLoader(precompiledMap as unknown as never[]),
  { autoescape: true },
);

interface CeremonyHandoff {
  nonce: string;
  returnOrigin: string;
  holderEdPubHex?: string;
  holderKemPubHex?: string;
  accountAddress?: string;
  serverUrl?: string;
  deviceLabel?: string;
}

function decodeHandoffFromHash(): CeremonyHandoff | null {
  const hash = window.location.hash;
  const prefix = "#handoff=";
  if (!hash.startsWith(prefix)) return null;
  try {
    const b64 = hash.slice(prefix.length).replace(/-/g, "+").replace(/_/g, "/");
    const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
    const bin = atob(padded);
    const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    return JSON.parse(new TextDecoder().decode(bytes)) as CeremonyHandoff;
  } catch {
    return null;
  }
}

const HANDOFF_STORAGE_KEY = "nm:ceremony:handoff";

function loadHandoff(): CeremonyHandoff | null {
  const fromHash = decodeHandoffFromHash();
  if (fromHash) {
    try {
      sessionStorage.setItem(HANDOFF_STORAGE_KEY, JSON.stringify(fromHash));
    } catch {
      // ignore storage errors
    }
    history.replaceState(null, "", window.location.pathname);
    return fromHash;
  }
  try {
    const saved = sessionStorage.getItem(HANDOFF_STORAGE_KEY);
    return saved ? (JSON.parse(saved) as CeremonyHandoff) : null;
  } catch {
    return null;
  }
}

/** Strictly allow postMessage ONLY to the exact parent `mail.<domain>` (or any localhost port in dev). */
function isAllowedReturnOrigin(returnOrigin: string): boolean {
  const host = window.location.hostname;
  if (host === "localhost" || host === "127.0.0.1") {
    return /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(returnOrigin);
  }
  if (!host.startsWith("ceremony.")) return false;
  const expectedParentOrigin = `${window.location.protocol}//${host.slice("ceremony.".length)}`;
  return returnOrigin === expectedParentOrigin;
}

const activeHandoff = loadHandoff();
function prefillHandoffFields(): void {
  if (!activeHandoff) return;
  const setField = (name: string, val?: string) => {
    if (!val) return;
    const el = document.querySelector<HTMLElement & { value?: string }>(`[name="${name}"]`);
    if (el) {
      el.setAttribute("value", val);
      el.value = val;
    }
  };
  setField("holderEdPubHex", activeHandoff.holderEdPubHex);
  setField("holderKemPubHex", activeHandoff.holderKemPubHex);
  setField("accountAddress", activeHandoff.accountAddress);
  setField("serverUrl", activeHandoff.serverUrl);
  setField("deviceLabel", activeHandoff.deviceLabel);
}

if (document.readyState === "loading") {
  window.addEventListener("DOMContentLoaded", prefillHandoffFields);
} else {
  prefillHandoffFields();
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
  if (!tplName || !precompiledMap[tplName]) return;
  const trimmed = (ctx.text ?? "").trim();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    const parsed = JSON.parse(trimmed) as {
      ok?: boolean;
      bundle?: { workerBootstrapped?: boolean; workerBootstrapNote?: string };
    };
    // Seamless postMessage handoff back to `mail.<domain>` when opened via window.open
    // Only auto-close when Worker bootstrap succeeded (never swallow HTTP 401/403/500 errors)
    const hasWorkerHttpError =
      parsed.bundle?.workerBootstrapped === false &&
      Boolean(parsed.bundle?.workerBootstrapNote?.startsWith("Worker "));
    if (
      tplName === "result" &&
      parsed.ok &&
      parsed.bundle &&
      !hasWorkerHttpError &&
      activeHandoff &&
      window.opener &&
      isAllowedReturnOrigin(activeHandoff.returnOrigin)
    ) {
      window.opener.postMessage(
        { type: "nm:ceremony-bundle", nonce: activeHandoff.nonce, bundle: parsed.bundle },
        activeHandoff.returnOrigin,
      );
      try {
        sessionStorage.removeItem(HANDOFF_STORAGE_KEY);
      } catch {
        // ignore
      }
      ctx.text = `<mdui-card variant="outlined" class="nm-card"><div class="nm-row"><mdui-icon name="check_circle" style="color:rgb(var(--mdui-color-primary))"></mdui-icon><strong>已无感回传证书包给主客户端，正在关闭窗口...</strong></div></mdui-card>`;
      setTimeout(() => window.close(), 300);
      return;
    }
    ctx.text = env.render(tplName, parsed);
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
