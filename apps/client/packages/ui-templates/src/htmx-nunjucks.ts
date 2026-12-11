/// <reference path="./vite-env.d.ts" />
/**
 * Generic htmx 4 JSON-to-Nunjucks template adapter + MDUI v2 dynamic theme & iframe CSS sync.
 * Automatically registers every `src/templates/*.html` file by basename (e.g. `mail-list.html` -> `mail-list`).
 * Zero application business logic lives here.
 */
import "mdui/mdui.css";
import "mdui";
import { setColorScheme } from "mdui/functions/setColorScheme.js";
import { setTheme } from "mdui/functions/setTheme.js";
import htmx from "htmx.org";
import nunjucks from "nunjucks";

(globalThis as unknown as { htmx: typeof htmx }).htmx = htmx;

const env = new nunjucks.Environment(null, { autoescape: true });

// Eagerly import all modular HTML templates at build time (zero extra HTTP requests at runtime)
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
    templates.set(`tpl-${match[1]}`, source);
  }
}

function rgbToHex(rgb: string): string | null {
  const m = rgb.match(/^rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)/i);
  if (!m) return null;
  const r = Number(m[1]).toString(16).padStart(2, "0");
  const g = Number(m[2]).toString(16).padStart(2, "0");
  const b = Number(m[3]).toString(16).padStart(2, "0");
  return `#${r}${g}${b}`;
}

/** Probe the browser/OS real AccentColor keyword via getComputedStyle -> `#rrggbb`. */
function probeBrowserSystemAccent(): string {
  const probe = document.createElement("span");
  probe.style.color = "AccentColor";
  probe.style.display = "none";
  document.body.appendChild(probe);
  const computed = getComputedStyle(probe).color;
  probe.remove();
  return rgbToHex(computed) ?? "#4f46e5";
}

function readMduiRgb(varName: string, fallback: string): string {
  const raw = getComputedStyle(document.documentElement).getPropertyValue(varName).trim();
  return raw ? `rgb(${raw})` : fallback;
}

/** Build live CSS from the active MDUI v2 Material You tokens so sandboxed iframes match 1:1. */
function buildLiveMduiIframeCss(): string {
  const isDark =
    document.documentElement.classList.contains("mdui-theme-dark") ||
    (document.documentElement.classList.contains("mdui-theme-auto") &&
      window.matchMedia("(prefers-color-scheme: dark)").matches);
  const bg = readMduiRgb("--mdui-color-surface-container-lowest", isDark ? "#141218" : "#ffffff");
  const fg = readMduiRgb("--mdui-color-on-surface", isDark ? "#e6e0e9" : "#1c1b1f");
  const muted = readMduiRgb("--mdui-color-on-surface-variant", isDark ? "#cac4d0" : "#49454f");
  const surface = readMduiRgb("--mdui-color-surface-container", isDark ? "#211f26" : "#f3f4f6");
  const border = readMduiRgb("--mdui-color-outline-variant", isDark ? "#49454f" : "#e0e2ec");
  const accent = readMduiRgb("--mdui-color-primary", "#4f46e5");
  const scheme = isDark ? "dark" : "light";

  return (
    `:root{color-scheme:${scheme};--nm-bg:${bg};--nm-fg:${fg};--nm-muted:${muted};--nm-surface:${surface};--nm-border:${border};--nm-accent:${accent}}` +
    `html,body{margin:0;padding:12px 14px;background:var(--nm-bg);color:var(--nm-fg);font-family:system-ui,-apple-system,'Segoe UI',Roboto,'Noto Sans SC',sans-serif;line-height:1.65;word-break:break-word}` +
    `a{color:var(--nm-accent);text-decoration-thickness:1.5px}` +
    `blockquote{margin:12px 0;padding:6px 14px;border-left:3px solid var(--nm-accent);background:var(--nm-surface);color:var(--nm-muted);border-radius:0 8px 8px 0}` +
    `pre,code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:var(--nm-surface);color:var(--nm-fg);border-radius:6px}` +
    `code{padding:1px 5px;font-size:.9em}` +
    `pre{padding:12px;white-space:pre-wrap;border:1px solid var(--nm-border)}` +
    `hr{border:0;border-top:1px solid var(--nm-border);margin:16px 0}` +
    `img{max-width:100%;height:auto;border-radius:6px}` +
    `table{border-collapse:collapse;max-width:100%}th,td{border:1px solid var(--nm-border);padding:6px 10px}`
  );
}

/** Sync the live MDUI theme CSS into all open `<iframe class="nm-mail-frame" sandbox srcdoc>`. */
function syncMailIframesWithMduiTheme(): void {
  const liveCss = buildLiveMduiIframeCss();
  for (const iframe of document.querySelectorAll<HTMLIFrameElement>("iframe.nm-mail-frame")) {
    const srcdoc = iframe.getAttribute("srcdoc");
    if (!srcdoc) continue;
    const updated = srcdoc.includes("<style id='nm-theme'>")
      ? srcdoc.replace(/<style id='nm-theme'>[\s\S]*?<\/style>/, `<style id='nm-theme'>${liveCss}</style>`)
      : srcdoc.replace("</head>", `<style id='nm-theme'>${liveCss}</style></head>`);
    if (updated !== srcdoc) {
      iframe.setAttribute("srcdoc", updated);
    }
  }
}

function applyMduiThemeFromSlot(): void {
  const marker = document.querySelector<HTMLElement>("#theme-slot [data-nm-theme]");
  if (!marker) return;
  const theme = marker.dataset.nmTheme;
  if (theme === "light" || theme === "dark" || theme === "auto") {
    setTheme(theme);
  }
  const rawAccent = (marker.dataset.nmAccent ?? "").trim();
  const hex = /^#[0-9a-f]{6}$/i.test(rawAccent) ? rawAccent : probeBrowserSystemAccent();
  setColorScheme(hex);
  // Wait one frame so MDUI's updated CSS custom properties are committed before reading them for iframes
  requestAnimationFrame(syncMailIframesWithMduiTheme);
}

function renderTemplate(templateName: string, jsonText: string): string {
  const source = templates.get(templateName) ?? document.getElementById(templateName)?.innerHTML;
  if (!source) {
    return `<mdui-card variant="outlined" style="padding:16px">Missing template "${templateName}"</mdui-card>`;
  }
  const data = jsonText.trim() ? JSON.parse(jsonText) : {};
  return env.renderString(source, data);
}

// Pass browser-probed OS AccentColor to local backends (enables real OS accent color inside Service Worker)
document.addEventListener("htmx:config:request", (evt: Event) => {
  const ctx = (evt as CustomEvent<{ ctx?: { request?: { action?: string; headers?: Record<string, string> } } }>).detail?.ctx;
  if (ctx?.request?.action?.startsWith("/local/")) {
    ctx.request.headers ??= {};
    ctx.request.headers["X-NM-System-Accent"] = probeBrowserSystemAccent();
  }
});

// htmx 4.0.2 fires `htmx:after:request` right after `ctx.text = await response.text()` and BEFORE HTML parsing/swap
document.addEventListener("htmx:after:request", (evt: Event) => {
  const detail = (evt as CustomEvent<{
    ctx?: {
      sourceElement?: Element | null;
      text?: string;
      response?: { raw?: Response };
    };
  }>).detail;
  const ctx = detail?.ctx;
  const sourceEl = ctx?.sourceElement;
  if (!ctx || !sourceEl) return;

  const tplName =
    sourceEl.getAttribute("nunjucks-template") ??
    sourceEl.closest("[nunjucks-template]")?.getAttribute("nunjucks-template");
  if (!tplName) return;

  const contentType = ctx.response?.raw?.headers.get("content-type") ?? "";
  const trimmed = (ctx.text ?? "").trim();
  if (contentType.includes("application/json") || trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      ctx.text = renderTemplate(tplName, ctx.text ?? "{}");
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      ctx.text = `<mdui-card variant="outlined" style="padding:16px;color:rgb(var(--mdui-color-error))">Template render error: ${msg}</mdui-card>`;
    }
  }
});

// Apply MDUI v2 `setTheme` + `setColorScheme` and sync live Material You CSS into mail iframes after swaps
document.addEventListener("htmx:after:swap", () => {
  applyMduiThemeFromSlot();
  requestAnimationFrame(syncMailIframesWithMduiTheme);
});

// Re-sync open mail iframes immediately if OS switches light/dark mode while app is open
window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => {
  requestAnimationFrame(syncMailIframesWithMduiTheme);
});
