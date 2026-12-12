/// <reference path="./vite-env.d.ts" />
/**
 * Generic htmx 4 JSON-to-Nunjucks template adapter + MDUI v2 & `<nm-mail-frame>` Web Components boot.
 * Automatically registers every `src/templates/*.html` file by basename (e.g. `mail-list.html` -> `mail-list`).
 * Zero application business logic lives here.
 */
import "mdui/mdui.css";
import "mdui";
import "./nm-mail-frame.ts";
import "./nm-ceremony-launcher.ts";
import { setColorScheme } from "mdui/functions/setColorScheme.js";
import { setTheme } from "mdui/functions/setTheme.js";
import htmx from "htmx.org";
import nunjucks from "nunjucks";

(globalThis as unknown as { htmx: typeof htmx }).htmx = htmx;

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

const env = new nunjucks.Environment(
  {
    getSource(name: string) {
      const src = templates.get(name);
      return src ? { src, path: name, noCache: false } : null;
    },
  } as unknown as nunjucks.ILoader,
  { autoescape: true },
);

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
  const themeMeta = document.querySelector<HTMLMetaElement>('meta[name="theme-color"]');
  if (themeMeta) {
    themeMeta.content = hex;
  }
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

// Apply MDUI v2 `setTheme` + `setColorScheme` whenever `#theme-slot` swaps;
// `<nm-mail-frame>` observes `<html>` class/style mutations and auto-updates its sandboxed iframe.
document.addEventListener("htmx:after:swap", (evt: Event) => {
  applyMduiThemeFromSlot();
  const target = (evt as CustomEvent<{ ctx?: { target?: Element | null } }>).detail?.ctx?.target;
  if (target) {
    // Ensure MDUI v2 form controls sync their JS `value` property with HTML `value` attribute so floating labels lift properly
    for (const field of target.querySelectorAll<HTMLElement & { value?: string }>("mdui-text-field, mdui-select")) {
      const attrVal = field.getAttribute("value");
      if (attrVal !== null && field.value !== attrVal) {
        field.value = attrVal;
      }
    }
  }
  if (target?.id === "mail-list" || target?.id === "detail-pane") {
    const toggle = document.getElementById("nm-drawer-toggle") as HTMLInputElement | null;
    if (toggle) toggle.checked = false;
  }
});
