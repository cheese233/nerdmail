/// <reference path="./vite-env.d.ts" />
/**
 * Generic htmx 4 JSON-to-Nunjucks template adapter + vendor boot.
 * Automatically registers every `src/templates/*.html` file by basename (e.g. `mail-list.html` -> `mail-list`).
 * Zero application business logic lives here.
 */
import "mdui/mdui.css";
import "mdui";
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

function renderTemplate(templateName: string, jsonText: string): string {
  const source = templates.get(templateName) ?? document.getElementById(templateName)?.innerHTML;
  if (!source) {
    return `<mdui-card variant="outlined" style="padding:16px">Missing template "${templateName}"</mdui-card>`;
  }
  const data = jsonText.trim() ? JSON.parse(jsonText) : {};
  return env.renderString(source, data);
}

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
