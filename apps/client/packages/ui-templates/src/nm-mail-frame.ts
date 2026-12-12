/**
 * `<nm-mail-frame>` — Self-contained Web Component wrapping a sandboxed `<iframe srcdoc>`
 * that automatically mirrors the live MDUI v2 Material You theme & OS accent palette.
 */

function readMduiRgb(varName: string, fallback: string): string {
  const raw = getComputedStyle(document.documentElement).getPropertyValue(varName).trim();
  return raw ? `rgb(${raw})` : fallback;
}

function buildLiveMduiCss(): string {
  const root = document.documentElement;
  const isDark =
    root.classList.contains("mdui-theme-dark") ||
    (root.classList.contains("mdui-theme-auto") &&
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

export class NmMailFrameElement extends HTMLElement {
  static observedAttributes = ["body-html", "fallback-css"];

  private iframe: HTMLIFrameElement;
  private themeObserver: MutationObserver | null = null;
  private mediaQuery: MediaQueryList | null = null;
  private onMediaChange = () => this.scheduleRender();
  private rafId: number | null = null;

  constructor() {
    super();
    const shadow = this.attachShadow({ mode: "open" });
    const style = document.createElement("style");
    style.textContent = `
      :host { display: block; width: 100%; }
      iframe { width: 100%; min-height: clamp(280px, 55dvh, 520px); border: 0; border-radius: 8px; background: transparent; display: block; }
    `;
    this.iframe = document.createElement("iframe");
    this.iframe.setAttribute("sandbox", "allow-popups allow-popups-to-escape-sandbox");
    this.iframe.setAttribute("referrerpolicy", "no-referrer");
    this.iframe.setAttribute("title", "邮件正文");
    shadow.append(style, this.iframe);
  }

  connectedCallback(): void {
    this.themeObserver = new MutationObserver(() => this.scheduleRender());
    this.themeObserver.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["class", "style"],
    });
    this.mediaQuery = window.matchMedia("(prefers-color-scheme: dark)");
    this.mediaQuery.addEventListener("change", this.onMediaChange);
    this.scheduleRender();
  }

  disconnectedCallback(): void {
    this.themeObserver?.disconnect();
    this.themeObserver = null;
    this.mediaQuery?.removeEventListener("change", this.onMediaChange);
    this.mediaQuery = null;
    if (this.rafId !== null) {
      cancelAnimationFrame(this.rafId);
      this.rafId = null;
    }
  }

  attributeChangedCallback(): void {
    this.scheduleRender();
  }

  private scheduleRender(): void {
    if (this.rafId !== null) cancelAnimationFrame(this.rafId);
    this.rafId = requestAnimationFrame(() => {
      this.rafId = null;
      this.renderIframe();
    });
  }

  private renderIframe(): void {
    const bodyHtml = this.getAttribute("body-html") ?? "";
    const fallbackCss = this.getAttribute("fallback-css") ?? "";
    const liveCss = buildLiveMduiCss();
    const doc =
      `<!doctype html><html><head><meta charset="utf-8"><base target="_blank">` +
      `<style>${fallbackCss}</style><style id="nm-live-theme">${liveCss}</style>` +
      `</head><body>${bodyHtml}</body></html>`;
    if (this.iframe.srcdoc !== doc) {
      this.iframe.srcdoc = doc;
    }
  }
}

if (!customElements.get("nm-mail-frame")) {
  customElements.define("nm-mail-frame", NmMailFrameElement);
}
