/**
 * `<nm-ceremony-launcher>` — Web Component for seamless, zero-copy-paste cross-origin
 * Ceremony handoff between `mail.<domain>` and `ceremony.mail.<domain>` via `window.open` + `postMessage`.
 * Enforces strict origin verification and a one-time 128-bit session nonce.
 */

function resolveCeremonyOrigin(configuredUrl?: string | null): string {
  const host = window.location.hostname;
  if (host === "localhost" || host === "127.0.0.1") {
    return configuredUrl?.trim() || "http://localhost:5175";
  }
  if (configuredUrl && /^https:\/\//i.test(configuredUrl.trim())) {
    return new URL(configuredUrl.trim()).origin;
  }
  return `${window.location.protocol}//ceremony.${host}`;
}

function toBase64Url(str: string): string {
  const bytes = new TextEncoder().encode(str);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function randomNonceHex(): string {
  const buf = new Uint8Array(16);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
}

export class NmCeremonyLauncherElement extends HTMLElement {
  private pendingNonce: string | null = null;
  private expectedOrigin: string | null = null;
  private popup: Window | null = null;
  private statusEl: HTMLSpanElement;

  private onMessage = async (evt: MessageEvent) => {
    if (!this.pendingNonce || !this.expectedOrigin) return;
    if (evt.origin !== this.expectedOrigin) return;
    const data = evt.data as { type?: string; nonce?: string; bundle?: unknown } | null;
    if (!data || data.type !== "nm:ceremony-bundle" || data.nonce !== this.pendingNonce || !data.bundle) {
      return;
    }

    // Consume nonce immediately (one-time)
    this.pendingNonce = null;
    this.popup?.close();
    this.popup = null;
    this.statusEl.textContent = "正在完成授权...";

    try {
      const body = new URLSearchParams({ bundleJson: JSON.stringify(data.bundle) });
      const res = await fetch("/local/ceremony/import", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: body.toString(),
      });
      const json = (await res.json()) as { ok?: boolean; message?: string };
      if (res.ok && json.ok) {
        this.statusEl.textContent = json.message ?? "授权成功";
        document.body.dispatchEvent(new CustomEvent("nm:refresh"));
      } else {
        this.statusEl.textContent = `导入失败：${json.message ?? res.status}`;
      }
    } catch (err) {
      this.statusEl.textContent = `导入失败：${err instanceof Error ? err.message : String(err)}`;
    }
  };

  constructor() {
    super();
    const shadow = this.attachShadow({ mode: "open" });
    const wrap = document.createElement("div");
    wrap.style.cssText = "display:flex;flex-wrap:wrap;align-items:center;gap:12px;";

    const btn = document.createElement("mdui-button");
    btn.setAttribute("variant", "filled");
    btn.setAttribute("icon", "vpn_key");
    btn.textContent = "前往安全页授权";
    btn.addEventListener("click", () => this.launch());

    this.statusEl = document.createElement("span");
    this.statusEl.style.cssText = "font-size:13px;opacity:0.85;";

    wrap.append(btn, this.statusEl);
    shadow.append(wrap);
  }

  connectedCallback(): void {
    window.addEventListener("message", this.onMessage);
  }

  disconnectedCallback(): void {
    window.removeEventListener("message", this.onMessage);
  }

  private launch(): void {
    const ceremonyOrigin = resolveCeremonyOrigin(this.getAttribute("ceremony-url"));
    const nonce = randomNonceHex();
    this.pendingNonce = nonce;
    this.expectedOrigin = ceremonyOrigin;

    const handoff = {
      nonce,
      returnOrigin: window.location.origin,
      holderEdPubHex: this.getAttribute("holder-pub") ?? "",
      holderKemPubHex: this.getAttribute("holder-kem-pub") ?? "",
      accountAddress: this.getAttribute("account-address") ?? "",
      serverUrl: this.getAttribute("server-url") ?? "",
      deviceLabel: `Browser (${navigator.platform || "Web"})`,
    };
    const url = `${ceremonyOrigin}/#handoff=${toBase64Url(JSON.stringify(handoff))}`;
    this.popup = window.open(url, "nerdmail-ceremony", "popup,width=680,height=820");
    this.statusEl.textContent = this.popup
      ? "已打开授权窗口，完成后将自动返回..."
      : "弹窗被浏览器拦截，请允许弹窗或展开下方手动导入";
  }
}

if (!customElements.get("nm-ceremony-launcher")) {
  customElements.define("nm-ceremony-launcher", NmCeremonyLauncherElement);
}
