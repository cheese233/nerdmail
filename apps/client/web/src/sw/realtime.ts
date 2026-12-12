/**
 * Browser Service Worker `/ws` realtime bridge -> SSE fan-out for `/local/events`.
 */

export type RealtimeListener = (eventName: string, dataJson: string) => void;

export class SwRealtimeHub {
  private listeners = new Set<RealtimeListener>();
  private ws: WebSocket | null = null;
  private currentUrl = "";
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private backoffMs = 2000;
  private onStateChange?: (online: boolean) => void;

  constructor(onStateChange?: (online: boolean) => void) {
    this.onStateChange = onStateChange;
  }

  subscribe(fn: RealtimeListener): () => void {
    this.listeners.add(fn);
    return () => {
      this.listeners.delete(fn);
    };
  }

  emit(eventName: string, payload: unknown): void {
    const json = JSON.stringify(payload);
    for (const fn of this.listeners) {
      fn(eventName, json);
    }
  }

  ensureConnected(serverUrl: string, offlineMode: boolean): void {
    if (offlineMode || typeof WebSocket === "undefined") {
      this.disconnect();
      return;
    }
    const wsUrl = serverUrl
      .replace(/\/$/, "")
      .replace(/^https:\/\//i, "wss://")
      .replace(/^http:\/\//i, "ws://") + "/ws";

    if (this.ws && this.currentUrl === wsUrl && this.ws.readyState <= WebSocket.OPEN) {
      return;
    }
    this.disconnect();
    this.currentUrl = wsUrl;
    this.connect();
  }

  private connect(): void {
    if (!this.currentUrl || typeof WebSocket === "undefined") return;
    try {
      const ws = new WebSocket(this.currentUrl);
      this.ws = ws;
      ws.addEventListener("open", () => {
        this.backoffMs = 2000;
        this.onStateChange?.(true);
        this.emit("status", { online: true });
      });
      ws.addEventListener("message", (evt) => {
        if (typeof evt.data !== "string") return;
        try {
          const parsed = JSON.parse(evt.data) as { type?: string };
          this.emit(parsed.type ?? "sync", parsed);
        } catch {
          // ignore non-JSON frames
        }
      });
      ws.addEventListener("close", () => {
        this.ws = null;
        this.onStateChange?.(false);
        this.emit("status", { online: false });
        this.scheduleReconnect();
      });
      ws.addEventListener("error", () => {
        ws.close();
      });
    } catch {
      this.onStateChange?.(false);
      this.scheduleReconnect();
    }
  }

  private scheduleReconnect(): void {
    if (this.reconnectTimer || !this.currentUrl) return;
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this.backoffMs = Math.min(30_000, this.backoffMs * 2);
      this.connect();
    }, this.backoffMs);
  }

  disconnect(): void {
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.ws) {
      this.ws.close();
      this.ws = null;
    }
    this.currentUrl = "";
  }
}
