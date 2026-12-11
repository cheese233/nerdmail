import { DurableObject } from "cloudflare:workers";
import type { RealtimeEvent, RealtimeHubPort } from "@nerdmail/backend-core";

/**
 * WebSocket Hibernation Durable Object for `/ws` (§14.1):
 * pushes only object IDs and log heads (zero plaintext or secrets).
 */
export class RealtimeHubDO extends DurableObject {
  override async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (request.headers.get("upgrade")?.toLowerCase() === "websocket") {
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair) as [WebSocket, WebSocket];
      this.ctx.acceptWebSocket(server);
      return new Response(null, { status: 101, webSocket: client });
    }

    if (request.method === "POST" && url.pathname === "/broadcast") {
      const payload = await request.text();
      for (const ws of this.ctx.getWebSockets()) {
        try {
          ws.send(payload);
        } catch {
          // client disconnected
        }
      }
      return Response.json({ ok: true });
    }

    return new Response("not found", { status: 404 });
  }

  override async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    if (message === "ping") {
      ws.send("pong");
    }
  }

  override async webSocketClose(ws: WebSocket, code: number, reason: string): Promise<void> {
    ws.close(code, reason);
  }
}

export class DoRealtimeHubAdapter implements RealtimeHubPort {
  private readonly stub: DurableObjectStub;

  constructor(namespace: DurableObjectNamespace, accountKey = "global") {
    this.stub = namespace.get(namespace.idFromName(accountKey));
  }

  async broadcast(event: RealtimeEvent): Promise<void> {
    await this.stub.fetch(
      new Request("https://realtime.internal/broadcast", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(event),
      }),
    );
  }
}
