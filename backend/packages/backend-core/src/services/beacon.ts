import { hexDecode, hexEncode, type EvidenceAnchor } from "@nerdmail/nmproto";
import type { CachePort } from "../ports/index.ts";

interface BeaconHeadResponse {
  data?: {
    root?: string;
    header?: {
      message?: {
        slot?: string;
      };
    };
  };
}

async function fetchSingleHead(
  endpoint: string,
  fetchFn: typeof fetch,
  timeoutMs: number,
): Promise<{ slot: number; rootHex: string } | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const url = `${endpoint.replace(/\/+$/, "")}/eth/v1/beacon/headers/head`;
    const res = await fetchFn(url, {
      headers: { accept: "application/json" },
      signal: controller.signal,
    });
    if (!res.ok) return null;
    const json = (await res.json()) as BeaconHeadResponse;
    const slotStr = json.data?.header?.message?.slot;
    const rootStr = json.data?.root;
    if (!slotStr || !rootStr) return null;
    const slot = Number.parseInt(slotStr, 10);
    if (!Number.isInteger(slot) || slot < 0) return null;
    const cleanRoot = rootStr.replace(/^0x/i, "").toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(cleanRoot)) return null;
    return { slot, rootHex: cleanRoot };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * §15.1 Beacon anchor fetcher: concurrent GET across >= 3 endpoints with 1 s timeout,
 * requiring 2-of-3 agreement on {slot, root} and -1 <= workerSlot - slot <= 4.
 */
export async function fetchConsensusAnchor(
  endpoints: readonly string[],
  workerSlot: number,
  fetchFn: typeof fetch = fetch,
): Promise<EvidenceAnchor | null> {
  if (endpoints.length < 3) return null;
  const results = await Promise.all(
    endpoints.slice(0, 3).map((ep) => fetchSingleHead(ep, fetchFn, 1000)),
  );

  const counts = new Map<string, { count: number; slot: number; rootHex: string }>();
  for (const r of results) {
    if (!r) continue;
    const diff = workerSlot - r.slot;
    if (diff < -1 || diff > 4) continue;
    const key = `${r.slot}:${r.rootHex}`;
    const prev = counts.get(key);
    if (prev) {
      prev.count++;
    } else {
      counts.set(key, { count: 1, slot: r.slot, rootHex: r.rootHex });
    }
  }

  for (const entry of counts.values()) {
    if (entry.count >= 2) {
      return {
        slot: entry.slot,
        root: hexDecode(entry.rootHex),
      };
    }
  }
  return null;
}

/** Cached proxy for /api/beacon/* (§14.1, §15.2). */
export async function proxyBeaconRequest(
  endpoints: readonly string[],
  request: Request,
  beaconSubpath: string,
  cache?: CachePort,
  fetchFn: typeof fetch = fetch,
): Promise<Response> {
  if (cache) {
    const cached = await cache.match(request);
    if (cached) return cached;
  }

  const normalizedSubpath = beaconSubpath.startsWith("/") ? beaconSubpath : `/${beaconSubpath}`;
  for (const endpoint of endpoints) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3000);
    try {
      const targetUrl = `${endpoint.replace(/\/+$/, "")}${normalizedSubpath}`;
      const upstream = await fetchFn(targetUrl, {
        headers: {
          accept: request.headers.get("accept") ?? "application/json",
        },
        signal: controller.signal,
      });
      if (!upstream.ok) continue;

      const body = await upstream.arrayBuffer();
      const headers = new Headers();
      headers.set(
        "content-type",
        upstream.headers.get("content-type") ?? "application/json; charset=utf-8",
      );
      const ethVersion = upstream.headers.get("eth-consensus-version");
      if (ethVersion) headers.set("eth-consensus-version", ethVersion);
      headers.set("cache-control", "public, max-age=12");

      const response = new Response(body, { status: 200, headers });
      if (cache) {
        await cache.put(request, response.clone());
      }
      return response;
    } catch {
      // try next beacon endpoint
    } finally {
      clearTimeout(timer);
    }
  }

  return new Response(JSON.stringify({ ok: false, err: "beacon upstream unavailable" }), {
    status: 502,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

export function anchorToJson(anchor: EvidenceAnchor | null): { slot: number; root: string } | null {
  return anchor ? { slot: anchor.slot, root: hexEncode(anchor.root) } : null;
}
