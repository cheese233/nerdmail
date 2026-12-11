// Tauri host-level initialization_script (injected by Rust, NOT frontend app code).
// Hooks htmx 4's `htmx:config:request` and overrides ONLY `ctx.fetch` for `/local/*`
// without mutating global `window.fetch` and without opening any local TCP port.
(function () {
  if (typeof window === "undefined") return;

  async function tauriLocalFetch(input, init) {
    const tauri = window.__TAURI_INTERNALS__;
    if (!tauri || typeof tauri.invoke !== "function") {
      return window.fetch(input, init);
    }

    const url = typeof input === "string" ? input : input.url;
    const parsed = new URL(url, window.location.origin);
    const pathAndQuery = parsed.pathname + parsed.search;
    const method = (init && init.method) || (typeof input !== "string" && input.method) || "GET";

    const headerPairs = [];
    const rawHeaders = (init && init.headers) || (typeof input !== "string" && input.headers);
    if (rawHeaders) {
      new Headers(rawHeaders).forEach((value, key) => {
        headerPairs.push([key, value]);
      });
    }

    let bodyBytes = null;
    if (init && init.body != null) {
      if (typeof init.body === "string") {
        bodyBytes = Array.from(new TextEncoder().encode(init.body));
      } else if (init.body instanceof URLSearchParams) {
        bodyBytes = Array.from(new TextEncoder().encode(init.body.toString()));
        headerPairs.push(["content-type", "application/x-www-form-urlencoded"]);
      } else if (init.body instanceof FormData) {
        const params = new URLSearchParams();
        init.body.forEach((v, k) => params.append(k, String(v)));
        bodyBytes = Array.from(new TextEncoder().encode(params.toString()));
        headerPairs.push(["content-type", "application/x-www-form-urlencoded"]);
      } else if (init.body instanceof Uint8Array) {
        bodyBytes = Array.from(init.body);
      } else if (init.body instanceof ArrayBuffer) {
        bodyBytes = Array.from(new Uint8Array(init.body));
      }
    }

    const res = await tauri.invoke("local_fetch", {
      req: {
        method,
        path: pathAndQuery,
        headers: headerPairs,
        body: bodyBytes,
      },
    });

    const respHeaders = new Headers();
    for (const [k, v] of res.headers || []) {
      respHeaders.append(k, v);
    }
    return new Response(new Uint8Array(res.body || []), {
      status: res.status || 200,
      headers: respHeaders,
    });
  }

  document.addEventListener("htmx:config:request", function (evt) {
    const ctx = evt && evt.detail && evt.detail.ctx;
    if (!ctx || !ctx.request || !ctx.request.action) return;
    const action = String(ctx.request.action);
    if (action.startsWith("/local/")) {
      ctx.fetch = tauriLocalFetch;
    }
  });

  // Forward Tauri `nm:realtime` push events (from Rust /ws subscriber) to htmx `nm:refresh`
  const tauri = window.__TAURI_INTERNALS__;
  if (tauri && typeof tauri.transformCallback === "function" && typeof tauri.invoke === "function") {
    const handlerId = tauri.transformCallback(function () {
      if (document.body) {
        document.body.dispatchEvent(new CustomEvent("nm:refresh"));
      }
    });
    tauri
      .invoke("plugin:event|listen", {
        event: "nm:realtime",
        target: { kind: "Any" },
        handler: handlerId,
      })
      .catch(function () {});
  }
})();
