import { readFileSync } from "node:fs";
import { basename, resolve } from "node:path";
import nunjucks from "nunjucks";
import { defineConfig } from "vite-plus";

export default defineConfig({
  base: "/",
  plugins: [
    {
      // Inject shared `packages/ui-templates/src/templates/ceremony-form.html` at build/dev time (zero duplication, strict CSP)
      name: "nerdmail-shared-ceremony-form",
      transformIndexHtml(html) {
        const formPath = resolve(import.meta.dirname, "../packages/ui-templates/src/templates/ceremony-form.html");
        const formSrc = readFileSync(formPath, "utf8");
        const rendered = nunjucks.renderString(formSrc, {
          issueUrl: "/ceremony-api/issue",
          resultTarget: "#ceremony-result",
          resultTemplate: "result",
          showHolderPub: true,
          accountAddress: "alice@nerdmail.local",
          deviceLabel: "NerdMail Web",
          serverUrl: "http://localhost:5173",
          submitLabel: "授权此设备",
        });
        return html.replace("<!-- CEREMONY_FORM -->", rendered);
      },
    },
    {
      // Precompile `src/templates/*.html?njk` at build/dev time -> zero `new Function` / `eval` at runtime (strict CSP)
      name: "nerdmail-nunjucks-precompile",
      enforce: "pre",
      load(id) {
        if (!id.endsWith(".html?njk")) return null;
        const filePath = id.slice(0, -4);
        const name = basename(filePath, ".html");
        const src = readFileSync(filePath, "utf8");
        const compiled = nunjucks.precompileString(src, {
          name,
          wrapper: ((templates: Array<{ template: string }>) =>
            `export default (function() {\n${templates[0]?.template ?? "return {};"}\n})();`) as unknown as (
            templates: { name: string; template: string },
            opts: nunjucks.PrecompileOptions,
          ) => string,
        });
        return compiled;
      },
    },
    {
      name: "nerdmail-ceremony-sw-dev",
      configureServer(server) {
        server.middlewares.use((req, res, next) => {
          if (req.url?.startsWith("/src/sw/")) {
            res.setHeader("Service-Worker-Allowed", "/");
          }
          if (req.url?.startsWith("/ceremony-api/")) {
            res.statusCode = 503;
            res.setHeader("Content-Type", "application/json; charset=utf-8");
            res.end(JSON.stringify({ ok: false, message: "Ceremony Service Worker initializing..." }));
            return;
          }
          next();
        });
      },
    },
  ],
  build: {
    rollupOptions: {
      input: {
        main: resolve(import.meta.dirname, "index.html"),
        sw: resolve(import.meta.dirname, "src/sw/sw.ts"),
      },
      output: {
        entryFileNames: (chunkInfo) => (chunkInfo.name === "sw" ? "sw.js" : "assets/[name]-[hash].js"),
      },
    },
  },
  server: {
    port: 5175,
  },
});
