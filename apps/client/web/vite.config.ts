import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { defineConfig } from "vite-plus";

const sharedIndexHtmlPath = resolve(import.meta.dirname, "../packages/ui-templates/src/index.html");
const localIndexHtmlPath = resolve(import.meta.dirname, "index.html");

function syncSharedHtml() {
  const html = readFileSync(sharedIndexHtmlPath, "utf8")
    .replace("./entry.ts", "/src/entry.ts")
    .replace(
      "</head>",
      '    <link rel="manifest" href="/manifest.webmanifest" />\n    <link rel="icon" type="image/svg+xml" href="/icon.svg" />\n  </head>',
    );
  writeFileSync(localIndexHtmlPath, html, "utf8");
}

syncSharedHtml();

export default defineConfig({
  plugins: [
    {
      name: "nerdmail-shared-ui-template",
      configureServer(server) {
        server.watcher.add(sharedIndexHtmlPath);
        server.watcher.on("change", (file) => {
          if (resolve(file) === sharedIndexHtmlPath) {
            syncSharedHtml();
          }
        });
        server.middlewares.use((req, res, next) => {
          if (req.url?.startsWith("/src/sw/")) {
            res.setHeader("Service-Worker-Allowed", "/");
          }
          // Never fall back to index.html for /local/* if SW hasn't claimed yet
          if (req.url?.startsWith("/local/")) {
            res.statusCode = 503;
            res.setHeader("Content-Type", "application/json; charset=utf-8");
            res.end(JSON.stringify({ ok: false, message: "Service Worker initializing..." }));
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
        main: localIndexHtmlPath,
        sw: resolve(import.meta.dirname, "src/sw/sw.ts"),
      },
      output: {
        entryFileNames: (chunkInfo) => (chunkInfo.name === "sw" ? "sw.js" : "assets/[name]-[hash].js"),
      },
    },
  },
  server: {
    port: 5174,
  },
});
