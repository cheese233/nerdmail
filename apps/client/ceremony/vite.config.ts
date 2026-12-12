import { resolve } from "node:path";
import { defineConfig } from "vite-plus";

export default defineConfig({
  base: "/",
  plugins: [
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
