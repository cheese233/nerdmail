import path from "node:path";
import { fileURLToPath } from "node:url";
import { cloudflare } from "@cloudflare/vite-plugin";
import { createServer, defineConfig, type Plugin } from "vite-plus";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webRootDir = path.resolve(__dirname, "../../apps/client/web");
const webConfigFile = path.resolve(webRootDir, "vite.config.ts");

function isWorkerPath(urlPath: string): boolean {
  return (
    urlPath === "/ws" ||
    urlPath === "/health" ||
    urlPath === "/openapi.yaml" ||
    urlPath === "/docs" ||
    urlPath.startsWith("/docs/") ||
    urlPath.startsWith("/api/") ||
    urlPath.startsWith("/.well-known/") ||
    urlPath.startsWith("/cdn-cgi/")
  );
}

/**
 * Dev-only embedded sub-Vite for `@nerdmail/web`:
 * - Keeps `apps/client/node_modules` completely isolated from `backend/node_modules`
 * - Serves Web PWA + Service Worker with native HMR on the same `:5173` origin as the Worker
 * - Never runs during `vp build`, so Worker build outputs ONLY `bundle/index.js`
 */
function embeddedWebClientPlugin(): Plugin {
  return {
    name: "nerdmail-embedded-web-client",
    apply: "serve",
    async configureServer(server) {
      const webVite = await createServer({
        root: webRootDir,
        configFile: webConfigFile,
        server: {
          middlewareMode: true,
        },
        appType: "spa",
      });

      server.httpServer?.once("close", () => {
        void webVite.close();
      });

      server.middlewares.use((req, res, next) => {
        const rawUrl = req.url ?? "/";
        const pathname = rawUrl.split("?")[0] ?? "/";
        if (isWorkerPath(pathname)) {
          next();
          return;
        }
        webVite.middlewares(req, res, next);
      });
    },
  };
}

export default defineConfig({
  publicDir: false,
  plugins: [embeddedWebClientPlugin(), cloudflare()],
});
