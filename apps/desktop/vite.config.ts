import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { defineConfig } from "vite-plus";

const sharedIndexHtmlPath = resolve(import.meta.dirname, "../../packages/ui-templates/src/index.html");
const localIndexHtmlPath = resolve(import.meta.dirname, "index.html");

function syncSharedHtml() {
  const html = readFileSync(sharedIndexHtmlPath, "utf8").replace("./entry.ts", "/src/entry.ts");
  writeFileSync(localIndexHtmlPath, html, "utf8");
}

syncSharedHtml();

export default defineConfig({
  plugins: [
    {
      name: "nerdmail-desktop-shared-ui-template",
      configureServer(server) {
        server.watcher.add(sharedIndexHtmlPath);
        server.watcher.on("change", (file) => {
          if (resolve(file) === sharedIndexHtmlPath) {
            syncSharedHtml();
          }
        });
      },
    },
  ],
  clearScreen: false,
  server: {
    port: 1420,
    strictPort: true,
  },
});
