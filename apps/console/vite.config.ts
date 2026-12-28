import { readFile } from "node:fs/promises";
import { defineConfig } from "vite";
import type { Plugin } from "vite";
import vue from "@vitejs/plugin-vue";

function capturedSnapshotPlugin(): Plugin | false {
  const snapshotPath = process.env.ELYSIUM_OS_CAPTURED_SNAPSHOT?.trim();
  if (!snapshotPath) return false;

  return {
    name: "elysium-captured-system-snapshot",
    apply: "serve",
    configureServer(server) {
      server.middlewares.use(async (request, response, next) => {
        const pathname = new URL(request.url ?? "/", "http://localhost").pathname;
        if (pathname !== "/api/v1/system/snapshot") {
          next();
          return;
        }
        if (request.method !== "GET") {
          response.statusCode = 405;
          response.setHeader("Allow", "GET");
          response.end();
          return;
        }

        try {
          const snapshotJson = await readFile(snapshotPath, "utf8");
          JSON.parse(snapshotJson);
          response.statusCode = 200;
          response.setHeader("Cache-Control", "no-store");
          response.setHeader("Content-Type", "application/json; charset=utf-8");
          response.end(snapshotJson);
        } catch (error) {
          if ((error as NodeJS.ErrnoException).code === "ENOENT") {
            next();
            return;
          }
          server.config.logger.error(`Cannot serve captured system snapshot: ${String(error)}`);
          response.statusCode = 500;
          response.setHeader("Content-Type", "application/json; charset=utf-8");
          response.end(JSON.stringify({ message: "本地实机快照无法读取" }));
        }
      });
    },
  };
}

export default defineConfig({
  base: "./",
  build: {
    // Ship one stylesheet so the first visit to a secondary page cannot
    // briefly render without its styles. Only the page code loads on demand.
    cssCodeSplit: false,
    manifest: "console-manifest.json",
    rolldownOptions: {
      output: {
        chunkFileNames: "assets/console-pages-[hash:8].js",
        assetFileNames: asset => asset.names.some(name => name.endsWith(".css"))
          ? "assets/index-[hash:8].css"
          : "assets/[name]-[hash:8][extname]",
      },
    },
  },
  plugins: [
    capturedSnapshotPlugin(),
    vue({
      template: {
        compilerOptions: {
          isCustomElement: (tag) => tag.startsWith("eu-"),
        },
      },
    }),
  ],
  clearScreen: false,
  server: {
    host: "127.0.0.1",
    port: 4175,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:9080",
      },
    },
    strictPort: true,
  },
  preview: {
    host: "127.0.0.1",
    port: 4176,
    strictPort: true,
  },
});
