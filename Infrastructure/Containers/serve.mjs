import { createServer } from "node:http";
import { readFile, stat } from "node:fs/promises";
import { extname, resolve, sep } from "node:path";
import { handlePreviewRequest, isLocalPreviewHost, stopPreviewBackend } from "./preview-backend.mjs";

const host = "0.0.0.0";
const port = 4176;
const root = resolve("dist");
const manifest = JSON.parse(await readFile(resolve(root, "console-manifest.json"), "utf8"));
const immutable = new Set(Object.values(manifest).map(entry => resolve(root, entry.file)));
const contentTypes = new Map([
  [".css", "text/css; charset=utf-8"],
  [".html", "text/html; charset=utf-8"],
  [".jpg", "image/jpeg"],
  [".js", "text/javascript; charset=utf-8"],
  [".json", "application/json; charset=utf-8"],
  [".svg", "image/svg+xml"],
  [".woff2", "font/woff2"],
]);

async function resolveAsset(pathname) {
  const normalized = decodeURIComponent(pathname).replace(/^\/+/, "");
  const candidate = resolve(root, normalized || "index.html");
  if (candidate !== root && !candidate.startsWith(`${root}${sep}`)) return null;

  try {
    if ((await stat(candidate)).isFile()) return candidate;
  } catch {
    // SPA routes intentionally fall back to the application shell.
  }

  return normalized.startsWith("assets/") ? null : resolve(root, "index.html");
}

const server = createServer(async (request, response) => {
  response.setHeader("X-Frame-Options", "DENY");
  response.setHeader("Referrer-Policy", "no-referrer");
  try {
    if (!isLocalPreviewHost(request.headers.host)) {
      response.writeHead(403).end("Local preview only");
      return;
    }
    const url = new URL(request.url ?? "/", "http://localhost:4176");
    if (await handlePreviewRequest(request, response, url)) return;
    const asset = await resolveAsset(url.pathname);
    if (!asset) {
      response.writeHead(404, { "Cache-Control": "no-store" }).end("Not found");
      return;
    }

    const body = await readFile(asset);
    response.writeHead(200, {
      "Cache-Control": immutable.has(asset) ? "private, max-age=31536000, immutable" : "no-store",
      "Content-Type": contentTypes.get(extname(asset)) ?? "application/octet-stream",
      "X-Content-Type-Options": "nosniff",
    });
    response.end(body);
  } catch {
    response.writeHead(500).end("Internal server error");
  }
});
server.listen(port, host, () => {
  console.log(`Elysium OS Console listening on http://${host}:${port}`);
});
process.once("SIGTERM", () => {
  stopPreviewBackend();
  server.close();
});
