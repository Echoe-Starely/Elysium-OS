import { spawn } from "node:child_process";
import { request as requestHttp } from "node:http";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

const data = "/var/lib/elysium-preview";
const credential = join(data, "admin.json");
const binary = "/usr/local/bin/elysiumd";
const backendHost = "127.0.0.1";
const backendPort = 9080;
const setupPath = "/api/v1/auth/setup";
const legacySetupPath = "/api/v1/preview/setup";
const localHosts = new Set(["127.0.0.1:4176", "localhost:4176"]);
const forwardedHeaders = [
  "host", "origin", "cookie", "x-elysium-csrf", "accept", "content-type", "content-length",
];

let backend;
let backendReady;

export function isLocalPreviewHost(host) {
  return localHosts.has(host?.toLowerCase());
}

function json(response, status, body) {
  response.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  }).end(JSON.stringify(body));
}

async function awaitBackend(child) {
  const deadline = Date.now() + 5_000;
  while (Date.now() < deadline && backend === child) {
    try {
      const result = await fetch("http://127.0.0.1:9080/healthz", {
        signal: AbortSignal.timeout(500),
      });
      const health = result.ok && await result.json();
      if (health?.source === "mock" && health.authenticationEnabled) return;
    } catch {
      // The original daemon is still starting.
    }
    await delay(100);
  }
  child.kill();
  throw new Error("Preview backend failed to start");
}

function ensureBackend() {
  if (!backendReady) {
    const child = spawn(binary, [], {
      env: {
        ELYSIUMD_BIND: `${backendHost}:${backendPort}`,
        ELYSIUMD_SOURCE: "mock",
        ELYSIUMD_AUTH_CREDENTIAL: credential,
        ELYSIUMD_AUTH_SETUP: "1",
        ELYSIUMD_PACKAGE_PREVIEW: "1",
      },
      stdio: ["ignore", "inherit", "inherit"],
    });
    backend = child;
    const clear = () => {
      if (backend === child) {
        backend = undefined;
        backendReady = undefined;
      }
    };
    child.once("error", clear);
    child.once("exit", clear);
    backendReady = awaitBackend(child);
  }
  return backendReady;
}

export function stopPreviewBackend() {
  backend?.kill();
}

function proxy(request, response, url) {
  const pathname = url.pathname === legacySetupPath ? setupPath : url.pathname;
  const headers = Object.fromEntries(forwardedHeaders
    .filter((name) => request.headers[name] !== undefined)
    .map((name) => [name, request.headers[name]]));
  const upstream = requestHttp({
    hostname: backendHost, port: backendPort, path: pathname + url.search,
    method: request.method, headers, agent: false, timeout: 5_000,
  }, (incoming) => {
    const headers = { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" };
    for (const name of ["content-type", "content-length", "set-cookie"]) {
      if (incoming.headers[name] !== undefined) headers[name] = incoming.headers[name];
    }
    response.writeHead(incoming.statusCode, headers);
    incoming.on("error", () => response.destroy());
    incoming.pipe(response);
  });
  upstream.on("timeout", () => upstream.destroy(new Error("Preview backend timed out")));
  upstream.on("error", () => {
    if (response.headersSent) response.destroy();
    else json(response, 502, { error: "preview_backend_unavailable" });
  });
  response.on("close", () => upstream.destroy());
  request.pipe(upstream);
}

export async function handlePreviewRequest(request, response, url) {
  const { pathname } = url;
  if (pathname !== "/healthz" && pathname !== "/api" && !pathname.startsWith("/api/")) return false;
  try {
    if (request.headers["transfer-encoding"] || Number(request.headers["content-length"]) > 65_536) {
      json(response, 413, { error: "unsupported_request_body" });
    } else if (pathname === "/healthz" && request.method === "GET") {
      await ensureBackend();
      const status = await fetch(`http://${backendHost}:${backendPort}${setupPath}`, {
        signal: AbortSignal.timeout(2_000),
      });
      if (!status.ok) throw new Error("Preview setup status unavailable");
      const { setupRequired } = await status.json();
      json(response, 200, { status: "ok", setupRequired });
    } else {
      await ensureBackend();
      proxy(request, response, url);
    }
  } catch {
    json(response, 503, { error: "preview_backend_unavailable" });
  }
  return true;
}
