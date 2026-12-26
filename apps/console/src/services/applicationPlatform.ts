import { authGateway, GatewayHttpError } from "./authGateway";

export interface Application {
  id: string;
  name: string;
  version: string;
  repository: string;
  sha256: string;
  native: boolean;
  icons?: Array<"light"|"dark">;
  permissions: string[];
}
export interface RunningApp extends Application { enabled: boolean; running: boolean }
export type Action = "check" | "update" | "start" | "stop" | "uninstall";

async function request(path: string, payload?: File | object) {
  const init: RequestInit = { credentials: "same-origin", cache: "no-store", redirect: "error" };
  if (payload) {
    const token = authGateway.csrfToken();
    if (!token) throw new GatewayHttpError("", 401, "session_expired");
    init.method = "POST";
    init.headers = {
      "Content-Type": payload instanceof File ? "application/octet-stream" : "application/json",
      "X-Elysium-CSRF": token,
    };
    init.body = payload instanceof File ? payload : JSON.stringify(payload);
  }
  init.signal = AbortSignal.timeout(path.endsWith("/request") ? 10_000 : payload ? 240_000 : 15_000);
  const res = await fetch("/api/v1/apps" + path, init);
  if (!res.ok) {
    const info = await res.json().catch(() => ({}));
    throw new GatewayHttpError("", res.status, info.error ?? null);
  }
  return res;
}
const idPath = (id: string) => {
  if (!/^[a-z][a-z0-9-]{0,38}[a-z0-9]$/.test(id) || id === "world" || id === "chat") throw new Error("invalid app");
  return "/" + id + "/";
};
export const applicationPlatform = {
  async pendingBundles(): Promise<string[]> {
    const { bundledApps } = await (await request("")).json();
    return ["World", "Chat"].filter(name => bundledApps?.[name.toLowerCase()]?.ready === false);
  },
  async list(): Promise<RunningApp[]> {
    const { applications, api } = await (await request("")).json();
    if (api !== 1 || !Array.isArray(applications)) throw new Error("unsupported application API");
    return applications;
  },
  async upload(file: File, step: "inspect" | "install"): Promise<Application> {
    if (!file.size || file.size > 72 * 1024 * 1024) throw new GatewayHttpError("", 422, "invalid_size");
    return (await request("/" + step, file)).json();
  },
  async manage(app: Application, action: Action): Promise<Application | { current: true } | { ok: true }> {
    return (await request(idPath(app.id) + action, { sha256: app.sha256 })).json();
  },
  async view(id: string) {
    const html = await (await request(idPath(id) + "ui")).text();
    // srcdoc starts with its own CSP. No credentials are exposed to the embedded page.
    return `<!doctype html><meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"><meta name="color-scheme" content="light dark">` + html;
  },
  async send(id: string, body: object) {
    if (new TextEncoder().encode(JSON.stringify(body)).length > 65536) throw new Error("payload too large");
    return (await request(idPath(id) + "request", body)).json();
  },
};
