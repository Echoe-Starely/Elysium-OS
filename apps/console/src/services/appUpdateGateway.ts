import { authGateway, GatewayHttpError } from "./authGateway";

export const repositories = {
  world: "Echoe-Starely/Elysium-World",
  chat: "Echoe-Starely/Elysium-Chat",
} as const;
export type AppId = keyof typeof repositories;
export type AppUpdateAction = "read" | "check" | "install";
type Offer = { version: string; bytes: number; id: string };
type UpdateResponse = {
  schemaVersion: 1; app: AppId; repository: string; os: number;
  version: string | null; builtin?: boolean; pendingRestart: boolean;
} & (
  { state: "available"; offer: Offer } |
  { state: "installed" | "current" | "unpublished"; offer: null }
);
export type AppUpdate = UpdateResponse & { version: string; builtin: boolean; legacy: boolean };

// r1276 bundled both apps and shipped their same-code release before independent versioning.
const firstRelease = "1.0.0-r1276.1";
const appVersion = (v: string | null) => v === null || v === firstRelease ? "1.0.0" : v;
function version(v: unknown, legacy: boolean) {
  if (legacy && v === firstRelease) return true;
  if (typeof v !== "string" || v.length > 32) return false;
  const parts = v.split(".");
  return parts.length === 3 && parts.every(part => /^(?:0|[1-9]\d{0,9})$/.test(part) && Number(part) <= 0xffffffff);
}
const selection = (s: unknown) => typeof s === "string" && /^[a-f0-9]{64}$/.test(s);
const validSize = (app: AppId, bytes: number) =>
  Number.isSafeInteger(bytes) && bytes > 0 && bytes <= (app === "chat" ? 16 : 64) * 1024 ** 2;

export function validUpdate(v: unknown, app: AppId): v is UpdateResponse {
  if (!v || typeof v !== "object") return false;
  const x = v as Partial<UpdateResponse>;
  const legacy = x.builtin === undefined && x.os === 1276;
  if (x.schemaVersion !== 1 || x.app !== app || x.repository !== repositories[app]
    || !Number.isSafeInteger(x.os) || (x.os ?? 0) <= 0 || typeof x.pendingRestart !== "boolean"
    || (!legacy && typeof x.builtin !== "boolean")
    || !(version(x.version, legacy) || (legacy && x.version === null))
    || (x.pendingRestart && (x.builtin || !x.version || x.state !== "installed"))) return false;
  if (x.state === "available") {
    const o = x.offer;
    return !!o && version(o.version, legacy) && selection(o.id) && validSize(app, o.bytes);
  }
  return ["installed", "current", "unpublished"].includes(x.state ?? "") && x.offer === null;
}

function normalize(data: UpdateResponse): AppUpdate {
  const version = appVersion(data.version);
  const current = { ...data, version, builtin: data.builtin ?? data.version === null, legacy: data.builtin === undefined };
  if (!current.offer) return current;
  const candidate = appVersion(current.offer.version);
  const installed = version.split(".").map(Number);
  const next = candidate.split(".").map(Number);
  const differing = next.findIndex((part, index) => part !== installed[index]);
  if (differing < 0 || next[differing] < installed[differing]) {
    return { ...current, state: "current", offer: null };
  }
  return { ...current, offer: { ...current.offer, version: candidate } };
}

export async function requestAppUpdate(
  app: AppId, action: AppUpdateAction, id?: string,
): Promise<AppUpdate> {
  const read = action === "read";
  if (!Object.hasOwn(repositories, app) || (action === "install" && !selection(id))) {
    throw new Error("Invalid app selection");
  }
  const data = await exchange(app + (read ? "" : "/" + action),
    read ? undefined : action === "install" ? { id } : {}, read ? 10_000 : action === "check" ? 32_000 : 480_000);
  if (!validUpdate(data, app) || (action === "check" ? data.state === "installed" : data.state !== "installed")
    || (action === "install" && (data.builtin || !data.version))) throw new Error("Invalid application update response");
  return normalize(data);
}

type JobAction = Exclude<AppUpdateAction, "read">;
type JobRequest =
  | { action: "check"; apps: { app: AppId }[] }
  | { action: "install"; apps: { app: AppId; id: string }[] };
const checkPhases = ["queued", "checking", "done", "failed"] as const;
const installPhases = [...checkPhases, "downloading", "verifying", "waiting", "installing", "cancelling", "cancelled"] as const;
export type AppJob = {
  app: AppId; jobId: string; action: JobAction; phase: typeof installPhases[number];
  downloadedBytes?: number; totalBytes?: number;
  result: AppUpdate | null; error: string | null;
};
export type CancelTarget = { app: AppId; jobId: string };

// Progress is optional on older gateways. A missing or inconsistent counter
// must not hide this job's phase or another app's installation result.
export function downloadProgress(job?: AppJob) {
  if (job?.action !== "install" || job.phase !== "downloading") return;
  const { downloadedBytes: received, totalBytes: total } = job;
  if (total !== undefined && validSize(job.app, total) && received !== undefined
    && Number.isSafeInteger(received) && received >= 0 && received <= total) {
    return { received, total, percent: Math.floor(100 * received / total) };
  }
}

function parseJob(value: unknown): AppJob {
  const job = value as AppJob;
  if (typeof job?.app === "string" && Object.hasOwn(repositories, job.app)
    && typeof job.jobId === "string" && job.jobId.length > 0 && job.jobId.length <= 128
    && (job.action === "check" || job.action === "install")
    && (job.action === "check" ? checkPhases : installPhases).some(phase => phase === job.phase)) {
    if (job.phase === "done") {
      const result = job.result;
      if (job.error === null && validUpdate(result, job.app) && (job.action === "check"
        ? result.state !== "installed"
        : result.state === "installed" && !result.builtin && result.version)) {
        return { ...job, result: normalize(result) };
      }
    } else if (job.phase === "failed") {
      if (job.result === null && typeof job.error === "string" && /^[a-z_]{1,64}$/.test(job.error)) return job;
    } else if (job.phase === "cancelled") {
      if (job.action === "install" && job.result === null && job.error === null) return job;
    } else if (job.result === null && job.error === null) return job;
  }
  throw new Error("Invalid application update job");
}

function parseQueue(data: unknown): AppJob[] {
  const response = data as {schemaVersion?: unknown; jobs?: unknown};
  if (response?.schemaVersion !== 1 || !Array.isArray(response.jobs)) throw new Error("Invalid application update queue");
  const jobs = response.jobs.map(parseJob);
  const byApp = new Map(jobs.map(job => [job.app, job]));
  if (byApp.size !== jobs.length || new Set(jobs.map(job => job.jobId)).size !== jobs.length) {
    throw new Error("Unexpected application update job");
  }
  return jobs;
}

export async function appJobs(request?: JobRequest): Promise<AppJob[]> {
  if (request) {
    const { action, apps } = request;
    const names = new Set(apps.map(item => item.app));
    if ((action !== "check" && action !== "install") || !apps.length || names.size !== apps.length
      || apps.some(item => !Object.hasOwn(repositories, item.app)
        || (action === "install" ? !("id" in item && selection(item.id)) : "id" in item))) {
      throw new Error("Invalid application update selection");
    }
  }
  const response = await exchange("jobs", request, 10_000);
  const jobs = parseQueue(response);
  const byApp = new Map(jobs.map(job => [job.app, job]));
  if (request?.apps.some(item => byApp.get(item.app)?.action !== request.action)) {
    throw new Error("Unexpected application update job");
  }
  return jobs;
}

export async function cancelAppJobs(targets: CancelTarget[]): Promise<AppJob[]> {
  const names = new Set(targets.map(item => item.app));
  if (!targets.length || targets.length > Object.keys(repositories).length || names.size !== targets.length
    || targets.some(item => !Object.hasOwn(repositories, item.app)
      || typeof item.jobId !== "string" || !/^[A-Za-z0-9_-]{1,128}$/.test(item.jobId))) {
    throw new Error("Invalid application update cancellation");
  }
  const response = await exchange("jobs/cancel", {
    jobs: targets.map(item => ({ app: item.app, jobId: item.jobId })),
  }, 10_000);
  const jobs = parseQueue(response);
  const byApp = new Map(jobs.map(job => [job.app, job]));
  if (targets.some(item => byApp.get(item.app)?.jobId !== item.jobId || byApp.get(item.app)?.action !== "install")) {
    throw new Error("Unexpected application update cancellation result");
  }
  return jobs;
}

async function exchange(path: string, body: object | undefined, timeout: number) {
  const headers = new Headers({ Accept: "application/json" });
  const read = !body;
  if (!read) {
    const csrf = authGateway.csrfToken();
    if (!csrf) throw new GatewayHttpError("Missing session token", 401, "authentication_required");
    headers.set("Content-Type", "application/json");
    headers.set("X-Elysium-CSRF", csrf);
  }
  const response = await fetch("/api/v1/ecosystem/updates/" + path, {
    method: read ? "GET" : "POST", headers, credentials: "same-origin", cache: "no-store",
    body: JSON.stringify(body), signal: AbortSignal.timeout(timeout),
    keepalive: !read && (path === "jobs" || path === "jobs/cancel"),
  });
  const data: unknown = await response.json().catch(() => null);
  if (!response.ok) {
    const code = data && typeof data === "object" && "error" in data && typeof data.error === "string" ? data.error : null;
    throw new GatewayHttpError("Application update request failed", response.status, code);
  }
  return data;
}
