export type SystemUpdatePhase =
  | "unsupported" | "idle" | "preparing" | "interrupted" | "prepared"
  | "awaitingBoot" | "trial" | "confirmed" | "inconsistent";
export type SystemUpdateIssue =
  | "previewHasNoSystemSlots" | "liveSourceRequired" | "platformUnsupported"
  | "abLayoutUnavailable" | "recordMismatch" | "preparationInterrupted" | "bootOutcomeNotObserved";
export interface InstalledSystemVersion {
  version: string;
  releaseCounter: string;
  slot: "A" | "B" | "system";
}
export interface SystemUpdateOperation {
  version: string;
  releaseCounter: string;
  sourceSlot: InstalledSystemVersion["slot"];
  candidateSlot: InstalledSystemVersion["slot"];
  recordedPhase: "preparing" | "prepared" | "armed" | "confirmed";
  manifestSha256: string;
}
export interface SystemUpdateSnapshot {
  schemaVersion: 1;
  source: "mock" | "openwrt";
  observedAtEpochSeconds: number;
  readOnly: true;
  writeEnabled: boolean;
  available: boolean;
  environment: "preview" | "developmentAb" | "singleSystem" | "unsupported";
  phase: SystemUpdatePhase;
  busy: boolean;
  current: InstalledSystemVersion | null;
  operation: SystemUpdateOperation | null;
  issues: SystemUpdateIssue[];
}
export interface StagedSystemUpdate {
  schemaVersion: 1;
  status: "staged";
  version: string;
  releaseCounter: string;
  manifestSha256: string;
  bytes: number;
}
export type SystemUpdateAction = "download" | "install" | "prepare" | "schedule" | "cancel" | "restart";
export type SystemDownloadRoute = "world" | "direct";
export interface RemoteSystemRelease {
  version: string;
  releaseCounter: string;
  manifestSha256: string;
  bytes: number;
}
export interface SystemReleaseSnapshot {
  schemaVersion: 1;
  state: "available" | "upToDate" | "unavailable";
  release: RemoteSystemRelease | null;
  error: "remote_release_unavailable" | null;
}
export interface SystemUpdateTask {
  id: string;
  action: SystemUpdateAction;
  manifestSha256: string;
  downloadedBytes?: number;
  totalBytes?: number;
  transfer?: {
    phase: "connecting" | "downloading" | "paused" | "cancelling" | "verifying";
    route: SystemDownloadRoute;
    interrupted?: true;
    bytesPerSecond: number | null;
    etaSeconds: number | null;
  };
  state: "accepted" | "running" | "succeeded" | "failed" | "cancelled";
  error: "submission_not_delivered" | "system_update_action_refused" | "update_storage_full"
    | "system_update_task_busy" | "update_storage_unavailable" | "staged_update_changed" | "network_update_pending"
    | "invalid_update_bundle" | "application_state_invalid" | "update_upload_interrupted" | "update_transfer_failed" | null;
}
export interface AvailableSystemUpdate extends StagedSystemUpdate {
  canPrepare: boolean;
}
const phases: readonly string[] = ["unsupported", "idle", "preparing", "interrupted", "prepared", "awaitingBoot", "trial", "confirmed", "inconsistent"];
const issues: readonly string[] = ["previewHasNoSystemSlots", "liveSourceRequired", "platformUnsupported", "abLayoutUnavailable", "recordMismatch", "preparationInterrupted", "bootOutcomeNotObserved"];
function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
function keys(value: Record<string, unknown>, allowed: readonly string[]): boolean {
  return Object.keys(value).length === allowed.length && Object.keys(value).every((key) => allowed.includes(key));
}
function version(value: unknown): value is string {
  return typeof value === "string" && /^[A-Za-z0-9.+_-]{1,64}$/.test(value);
}
function counter(value: unknown): value is string {
  return typeof value === "string" && /^[1-9][0-9]{0,19}$/.test(value)
    && (value.length < 20 || value <= "18446744073709551615");
}
// Transport bounds mirror the signed formats. The installer checks the actual
// system partition and free Data space before accepting a candidate.
const MiB = 1024 ** 2;
const minSystemBytes = 512 * MiB;
const maxBundleBytes = 32 * 1024 * MiB + 20 * MiB + 16 * 1024 + 76;
const maxImageBytes = 64 * 1024 * MiB;

export function isStagedSystemUpdate(value: unknown): value is StagedSystemUpdate {
  return record(value) && keys(value, ["schemaVersion", "status", "version", "releaseCounter", "manifestSha256", "bytes"])
    && value.schemaVersion === 1 && value.status === "staged"
    && version(value.version) && counter(value.releaseCounter)
    && typeof value.manifestSha256 === "string" && /^[a-f0-9]{64}$/.test(value.manifestSha256)
    && typeof value.bytes === "number" && Number.isSafeInteger(value.bytes)
    && value.bytes > minSystemBytes
    && (value.bytes <= maxBundleBytes || (value.bytes <= maxImageBytes && value.bytes % 512 === 0));
}
export function isAvailableSystemUpdate(value: unknown): value is AvailableSystemUpdate {
  if (!record(value) || typeof value.canPrepare !== "boolean") return false;
  const { canPrepare: _canPrepare, ...upload } = value;
  return isStagedSystemUpdate(upload);
}
export function isSystemUpdateTask(value: unknown): value is SystemUpdateTask {
  const base = ["id", "action", "manifestSha256", "state", "error"];
  if (!record(value)) return false;
  if ("transfer" in value) {
    const transfer = value.transfer;
    if (value.action !== "download" || value.state !== "running" || !record(transfer)) return false;
    const fields = ["phase", "route", "bytesPerSecond", "etaSeconds"];
    if ("interrupted" in transfer) {
      if (transfer.phase !== "paused" || transfer.interrupted !== true) return false;
      fields.push("interrupted");
    }
    if (!keys(transfer, fields)
      || !["connecting", "downloading", "paused", "cancelling", "verifying"].includes(transfer.phase as string)
      || (transfer.route !== "world" && transfer.route !== "direct")) return false;
    const { bytesPerSecond, etaSeconds } = transfer;
    const count = (n: unknown) => typeof n === "number" && Number.isSafeInteger(n) && n >= 0;
    if (transfer.phase === "downloading") {
      if (!("totalBytes" in value) || (bytesPerSecond !== null && !count(bytesPerSecond))
        || (bytesPerSecond ? !count(etaSeconds) : etaSeconds !== null)) return false;
    } else if (bytesPerSecond !== null || etaSeconds !== null) return false;
    base.push("transfer");
  }
  if ((!keys(value, base) && !keys(value, [...base, "downloadedBytes", "totalBytes"]))
    || typeof value.id !== "string" || !/^[a-f0-9]{64}$/.test(value.id)
    || typeof value.manifestSha256 !== "string" || !/^[a-f0-9]{64}$/.test(value.manifestSha256)
    || !["download", "install", "prepare", "schedule", "cancel", "restart"].includes(value.action as string)
    || !["accepted", "running", "succeeded", "failed", "cancelled"].includes(value.state as string)
    || (value.state === "cancelled" && value.action !== "download")) return false;
  if ("downloadedBytes" in value || "totalBytes" in value) {
    if (value.action !== "download" || value.state !== "running"
      || typeof value.downloadedBytes !== "number" || typeof value.totalBytes !== "number"
      || !Number.isSafeInteger(value.downloadedBytes) || !Number.isSafeInteger(value.totalBytes)
      || value.totalBytes <= 0 || value.downloadedBytes < 0 || value.downloadedBytes > value.totalBytes) return false;
  }
  if (value.error === "update_transfer_failed") return value.action === "download" && value.state === "failed";
  return value.state === "failed"
    ? typeof value.error === "string" && ["submission_not_delivered", "system_update_action_refused",
      "system_update_task_busy", "update_storage_unavailable", "staged_update_changed", "network_update_pending",
      "update_storage_full", "invalid_update_bundle", "application_state_invalid", "update_upload_interrupted"].includes(value.error)
    : value.error === null;
}
export function isSystemReleaseSnapshot(value: unknown): value is SystemReleaseSnapshot {
  if (!record(value) || !keys(value, ["schemaVersion", "state", "release", "error"]) || value.schemaVersion !== 1) return false;
  if (value.state === "available") {
    const release = value.release;
    return value.error === null && record(release) && keys(release, ["version", "releaseCounter", "manifestSha256", "bytes"])
      && version(release.version) && counter(release.releaseCounter)
      && typeof release.manifestSha256 === "string" && /^[a-f0-9]{64}$/.test(release.manifestSha256)
      && typeof release.bytes === "number" && Number.isSafeInteger(release.bytes)
      && release.bytes > minSystemBytes && release.bytes <= maxBundleBytes;
  }
  if (value.state === "unavailable") return value.release === null && value.error === "remote_release_unavailable";
  return value.state === "upToDate" && value.release === null && value.error === null;
}
function validSlot(value: unknown, single: boolean) { return single ? value === "system" : value === "A" || value === "B"; }
function installed(value: unknown, single: boolean): value is InstalledSystemVersion {
  return record(value) && keys(value, ["version", "releaseCounter", "slot"])
    && version(value.version) && counter(value.releaseCounter) && validSlot(value.slot, single);
}
function operation(value: unknown, single: boolean): value is SystemUpdateOperation {
  return record(value) && keys(value, ["version", "releaseCounter", "sourceSlot", "candidateSlot", "recordedPhase", "manifestSha256"])
    && version(value.version) && counter(value.releaseCounter)
    && validSlot(value.sourceSlot, single) && validSlot(value.candidateSlot, single)
    && (single || value.sourceSlot !== value.candidateSlot)
    && typeof value.recordedPhase === "string" && ["preparing", "prepared", "armed", "confirmed"].includes(value.recordedPhase)
    && typeof value.manifestSha256 === "string" && /^[a-f0-9]{64}$/.test(value.manifestSha256);
}
export function isSystemUpdateSnapshot(value: unknown): value is SystemUpdateSnapshot {
  if (!record(value) || !keys(value, ["schemaVersion", "source", "observedAtEpochSeconds", "readOnly", "writeEnabled", "available", "environment", "phase", "busy", "current", "operation", "issues"])
    || value.schemaVersion !== 1 || !["mock", "openwrt"].includes(value.source as string)
    || !Number.isSafeInteger(value.observedAtEpochSeconds) || (value.observedAtEpochSeconds as number) < 0
    || value.readOnly !== true || typeof value.writeEnabled !== "boolean" || typeof value.available !== "boolean"
    || !["preview", "developmentAb", "singleSystem", "unsupported"].includes(value.environment as string)
    || !phases.includes(value.phase as string) || typeof value.busy !== "boolean"
    || (value.current !== null && !installed(value.current, value.environment === "singleSystem"))
    || (value.operation !== null && !operation(value.operation, value.environment === "singleSystem"))
    || !Array.isArray(value.issues) || value.issues.length > 8
    || !value.issues.every((issue) => typeof issue === "string" && issues.includes(issue))
    || new Set(value.issues).size !== value.issues.length) return false;
  const supported = value.environment === "developmentAb" || value.environment === "singleSystem";
  if (!value.available) return value.phase === "unsupported" && !supported
    && value.current === null && value.operation === null && value.writeEnabled === false && value.busy === false;
  if (value.source !== "openwrt" || !supported || value.current === null || value.phase === "unsupported") return false;
  if (value.phase === "idle") return value.operation === null;
  if (value.operation === null) return false;
  const current = value.current as InstalledSystemVersion;
  const update = value.operation as SystemUpdateOperation;
  if (value.phase === "inconsistent") return true;
  if (value.phase === "trial" || value.phase === "confirmed") {
    return update.candidateSlot === current.slot && update.version === current.version
      && update.releaseCounter === current.releaseCounter
      && update.recordedPhase === (value.phase === "trial" ? "prepared" : "confirmed");
  }
  return update.sourceSlot === current.slot && update.recordedPhase === (
    value.phase === "awaitingBoot" ? "armed" : value.phase === "prepared" ? "prepared" : "preparing"
  );
}
