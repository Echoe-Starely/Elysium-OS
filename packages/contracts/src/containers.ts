export interface ContainerEngineInfo {
  version: string;
  storageDriver: "overlay2";
  containers: number;
  running: number;
  paused: number;
  stopped: number;
}
export interface ContainerRuntimeSnapshot {
  schemaVersion: 1;
  source: "openwrt";
  readOnly: true;
  available: boolean;
  enabled: boolean;
  state: "notInstalled" | "disabled" | "running" | "unavailable";
  engine: ContainerEngineInfo | null;
  error: "engineUnavailable" | null;
}
function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
function keys(row: Record<string, unknown>, names: string[]): boolean {
  return Object.keys(row).length === names.length && Object.keys(row).every((name) => names.includes(name));
}
export function isContainerRuntimeSnapshot(value: unknown): value is ContainerRuntimeSnapshot {
  if (!record(value) || !keys(value, ["schemaVersion", "source", "readOnly", "available", "enabled", "state", "engine", "error"])) return false;
  if (value.schemaVersion !== 1 || value.source !== "openwrt" || value.readOnly !== true || typeof value.available !== "boolean" || typeof value.enabled !== "boolean") return false;
  if (value.state === "notInstalled") return !value.available && value.engine === null && value.error === null;
  if (value.state === "disabled") return value.available && !value.enabled && value.engine === null && value.error === null;
  if (value.state === "unavailable") return value.available && value.enabled && value.engine === null && value.error === "engineUnavailable";
  if (value.state !== "running" || !value.available || !value.enabled || value.error !== null || !record(value.engine)) return false;
  const engine = value.engine;
  if (!keys(engine, ["version", "storageDriver", "containers", "running", "paused", "stopped"]) || engine.storageDriver !== "overlay2" || typeof engine.version !== "string" || !/^[A-Za-z0-9.+_-]{1,64}$/.test(engine.version)) return false;
  for (const name of ["containers", "running", "paused", "stopped"]) {
    if (typeof engine[name] !== "number" || !Number.isSafeInteger(engine[name]) || engine[name] < 0 || engine[name] > 100_000) return false;
  }
  return (engine.running as number) + (engine.paused as number) + (engine.stopped as number) === engine.containers;
}
export interface ContainerEngineConfiguration {
  schemaVersion: 1;
  state: "configured";
  enabled: boolean;
}

export function isContainerEngineConfiguration(value: unknown): value is ContainerEngineConfiguration {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const row = value as Record<string, unknown>;
  return Object.keys(row).length === 3
    && row.schemaVersion === 1 && row.state === "configured" && typeof row.enabled === "boolean";
}

export type ContainerStatus = "created" | "running" | "paused" | "restarting" | "removing" | "exited" | "dead";
export interface ContainerRecord {
  id: string;
  name: string;
  image: string;
  imageId: string;
  status: ContainerStatus;
  exitCode: number;
  restartCount: number;
  health: "starting" | "healthy" | "unhealthy" | null;
  restartPolicy: "no" | "always" | "on-failure" | "unless-stopped";
  networkMode: string;
}
export interface ContainerInventory {
  schemaVersion: 1;
  source: "openwrt";
  readOnly: true;
  observedAtEpochSeconds: number;
  containers: ContainerRecord[];
}
export interface ContainerStateChange { running: boolean; }
export interface ContainerStateReceipt { schemaVersion: 1; container: ContainerRecord; }

function exact(value: unknown, keys: string[]): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value,key));
}
function text(value: unknown, limit: number): value is string {
  return typeof value === "string" && value.length > 0
    && new TextEncoder().encode(value).length <= limit && !/\p{Cc}/u.test(value);
}
function integer(value: unknown, max: number): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 && value <= max;
}
export function isContainerRecord(value: unknown): value is ContainerRecord {
  return exact(value,["id","name","image","imageId","status","exitCode","restartCount","health","restartPolicy","networkMode"])
    && typeof value.id === "string" && /^[a-f0-9]{64}$/.test(value.id)
    && typeof value.name === "string" && /^[A-Za-z0-9][A-Za-z0-9_.-]{0,254}$/.test(value.name)
    && text(value.image,1024) && typeof value.imageId === "string" && /^sha256:[a-f0-9]{64}$/.test(value.imageId)
    && typeof value.status === "string" && ["created","running","paused","restarting","removing","exited","dead"].includes(value.status)
    && typeof value.exitCode === "number" && Number.isInteger(value.exitCode) && value.exitCode >= -2147483648 && value.exitCode <= 2147483647
    && integer(value.restartCount,4294967295)
    && (value.health === null || (typeof value.health === "string" && ["starting","healthy","unhealthy"].includes(value.health)))
    && typeof value.restartPolicy === "string" && ["no","always","on-failure","unless-stopped"].includes(value.restartPolicy)
    && text(value.networkMode,255);
}
export function isContainerInventory(value: unknown): value is ContainerInventory {
  if (!exact(value,["schemaVersion","source","readOnly","observedAtEpochSeconds","containers"])
    || value.schemaVersion !== 1 || value.source !== "openwrt" || value.readOnly !== true
    || !integer(value.observedAtEpochSeconds,Number.MAX_SAFE_INTEGER)
    || !Array.isArray(value.containers) || value.containers.length > 128 || !value.containers.every(isContainerRecord)) return false;
  return new Set(value.containers.map(item => item.id)).size === value.containers.length
    && new Set(value.containers.map(item => item.name)).size === value.containers.length;
}
export function isContainerStateReceipt(value: unknown): value is ContainerStateReceipt {
  return exact(value,["schemaVersion","container"]) && value.schemaVersion === 1 && isContainerRecord(value.container);
}

export interface ContainerImageRecord {
  id: string;
  os: string;
  architecture: string;
  virtualSizeBytes: number;
  tags: string[];
  volumeTargets: string[];
  hasDefaultCommand: boolean;
  platformSupported: boolean;
}
export interface ContainerImageInventory {
  schemaVersion: 1;
  source: "openwrt";
  readOnly: true;
  images: ContainerImageRecord[];
}
export interface ContainerCreationRequest {
  name: string;
  imageId: string;
  networkMode?: "none" | "host";
  environment?: { name: string; value: string }[];
  command?: string[];
  dataTarget?: string;
  memoryBytes?: number;
  cpuMilli?: number;
}
export interface ContainerRemovalRequest { preserveVolumes: true; }
export interface ContainerRemovalReceipt {
  schemaVersion: 1;
  id: string;
  removed: true;
  volumesPreserved: true;
}
function containerVolumeTarget(value: unknown): value is string {
  return typeof value === "string" && value.length <= 512
    && /^\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*$/.test(value)
    && value.split("/").slice(1).every(part => part !== "." && part !== ".." && part.length <= 255)
    && !["/proc","/sys","/dev"].some(base => value === base || value.startsWith(base+"/"));
}
export function isContainerImageRecord(value: unknown): value is ContainerImageRecord {
  if (!exact(value,["id","os","architecture","virtualSizeBytes","tags","volumeTargets","hasDefaultCommand","platformSupported"])
    || typeof value.id !== "string" || !/^sha256:[a-f0-9]{64}$/.test(value.id)
    || !text(value.os,32) || !text(value.architecture,32) || !integer(value.virtualSizeBytes,17592186044416)
    || typeof value.hasDefaultCommand !== "boolean" || value.platformSupported !== (value.os === "linux" && value.architecture === "amd64")
    || !Array.isArray(value.tags) || value.tags.length > 32 || !value.tags.every(tag => text(tag,512))
    || !Array.isArray(value.volumeTargets) || value.volumeTargets.length > 8 || !value.volumeTargets.every(containerVolumeTarget)) return false;
  return new Set(value.tags).size === value.tags.length && new Set(value.volumeTargets).size === value.volumeTargets.length;
}
export function isContainerImageInventory(value: unknown): value is ContainerImageInventory {
  if (!exact(value,["schemaVersion","source","readOnly","images"]) || value.schemaVersion !== 1 || value.source !== "openwrt" || value.readOnly !== true
    || !Array.isArray(value.images) || value.images.length > 128 || !value.images.every(isContainerImageRecord)) return false;
  return new Set(value.images.map(image => image.id)).size === value.images.length;
}
export function isContainerRemovalReceipt(value: unknown): value is ContainerRemovalReceipt {
  return exact(value,["schemaVersion","id","removed","volumesPreserved"]) && value.schemaVersion === 1
    && typeof value.id === "string" && /^[a-f0-9]{64}$/.test(value.id) && value.removed === true && value.volumesPreserved === true;
}

export interface ContainerImageImportRequest { file: string; sha256: string; }

export interface ContainerImageImportReceipt {
  imageId: string;
  tags: string[];
  archiveBytes: number;
  expandedLayerBytes: number;
  alreadyPresent: boolean;
}

type ContainerImageImportProgress = "openingArchive" | "verifying" | "checkingSpaceAndTags" | "loading" | "confirming";

export type ContainerImageImportTask = { id: string; archiveSha256: string } & (
  | { status: "accepted"; stage: "accepted"; error: null; receipt: null }
  | { status: "running"; stage: ContainerImageImportProgress; error: null; receipt: null }
  | { status: "failed"; stage: "accepted" | ContainerImageImportProgress; error: string; receipt: null }
  | { status: "succeeded"; stage: "complete"; error: null; receipt: ContainerImageImportReceipt }
);

export interface ContainerImageImportObservation {
  schemaVersion: 1;
  task: ContainerImageImportTask | null;
}

function isContainerImageImportReceipt(value: unknown): value is ContainerImageImportReceipt {
  return exact(value, ["imageId", "tags", "archiveBytes", "expandedLayerBytes", "alreadyPresent"])
    && typeof value.imageId === "string" && /^sha256:[a-f0-9]{64}$/.test(value.imageId)
    && integer(value.archiveBytes, 1073741824) && value.archiveBytes >= 1024 && value.archiveBytes % 512 === 0
    && integer(value.expandedLayerBytes, 8589934592)
    && Array.isArray(value.tags) && value.tags.length <= 16 && value.tags.every(tag => text(tag, 349))
    && new Set(value.tags).size === value.tags.length && typeof value.alreadyPresent === "boolean";
}

function isContainerImageImportTask(value: unknown): value is ContainerImageImportTask {
  if (!exact(value, ["id", "status", "stage", "archiveSha256", "error", "receipt"])
    || typeof value.id !== "string" || !/^[a-f0-9]{64}$/.test(value.id)
    || typeof value.archiveSha256 !== "string" || !/^[a-f0-9]{64}$/.test(value.archiveSha256)) return false;
  const ongoing = typeof value.stage === "string" && ["openingArchive", "verifying", "checkingSpaceAndTags", "loading", "confirming"].includes(value.stage);
  if (value.status === "succeeded") return value.stage === "complete" && value.error === null && isContainerImageImportReceipt(value.receipt);
  if (value.receipt !== null) return false;
  if (value.status === "accepted") return value.stage === "accepted" && value.error === null;
  if (value.status === "running") return ongoing && value.error === null;
  return value.status === "failed" && (value.stage === "accepted" || ongoing) && text(value.error, 128);
}

export function isContainerImageImportObservation(value: unknown): value is ContainerImageImportObservation {
  return exact(value, ["schemaVersion", "task"]) && value.schemaVersion === 1 && (value.task === null || isContainerImageImportTask(value.task));
}
