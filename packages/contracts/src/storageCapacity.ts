/** Online physical capacity operations. Boot-time changes are discovered through GET /api/v1/storage/repartition. */
export type StorageCapacityAction = "expandApplications";
export type StorageCapacityTaskError =
  | "submission_not_delivered"
  | "authorization_expired"
  | "capacity_plan_changed_or_busy"
  | "filesystem_growth_pending"
  | "capacity_action_refused";

export interface StorageCapacityIntent {
  action: StorageCapacityAction;
  /** Digest from a current GET plan; a stale plan is refused. */
  planId: string;
  targetPartitionBytes?: number;
}

export interface StorageCapacityPlan {
  schemaVersion: 1;
  planId: string;
  status: "EXPANSION_AVAILABLE" | "PARTITION_READY" | "READY";
  diskGuid: string;
  dataPartuuid: string;
  currentPartitionBytes: number;
  targetPartitionBytes: number;
  filesystemBytes: number;
  kernelPartitionBytes: number;
  rebootRequired: false;
  staleBackupGptDetected: boolean;
  dataStartSector: number;
  partitionMoveRequired: false;
  powerLossAtomic: false;
}

export interface StorageCapacityTask {
  id: string;
  action: StorageCapacityAction;
  planId: string;
  targetPartitionBytes?: number;
  state: "accepted" | "running" | "rebootRequired" | "failed" | "succeeded";
  error: StorageCapacityTaskError | null;
}

export interface StorageCapacitySnapshot {
  schemaVersion: 1;
  /** An active task or a native mutation barrier prevents a new inspection/action. */
  busy: boolean;
  /** Cached while busy; null when no safe native plan has been inspected. */
  plan: StorageCapacityPlan | null;
  task: StorageCapacityTask | null;
  capabilities: {
    expandApplications: { available: boolean; requiresMaintenance: false };
    resizeSystem: { available: false; requiresMaintenance: true };
    shrinkApplications: { available: false; requiresMaintenance: true };
    movePartitions: { available: false; requiresMaintenance: true };
  };
}

const record = (value: unknown): value is Record<string, unknown> =>
  !!value && typeof value === "object" && !Array.isArray(value);
const exact = (value: Record<string, unknown>, keys: string[]): boolean =>
  Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key));
const digest = (value: unknown): value is string => typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
const positive = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value > 0;
const uuid = (value: unknown): value is string => typeof value === "string"
  && /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/.test(value);

export function isStorageCapacityIntent(value: unknown): value is StorageCapacityIntent {
  return record(value) && withOptionalTarget(value, ["action", "planId"])
    && value.action === "expandApplications" && digest(value.planId);
}

function withOptionalTarget(value: Record<string, unknown>, keys: string[]): boolean {
  if (!Object.hasOwn(value, "targetPartitionBytes")) return exact(value, keys);
  const bytes = value.targetPartitionBytes;
  return exact(value, [...keys, "targetPartitionBytes"]) && positive(bytes) && bytes <= 2 ** 44 && bytes % 2 ** 20 === 0;
}

export function isStorageCapacityPlan(value: unknown): value is StorageCapacityPlan {
  return record(value) && exact(value, ["schemaVersion", "planId", "status", "diskGuid", "dataPartuuid",
    "currentPartitionBytes", "targetPartitionBytes", "filesystemBytes", "kernelPartitionBytes", "rebootRequired",
    "staleBackupGptDetected", "dataStartSector", "partitionMoveRequired", "powerLossAtomic"])
    && value.schemaVersion === 1 && digest(value.planId)
    && ["EXPANSION_AVAILABLE", "PARTITION_READY", "READY"].includes(value.status as string)
    && uuid(value.diskGuid) && uuid(value.dataPartuuid)
    && positive(value.currentPartitionBytes) && positive(value.targetPartitionBytes)
    && value.targetPartitionBytes >= value.currentPartitionBytes && value.targetPartitionBytes <= 2 ** 44
    && positive(value.filesystemBytes) && value.filesystemBytes <= value.currentPartitionBytes
    && value.kernelPartitionBytes === value.currentPartitionBytes && positive(value.dataStartSector)
    && value.rebootRequired === false && typeof value.staleBackupGptDetected === "boolean"
    && value.partitionMoveRequired === false && value.powerLossAtomic === false;
}

export function isStorageCapacityTask(value: unknown): value is StorageCapacityTask {
  return record(value) && withOptionalTarget(value, ["id", "action", "planId", "state", "error"])
    && digest(value.id) && digest(value.planId) && value.action === "expandApplications"
    && ["accepted", "running", "rebootRequired", "failed", "succeeded"].includes(value.state as string)
    && (value.state === "failed"
      ? ["submission_not_delivered", "authorization_expired", "capacity_plan_changed_or_busy",
        "filesystem_growth_pending", "capacity_action_refused"].includes(value.error as string)
      : value.error === null);
}

export function isStorageCapacitySnapshot(value: unknown): value is StorageCapacitySnapshot {
  if (!record(value) || !exact(value, ["schemaVersion", "busy", "plan", "task", "capabilities"])
    || value.schemaVersion !== 1 || typeof value.busy !== "boolean"
    || !(value.plan === null || isStorageCapacityPlan(value.plan))
    || !(value.task === null || isStorageCapacityTask(value.task)) || !record(value.capabilities)) return false;
  const capabilities = value.capabilities;
  if (!exact(capabilities, ["expandApplications", "resizeSystem", "shrinkApplications", "movePartitions"])) return false;
  const expand = capabilities.expandApplications;
  if (!record(expand) || !exact(expand, ["available", "requiresMaintenance"])
    || expand.requiresMaintenance !== false || expand.available !== (value.plan !== null && !value.busy)) return false;
  if (value.task && ["accepted", "running"].includes(value.task.state) && !value.busy) return false;
  return ["resizeSystem", "shrinkApplications", "movePartitions"].every((operation) => {
    const capability = capabilities[operation];
    return record(capability) && exact(capability, ["available", "requiresMaintenance"])
      && capability.available === false && capability.requiresMaintenance === true;
  });
}
