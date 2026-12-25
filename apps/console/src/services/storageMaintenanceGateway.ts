import { GatewayHttpError } from "./authGateway";

interface MaintenanceTask {
  operation?: "convertToSingle" | null;
  state: "armed" | "cancelled" | "succeeded" | "refused" | "failed";
  planId: string;
  systemBytes?: number;
  applicationsBytes?: number;
  reason?: string;
}

export interface MaintenanceGptCheck {
  status: "ready" | "mismatch" | "unavailable";
  location?: "protectiveMbr" | "primary" | "backup" | "factoryBackup" | "physicalTail" | "disk";
  field?: string;
  partition?: number | "efi" | "A" | "B" | "system" | "data" | "extra";
}

export class MaintenanceGptError extends GatewayHttpError {
  constructor(status:number, code:string|null, readonly check:MaintenanceGptCheck) {
    super("无法读取分区维护状态", status, code);
  }
}

export interface PartitionMaintenance {
  schemaVersion: 1;
  planId: string;
  diskGuid: string;
  canMigrateToSingle?: boolean;
  layoutMode?: "single" | "ab";
  systemBytes: number;
  applicationsBytes: number;
  maximumCombinedBytes: number;
  minimumSystemBytes: number;
  maximumSystemBytes: number;
  minimumApplicationsBytes: number;
  rootUsedBytes: number;
  dataUsedBytes: number;
  largestRootFreeBytes: number;
  task: MaintenanceTask | null;
  gptCheck?: MaintenanceGptCheck;
}

type Intent = { action: "prepare"; planId: string; systemBytes: number; applicationsBytes: number }
  | { action: "cancel" | "prepareSingleSystem"; planId: string };

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);
const isId = (value: unknown) => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
const bytes = (value: unknown, minimum: number) =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= minimum;

function validTask(value: unknown): boolean {
  if (value === null) return true;
  if (!isRecord(value) || !isId(value.planId) || typeof value.state !== "string"
    || !["armed", "cancelled", "succeeded", "refused", "failed"].includes(value.state)) return false;
  if (value.reason !== undefined && typeof value.reason !== "string") return false;
  return value.state !== "armed" || (bytes(value.systemBytes, 1) && bytes(value.applicationsBytes, 1));
}

function validGptCheck(check:unknown): check is MaintenanceGptCheck {
  return isRecord(check) && typeof check.status === "string" && ["ready","mismatch","unavailable"].includes(check.status)
    && (check.location === undefined || (typeof check.location === "string" && ["protectiveMbr","primary","backup","factoryBackup","physicalTail","disk"].includes(check.location)))
    && (check.partition === undefined || ["efi","A","B","system","data","extra"].includes(check.partition as string)
      || (typeof check.partition === "number" && Number.isSafeInteger(check.partition) && check.partition >= 1 && check.partition <= 128))
    && (check.field === undefined || (typeof check.field === "string" && /^[a-zA-Z][a-zA-Z0-9]{0,63}$/.test(check.field)));
}

function validPlan(value: unknown): value is PartitionMaintenance {
  if (!isRecord(value) || value.schemaVersion !== 1 || !isId(value.planId) || typeof value.diskGuid !== "string") return false;
  const sizes = ["systemBytes", "applicationsBytes", "maximumCombinedBytes", "minimumSystemBytes", "maximumSystemBytes", "minimumApplicationsBytes"];
  const usage = ["rootUsedBytes", "dataUsedBytes", "largestRootFreeBytes"];
  if (value.canMigrateToSingle !== undefined && typeof value.canMigrateToSingle !== "boolean") return false;
  if (value.layoutMode !== undefined && value.layoutMode !== "single" && value.layoutMode !== "ab") return false;
  if (value.gptCheck !== undefined && !validGptCheck(value.gptCheck)) return false;
  return sizes.every(key => bytes(value[key], 1)) && usage.every(key => bytes(value[key], 0)) && validTask(value.task);
}

async function request(intent?: Intent, token?: string): Promise<PartitionMaintenance> {
  const headers = new Headers({ Accept: "application/json" });
  if (intent) {
    if (!token) throw new Error("需要系统维护权限");
    headers.set("Content-Type", "application/json");
    headers.set("X-Elysium-CSRF", token);
  }
  const response = await fetch("/api/v1/storage/repartition", {
    method: intent ? "POST" : "GET",
    credentials: "same-origin",
    cache: "no-store",
    headers,
    body: intent ? JSON.stringify(intent) : undefined,
    signal: AbortSignal.timeout(intent ? 90_000 : 15_000),
  });
  const value: unknown = await response.json();
  if (!response.ok) {
    const code = isRecord(value) && typeof value.error === "string" ? value.error : null;
    if (isRecord(value) && validGptCheck(value.gptCheck)) throw new MaintenanceGptError(response.status, code, value.gptCheck);
    throw new GatewayHttpError("无法读取分区维护状态", response.status, code);
  }
  if (!validPlan(value)) throw new Error("分区计划格式不兼容");
  if (intent) {
    const task = value.task;
    if (response.status !== 202 || !task || task.planId !== intent.planId
      || (intent.action === "prepareSingleSystem" && (task.state !== "armed" || task.operation !== "convertToSingle"))
      || (intent.action === "cancel" && task.state !== "cancelled")
      || (intent.action === "prepare" && (task.state !== "armed" || task.systemBytes !== intent.systemBytes
        || task.applicationsBytes !== intent.applicationsBytes))) throw new Error("分区请求尚未确认");
  }
  return value;
}

export const storageMaintenanceGateway = {
  read: () => request(),
  prepare: (planId: string, systemBytes: number, applicationsBytes: number, token: string) =>
    request({ action: "prepare", planId, systemBytes, applicationsBytes }, token),
  prepareSingleSystem: (planId: string, token: string) => request({ action: "prepareSingleSystem", planId }, token),
  cancel: (planId: string, token: string) => request({ action: "cancel", planId }, token),
};
