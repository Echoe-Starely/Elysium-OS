import { isPackagePlanId } from "./packagePlanReview.ts";

export type PackageTaskStatus = {
  schemaVersion: 1;
  taskId: string;
  readOnly: true;
  canExecute: false;
} & (
  | { source: "queue"; state: "running" | "succeeded" | "rolledBack" | "unconfirmed" }
  | { source: "journal"; state: "succeeded" | "rolledBack" | "unconfirmed" | "cancelled" | "recoveryRequired" }
);

export function isPackageTaskStatus(value: unknown): value is PackageTaskStatus {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const status = value as Record<string, unknown>;
  const keys = ["schemaVersion", "taskId", "source", "state", "readOnly", "canExecute"];
  if (Object.keys(status).length !== keys.length || !keys.every((key) => Object.hasOwn(status, key))
    || status.schemaVersion !== 1 || status.readOnly !== true || status.canExecute !== false
    || !isPackagePlanId(status.taskId) || status.taskId.length !== 67) return false;
  const { source, state } = status;
  const common = state === "succeeded" || state === "rolledBack" || state === "unconfirmed";
  if (source === "queue") return common || state === "running";
  return source === "journal" && (common || state === "cancelled" || state === "recoveryRequired");
}

export interface PackageRecoveryStatus {
  schemaVersion: 1;
  status: "noOutstandingTransactions" | "recoveryRequired";
  transactions: number;
  cancelled: number;
  succeeded: number;
  rolledBack?: number;
  recoveryRequired: number;
  incomplete: number;
  readOnly: true;
  canExecute: false;
}

export interface PackageReleaseStatus {
  schemaVersion: 1;
  activeRelease: string;
  pendingRelease: string | null;
  readOnly: true;
  canExecute: false;
}

export function isPackageReleaseStatus(value: unknown): value is PackageReleaseStatus {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const record = value as Record<string, unknown>;
  const keys = ["schemaVersion", "activeRelease", "pendingRelease", "readOnly", "canExecute"];
  const release = (value: unknown): value is string =>
    typeof value === "string" && value.length >= 1 && value.length <= 64 && !/[^A-Za-z0-9-]/.test(value);
  return Object.keys(record).length === keys.length
    && Object.keys(record).every((key) => keys.includes(key))
    && record.schemaVersion === 1 && record.readOnly === true && record.canExecute === false
    && release(record.activeRelease)
    && (record.pendingRelease === null || release(record.pendingRelease))
    && record.activeRelease !== record.pendingRelease;
}

export function isPackageRecoveryStatus(value: unknown): value is PackageRecoveryStatus {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const v = value as Record<string, unknown>;
  const keys = ["schemaVersion", "status", "transactions", "cancelled", "succeeded", "recoveryRequired", "incomplete", "readOnly", "canExecute"];
  if (!keys.every((key) => Object.hasOwn(v, key)) || Object.keys(v).some((key) => !keys.includes(key) && key !== "rolledBack")
    || v.schemaVersion !== 1 || v.readOnly !== true || v.canExecute !== false) return false;
  const counts = [v.transactions, v.cancelled, v.succeeded, v.recoveryRequired, v.incomplete, Object.hasOwn(v, "rolledBack") ? v.rolledBack : 0];
  if (!counts.every((n) => typeof n === "number" && Number.isInteger(n) && n >= 0 && n <= 256)) return false;
  const [total, cancelled, succeeded, recovery, incomplete, rolledBack] = counts as number[];
  return total === cancelled + succeeded + recovery + incomplete + rolledBack
    && v.status === (recovery + incomplete > 0 ? "recoveryRequired" : "noOutstandingTransactions");
}
