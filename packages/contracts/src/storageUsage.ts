import { isStoragePoolSnapshot, type StoragePoolSnapshot } from "./storagePool.ts";

export interface StorageUsageDomain {
  logicalBytes: number;
  allocatedBytes: number;
  regularFiles: number;
  directories: number;
  skippedEntries: number;
  sharedFiles: number;
  deduplicatedEntries: number;
}

const reasons = ["entryLimit", "timeLimit", "depthLimit", "accountingLimit", "entryUnavailable", "unsupportedEntry", "changedEntry"] as const;
export type StorageUsageLimitReason = typeof reasons[number];

export interface StorageUsageReport {
  complete: boolean;
  pool: StoragePoolSnapshot;
  userFiles: StorageUsageDomain;
  recycle: StorageUsageDomain;
  scannedEntries: number;
  limitReasons: StorageUsageLimitReason[];
  recycleIncludesMetadata: true;
  transactionalSnapshot: false;
}

export type StorageUsageSnapshot = {
  schemaVersion: 1;
  cacheSeconds: number;
  reservedUploadBytes: number | null;
} & (
  | { state: "running" | "failed"; report: null }
  | { state: "complete" | "limited"; report: StorageUsageReport }
);

function shaped(value: unknown, keys: readonly string[]): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}

function count(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function domain(value: unknown): value is StorageUsageDomain {
  const keys = ["logicalBytes", "allocatedBytes", "regularFiles", "directories", "skippedEntries", "sharedFiles", "deduplicatedEntries"];
  return shaped(value, keys) && keys.every(key => count(value[key]));
}

export function isStorageUsageSnapshot(value: unknown): value is StorageUsageSnapshot {
  if (!shaped(value, ["schemaVersion", "state", "report", "cacheSeconds", "reservedUploadBytes"])
    || value.schemaVersion !== 1 || !count(value.cacheSeconds) || value.cacheSeconds === 0
    || !(value.reservedUploadBytes === null || count(value.reservedUploadBytes) && value.reservedUploadBytes <= 2 * 1024 ** 3)) return false;
  const report = value.report;
  if (value.state === "running" || value.state === "failed") return report === null;
  return (value.state === "complete" || value.state === "limited")
    && shaped(report, ["complete", "pool", "userFiles", "recycle", "scannedEntries", "limitReasons", "recycleIncludesMetadata", "transactionalSnapshot"])
    && report.complete === (value.state === "complete") && isStoragePoolSnapshot(report.pool)
    && domain(report.userFiles) && domain(report.recycle) && count(report.scannedEntries) && report.scannedEntries <= 16384
    && report.recycleIncludesMetadata === true && report.transactionalSnapshot === false
    && Array.isArray(report.limitReasons) && report.complete === (report.limitReasons.length === 0)
    && new Set(report.limitReasons).size === report.limitReasons.length
    && report.limitReasons.every(reason => reasons.includes(reason));
}

export interface StorageCategoryUsage {
  allocatedBytes: number;
  complete: boolean;
}

const storageCategories = ["userFiles", "applications", "cache", "logs", "containers", "updates"] as const;
export interface StorageCategoryReport {
  pool: StoragePoolSnapshot;
  categories: Record<typeof storageCategories[number], StorageCategoryUsage>;
  unattributedBytes: number | null;
}

export type StorageCategorySnapshot = {
  schemaVersion: 1;
  cacheSeconds: number;
} & (
  | { state: "running" | "failed"; report: null }
  | { state: "complete" | "limited"; report: StorageCategoryReport }
);

export function isStorageCategorySnapshot(value: unknown): value is StorageCategorySnapshot {
  if (!shaped(value, ["schemaVersion", "state", "cacheSeconds", "report"])
    || value.schemaVersion !== 1 || !count(value.cacheSeconds) || value.cacheSeconds === 0) return false;
  if (value.state === "running" || value.state === "failed") return value.report === null;
  if (value.state !== "complete" && value.state !== "limited") return false;
  const report = value.report;
  if (!shaped(report, ["pool", "categories", "unattributedBytes"]) || !isStoragePoolSnapshot(report.pool)
    || !shaped(report.categories, storageCategories)) return false;
  let total = 0;
  let complete = true;
  for (const key of storageCategories) {
    const category = report.categories[key];
    if (!shaped(category, ["allocatedBytes", "complete"]) || !count(category.allocatedBytes)
      || typeof category.complete !== "boolean") return false;
    total += category.allocatedBytes;
    complete &&= category.complete;
  }
  if (!Number.isSafeInteger(total)) return false;
  const remainder = report.pool.usedBytes - total;
  return report.unattributedBytes === (remainder >= 0 ? remainder : null)
    && (value.state === "complete") === (complete && remainder >= 0);
}
