import {
  isStorageCategorySnapshot, isStorageUsageSnapshot,
  type AuthSession, type StorageCategorySnapshot, type StorageUsageSnapshot,
} from "@elysium/os-contracts";
import { readSessionObservation } from "./sessionObservations";
import type { PartitionSizes } from "./partitionDraft";

export const storageViewMaxAge = 5 * 60_000;
export type MeasuredStorageUsage = Extract<StorageCategorySnapshot | StorageUsageSnapshot, { state: "complete" | "limited" }>;

export function readPreviousUsage(session?: AuthSession): MeasuredStorageUsage | undefined {
  const saved = readSessionObservation("storage", session, storageViewMaxAge);
  if ((isStorageCategorySnapshot(saved) || isStorageUsageSnapshot(saved)) && saved.report) return saved;
}

export interface SystemUsageDisplay {
  used: number;
  total: number;
  bootBytes: number;
  available?: number;
}
function byteCount(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}
export function readPreviousSystemUsage(session?: AuthSession): SystemUsageDisplay | undefined {
  const saved = readSessionObservation("storage-summary", session, storageViewMaxAge);
  if (!saved || typeof saved !== "object") return;
  const { used, total, bootBytes, available } = saved as Partial<SystemUsageDisplay>;
  if (byteCount(used) && byteCount(total) && total > 0 && used <= total && byteCount(bootBytes)
    && (available === undefined || byteCount(available) && available <= total - used)) {
    return { used, total, bootBytes, available };
  }
}

export interface PartitionDisplay extends PartitionSizes {
  diskId: string;
  capacityBytes: number;
  viewportWidth: number;
  cardHeight: number;
  grouped?: boolean;
  lastTask?: "succeeded" | "cancelled";
}
export function readPreviousPartitionDisplay(session?: AuthSession): PartitionDisplay | undefined {
  const saved = readSessionObservation("storage-layout", session, storageViewMaxAge);
  if (!saved || typeof saved !== "object") return;
  const { diskId, capacityBytes, systemBytes, applicationsBytes, unallocatedBytes,
    viewportWidth, cardHeight, lastTask, grouped } = saved as Partial<PartitionDisplay>;
  if (typeof diskId !== "string" || !/^\d{1,10}:\d{1,10}$/.test(diskId)
    || !byteCount(capacityBytes) || !byteCount(systemBytes) || !byteCount(applicationsBytes)
    || !byteCount(unallocatedBytes) || systemBytes + applicationsBytes + unallocatedBytes > capacityBytes
    || !byteCount(viewportWidth) || typeof cardHeight !== "number" || !Number.isFinite(cardHeight)
    || cardHeight <= 0 || cardHeight > 6000 || lastTask !== undefined && lastTask !== "succeeded" && lastTask !== "cancelled") return;
  return { diskId, capacityBytes, systemBytes, applicationsBytes, unallocatedBytes, viewportWidth, cardHeight, lastTask, grouped: grouped === true };
}
