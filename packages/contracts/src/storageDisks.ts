export type StoragePartitionRole = "system" | "data" | "systemReserved" | "other";

export interface StoragePartition {
  id: string;
  number: number;
  startBytes: number;
  capacityBytes: number;
  mounted: boolean;
  role: StoragePartitionRole;
}

export interface StorageDisk {
  id: string;
  capacityBytes: number;
  logicalSectorBytes: number;
  readOnly: boolean;
  removable: boolean;
  mounted: boolean;
  systemDisk: boolean;
  partitions: StoragePartition[];
}

export interface StorageDisksSnapshot {
  schemaVersion: 1;
  complete: boolean;
  disks: StorageDisk[];
}

function record(value: unknown, keys: readonly string[]): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}

function integer(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function deviceId(value: unknown): value is string {
  return typeof value === "string" && /^(0|[1-9]\d{0,9}):(0|[1-9]\d{0,9})$/.test(value);
}

function byteCount(value: unknown): value is number {
  return integer(value) && value % 512 === 0;
}

const roles: readonly StoragePartitionRole[] = ["system", "data", "systemReserved", "other"];
const sectorSizes = [512,1024,2048,4096,8192,16384,32768,65536];

function partition(value: unknown): value is StoragePartition {
  return record(value, ["id","number","startBytes","capacityBytes","mounted","role"])
    && deviceId(value.id) && integer(value.number) && value.number > 0
    && byteCount(value.startBytes) && byteCount(value.capacityBytes) && value.capacityBytes > 0
    && typeof value.mounted === "boolean" && roles.some(role => role === value.role)
    && (value.role !== "system" && value.role !== "data" || value.mounted);
}

function disk(value: unknown): value is StorageDisk {
  if (!record(value, ["id","capacityBytes","logicalSectorBytes","readOnly","removable","mounted","systemDisk","partitions"])
    || !deviceId(value.id) || !byteCount(value.capacityBytes) || !integer(value.logicalSectorBytes)
    || !sectorSizes.includes(value.logicalSectorBytes) || typeof value.readOnly !== "boolean"
    || typeof value.removable !== "boolean" || typeof value.mounted !== "boolean"
    || typeof value.systemDisk !== "boolean" || !Array.isArray(value.partitions) || value.partitions.length > 32) {
    return false;
  }
  const capacity = value.capacityBytes;
  return value.partitions.every((part: unknown, index: number, array: unknown[]) => {
    if (!partition(part) || part.startBytes > capacity - part.capacityBytes
      || part.mounted && !value.mounted || (value.systemDisk ? part.role === "other" : part.role !== "other")) return false;
    const previous = array[index - 1];
    return index === 0 || partition(previous) && previous.number < part.number;
  });
}

export function isStorageDisksSnapshot(value: unknown): value is StorageDisksSnapshot {
  if (!record(value, ["schemaVersion","complete","disks"]) || value.schemaVersion !== 1
    || typeof value.complete !== "boolean" || !Array.isArray(value.disks)
    || value.disks.length > 32 || !value.disks.every(disk)) return false;
  const ids = value.disks.flatMap(item => [item.id, ...item.partitions.map(part => part.id)]);
  return ids.length <= 128 && new Set(ids).size === ids.length;
}
