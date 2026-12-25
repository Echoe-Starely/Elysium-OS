export interface StoragePoolSnapshot {
  schemaVersion: 1;
  source: "openwrt";
  readOnly: true;
  observedAtEpochSeconds: number;
  capacityBytes: number;
  usedBytes: number;
  availableBytes: number;
  reservedBytes: number;
  quotaSupported: false;
  resizeSupported: false;
}

export function isStoragePoolSnapshot(value: unknown): value is StoragePoolSnapshot {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const row = value as Record<string, unknown>;
  const names = ["schemaVersion", "source", "readOnly", "observedAtEpochSeconds", "capacityBytes", "usedBytes", "availableBytes", "reservedBytes", "quotaSupported", "resizeSupported"];
  if (Object.keys(row).length !== names.length || !Object.keys(row).every((name) => names.includes(name))) return false;
  if (row.schemaVersion !== 1 || row.source !== "openwrt" || row.readOnly !== true || row.quotaSupported !== false || row.resizeSupported !== false) return false;
  for (const name of ["observedAtEpochSeconds", "capacityBytes", "usedBytes", "availableBytes", "reservedBytes"]) {
    if (typeof row[name] !== "number" || !Number.isSafeInteger(row[name]) || row[name] < 0) return false;
  }
  const { capacityBytes: capacity, usedBytes: used, availableBytes: available, reservedBytes: reserved } = row as unknown as StoragePoolSnapshot;
  return capacity > 0 && capacity <= 16 * 1024 ** 4 && used <= capacity && available <= capacity && reserved <= capacity
    && used + available + reserved === capacity;
}
