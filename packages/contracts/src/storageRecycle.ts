export type StorageRecycledEntry = {
  id: string;
  name: string;
  original: string;
  recycledAtEpochSeconds: number;
} & ({kind: "file"; sizeBytes: number} | {kind: "directory"; sizeBytes: null});
export interface StorageRecycleListing { schemaVersion: 1; entries: StorageRecycledEntry[]; }
export interface StorageRecycleReceipt { schemaVersion: 1; entry: StorageRecycledEntry; }
export interface StorageRestoreReceipt { schemaVersion: 1; id: string; entry: string; }
export interface StorageRemovalReceipt { schemaVersion: 1; id: string; permanentlyRemoved: true; }
function record(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}
function keys(v: Record<string, unknown>, names: string[]): boolean {
  return Object.keys(v).length === names.length && Object.keys(v).every(k => names.includes(k));
}
function token(v: unknown): v is string {
  return typeof v === "string" && v.length <= 1368 && /^[A-Za-z0-9_-]+$/.test(v);
}
function id(v: unknown): v is string { return typeof v === "string" && /^[a-f0-9]{64}$/.test(v); }
function entry(v: unknown): v is StorageRecycledEntry {
  if (!record(v) || !keys(v, ["id","name","original","kind","sizeBytes","recycledAtEpochSeconds"])) return false;
  return id(v.id) && token(v.original)
    && typeof v.name === "string" && v.name.length > 0 && v.name !== "." && v.name !== ".."
    && !/[\/\\\p{Cc}]/u.test(v.name) && new TextEncoder().encode(v.name).length <= 255
    && typeof v.recycledAtEpochSeconds === "number" && Number.isSafeInteger(v.recycledAtEpochSeconds) && v.recycledAtEpochSeconds > 0
    && (v.kind === "directory" ? v.sizeBytes === null : v.kind === "file" && typeof v.sizeBytes === "number" && Number.isSafeInteger(v.sizeBytes) && v.sizeBytes >= 0);
}
export function isStorageRecycleListing(v: unknown): v is StorageRecycleListing {
  return record(v) && keys(v,["schemaVersion","entries"]) && v.schemaVersion === 1
    && Array.isArray(v.entries) && v.entries.length <= 512 && v.entries.every(entry)
    && new Set(v.entries.map(e => e.id)).size === v.entries.length;
}
export function isStorageRecycleReceipt(v: unknown): v is StorageRecycleReceipt {
  return record(v) && keys(v,["schemaVersion","entry"]) && v.schemaVersion === 1 && entry(v.entry);
}
export function isStorageRestoreReceipt(v: unknown): v is StorageRestoreReceipt {
  return record(v) && keys(v,["schemaVersion","id","entry"]) && v.schemaVersion === 1 && id(v.id) && token(v.entry);
}

export function isStorageRemovalReceipt(v: unknown): v is StorageRemovalReceipt {
  return record(v) && keys(v,["schemaVersion","id","permanentlyRemoved"]) && v.schemaVersion === 1 && id(v.id) && v.permanentlyRemoved === true;
}
