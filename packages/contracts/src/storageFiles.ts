export type StorageFileEntry = {
  name: string;
  kind: "file";
  sizeBytes: number;
  directory: null;
  file: string;
} | {
  name: string;
  kind: "directory";
  sizeBytes: null;
  directory: string;
  file: null;
};

export interface StorageDirectoryListing {
  schemaVersion: 1;
  entries: StorageFileEntry[];
}

/** Import one selected read-only external file into the native files area.
 * POST /api/v1/storage/files/import returns StorageFileUploadReceipt.
 */
export interface StorageFileImportRequest {
  partition: string;
  source: string;
  destination: string;
}

export interface StorageFileUploadReceipt {
  schemaVersion: 1;
  bytes: number;
  file: string;
}

export interface StorageDirectoryCreationReceipt {
  schemaVersion: 1;
  directory: string;
}

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function exactKeys(value: Record<string, unknown>, expected: string[]): boolean {
  const actual = Object.keys(value);
  return actual.length === expected.length && actual.every((key) => expected.includes(key));
}

function identifier(value: unknown): value is string {
  return typeof value === "string" && value.length <= 1368 && /^[A-Za-z0-9_-]+$/.test(value);
}

function fileName(value: unknown): value is string {
  return typeof value === "string"
    && value.length > 0
    && value !== "." && value !== ".."
    && !/[\/\\\p{Cc}]/u.test(value)
    && new TextEncoder().encode(value).length <= 255;
}

function entry(value: unknown): value is StorageFileEntry {
  if (!record(value) || !exactKeys(value, ["name", "kind", "sizeBytes", "directory", "file"]) || !fileName(value.name)) return false;
  if (value.kind === "directory") {
    return value.sizeBytes === null && identifier(value.directory) && value.file === null;
  }
  return value.kind === "file"
    && typeof value.sizeBytes === "number" && Number.isSafeInteger(value.sizeBytes) && value.sizeBytes >= 0
    && value.directory === null && identifier(value.file);
}

export function isStorageDirectoryListing(value: unknown): value is StorageDirectoryListing {
  if (!record(value) || !exactKeys(value, ["schemaVersion", "entries"]) || value.schemaVersion !== 1) return false;
  if (!Array.isArray(value.entries) || value.entries.length > 512 || !value.entries.every(entry)) return false;
  const names = value.entries.map((item) => item.name);
  return new Set(names).size === names.length;
}

export function isStorageFileUploadReceipt(value: unknown): value is StorageFileUploadReceipt {
  return record(value)
    && exactKeys(value, ["schemaVersion", "bytes", "file"])
    && value.schemaVersion === 1
    && typeof value.bytes === "number" && Number.isSafeInteger(value.bytes)
    && value.bytes >= 0 && value.bytes <= 1024 * 1024 * 1024
    && identifier(value.file);
}

export function isStorageDirectoryCreationReceipt(value: unknown): value is StorageDirectoryCreationReceipt {
  return record(value)
    && exactKeys(value, ["schemaVersion", "directory"])
    && value.schemaVersion === 1 && identifier(value.directory);
}

export interface StorageFileMoveReceipt {
  schemaVersion: 1;
  source: string;
  destination: string;
}

export function isStorageFileMoveReceipt(value: unknown): value is StorageFileMoveReceipt {
  return record(value)
    && exactKeys(value, ["schemaVersion", "source", "destination"])
    && value.schemaVersion === 1
    && identifier(value.source) && identifier(value.destination)
    && value.source !== value.destination;
}
