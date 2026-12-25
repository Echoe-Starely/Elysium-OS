import { isStorageDirectoryPage, type StorageDirectoryPage } from "./storagePage.ts";

export interface StorageExternalDirectoryPage {
  schemaVersion: 1;
  partitionId: string;
  readOnly: true;
  page: StorageDirectoryPage;
}

export function isStorageExternalDirectoryPage(value: unknown): value is StorageExternalDirectoryPage {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const record = value as Record<string, unknown>;
  const keys = ["schemaVersion","partitionId","readOnly","page"];
  return Object.keys(record).length === keys.length && keys.every(key => Object.hasOwn(record,key))
    && record.schemaVersion === 1 && record.readOnly === true
    && typeof record.partitionId === "string" && /^(0|[1-9]\d{0,9}):(0|[1-9]\d{0,9})$/.test(record.partitionId)
    && isStorageDirectoryPage(record.page);
}
