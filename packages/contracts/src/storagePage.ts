import {isStorageDirectoryListing} from "./storageFiles.ts";
import type {StorageFileEntry} from "./storageFiles.ts";
export interface StorageDirectoryPage {
  schemaVersion: 1;
  entries: StorageFileEntry[];
  revision: string;
  nextCursor: string | null;
}
export function isStorageDirectoryPage(value: unknown): value is StorageDirectoryPage {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const v = value as Record<string,unknown>;
  const keys = ["schemaVersion","entries","revision","nextCursor"];
  return Object.keys(v).length === keys.length && Object.keys(v).every(k => keys.includes(k))
    && v.schemaVersion === 1 && Array.isArray(v.entries) && v.entries.length <= 128
    && isStorageDirectoryListing({schemaVersion:1,entries:v.entries})
    && typeof v.revision === "string" && /^[a-f0-9]{64}$/.test(v.revision)
    && (v.nextCursor === null || typeof v.nextCursor === "string" && v.nextCursor.length <= 1024 && /^[A-Za-z0-9_-]+$/.test(v.nextCursor));
}
