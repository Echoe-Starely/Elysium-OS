export interface StorageUploadReserve {
  schemaVersion: 1;
  scope: "nativeFileUploads";
  minimumFreeBytes: number;
  defaultMinimumFreeBytes: number;
  maximumMinimumFreeBytes: number;
}

export interface StorageUploadReserveChange {
  minimumFreeBytes: number;
}

const defaultBytes = 16 * 1024 ** 2;
const maximumBytes = 16 * 1024 ** 4;

export function isStorageUploadReserve(value: unknown): value is StorageUploadReserve {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const setting = value as Record<string, unknown>;
  const keys = ["schemaVersion", "scope", "minimumFreeBytes", "defaultMinimumFreeBytes", "maximumMinimumFreeBytes"];
  if (Object.keys(setting).length !== keys.length || !keys.every(key => Object.hasOwn(setting, key))) return false;
  const minimum = setting.minimumFreeBytes;
  return setting.schemaVersion === 1 && setting.scope === "nativeFileUploads"
    && setting.defaultMinimumFreeBytes === defaultBytes && setting.maximumMinimumFreeBytes === maximumBytes
    && typeof minimum === "number" && Number.isSafeInteger(minimum) && minimum >= defaultBytes && minimum <= maximumBytes;
}
