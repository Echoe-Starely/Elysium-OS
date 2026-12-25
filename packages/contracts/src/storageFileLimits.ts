export interface StorageFileLimits {
  schemaVersion: 1;
  maxUploadBytes: number;
  maxDownloadBytes: number;
  maxConcurrentUploads: number;
  maxConcurrentDownloads: number;
  transferTimeoutSeconds: number;
  uploadIdleTimeoutSeconds: number;
  downloadIdleTimeoutSeconds: number;
  streamBufferBytes: number;
}
export function isStorageFileLimits(value: unknown): value is StorageFileLimits {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const row = value as Record<string,unknown>;
  const fields = ["schemaVersion","maxUploadBytes","maxDownloadBytes","maxConcurrentUploads","maxConcurrentDownloads","transferTimeoutSeconds","uploadIdleTimeoutSeconds","downloadIdleTimeoutSeconds","streamBufferBytes"];
  if (Object.keys(row).length !== fields.length || !Object.keys(row).every(k => fields.includes(k)) || row.schemaVersion !== 1) return false;
  if (!fields.every(k => typeof row[k] === "number" && Number.isSafeInteger(row[k]) && row[k] > 0)) return false;
  const v = value as StorageFileLimits;
  return v.maxUploadBytes <= 1024 ** 4 && v.maxDownloadBytes <= 1024 ** 4
    && v.maxConcurrentUploads <= 8 && v.maxConcurrentDownloads <= 8
    && v.streamBufferBytes <= 1024 * 1024 && v.transferTimeoutSeconds <= 3600
    && v.uploadIdleTimeoutSeconds <= v.transferTimeoutSeconds && v.downloadIdleTimeoutSeconds <= v.transferTimeoutSeconds;
}
