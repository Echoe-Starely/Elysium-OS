export type StorageFilesystemPreview = {
  schemaVersion: 1;
  partitionId: string;
  partitionBytes: number;
} & (
  | { format: "unrecognized"; filesystem: null }
  | {
      format: "ext4" | "extFamily";
      filesystem: {
        capacityBytes: number;
        blockBytes: number;
        cleanFlag: boolean;
        journalReplayRequired: boolean;
      };
    }
);

function shape(value: unknown, keys: readonly string[]): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}

function capacity(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 2048 && value % 512 === 0;
}

export function isStorageFilesystemPreview(value: unknown): value is StorageFilesystemPreview {
  if (!shape(value, ["schemaVersion","partitionId","partitionBytes","format","filesystem"])
    || value.schemaVersion !== 1 || typeof value.partitionId !== "string"
    || !/^(0|[1-9]\d{0,9}):(0|[1-9]\d{0,9})$/.test(value.partitionId)
    || !capacity(value.partitionBytes)) return false;
  if (value.format === "unrecognized") return value.filesystem === null;
  const fs = value.filesystem;
  return (value.format === "ext4" || value.format === "extFamily")
    && shape(fs, ["capacityBytes","blockBytes","cleanFlag","journalReplayRequired"])
    && capacity(fs.capacityBytes) && fs.capacityBytes <= value.partitionBytes
    && typeof fs.blockBytes === "number" && [1024,2048,4096,8192,16384,32768,65536].includes(fs.blockBytes)
    && fs.capacityBytes % fs.blockBytes === 0
    && typeof fs.cleanFlag === "boolean" && typeof fs.journalReplayRequired === "boolean";
}
