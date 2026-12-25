export type SystemSshMode = "disabled" | "keyOnly" | "webPassword";

export interface SystemSshStatus {
  schemaVersion: 1;
  enabled: boolean;
  keyCount: number;
  mode?: SystemSshMode;
}

export type SystemSshChange =
  | { enabled: true; mode: "webPassword" }
  | { enabled: true; mode?: "keyOnly"; publicKey?: string }
  | { enabled: false };

export function isSystemSshStatus(value: unknown): value is SystemSshStatus {
  if (!value || typeof value !== "object") return false;
  if (!("schemaVersion" in value && value.schemaVersion === 1
    && "enabled" in value && typeof value.enabled === "boolean"
    && "keyCount" in value && typeof value.keyCount === "number" && Number.isInteger(value.keyCount)
    && value.keyCount >= 0 && value.keyCount <= 16)) return false;
  if (!("mode" in value)) return !value.enabled || value.keyCount > 0;
  switch (value.mode) {
    case "disabled": return !value.enabled;
    case "keyOnly": return !value.enabled || value.keyCount > 0;
    case "webPassword": return true;
    default: return false;
  }
}
