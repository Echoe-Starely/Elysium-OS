export type SystemBootMode = "normal" | "safe";
export interface SystemBootSnapshot {
  schemaVersion: 1;
  currentMode: SystemBootMode;
  nextMode: SystemBootMode | null;
  restartRequired: boolean | null;
  optionalContainersSuppressed: boolean;
  issue: "bootPolicyUnavailable" | null;
}
export interface SystemBootSelection { mode: SystemBootMode }
export function isSystemBootSnapshot(value: unknown): value is SystemBootSnapshot {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const item = value as Record<string, unknown>;
  const keys = ["schemaVersion", "currentMode", "nextMode", "restartRequired", "optionalContainersSuppressed", "issue"];
  if (Object.keys(item).length !== keys.length || !Object.keys(item).every((key) => keys.includes(key))) return false;
  const mode = (value: unknown): value is SystemBootMode => value === "normal" || value === "safe";
  return item.schemaVersion === 1 && mode(item.currentMode)
    && (item.nextMode === null || mode(item.nextMode))
    && item.optionalContainersSuppressed === (item.currentMode === "safe")
    && item.restartRequired === (item.nextMode === null ? null : item.currentMode !== item.nextMode)
    && (item.issue === null || item.issue === "bootPolicyUnavailable")
    && (item.nextMode !== null || item.issue === "bootPolicyUnavailable");
}
