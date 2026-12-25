export interface ContainerRecoverySnapshot {
  schemaVersion: 1;
  state: "notInstalled" | "disabled" | "safeMode" | "unregistered" | "running" | "retrying" | "isolated";
  retryLimit: 3;
  retryDelaySeconds: 5;
  requiresManualRetry: boolean;
}
export function isContainerRecoverySnapshot(value: unknown): value is ContainerRecoverySnapshot {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const item = value as Record<string, unknown>;
  return Object.keys(item).length === 5 && item.schemaVersion === 1
    && ["notInstalled", "disabled", "safeMode", "unregistered", "running", "retrying", "isolated"].includes(item.state as string)
    && item.retryLimit === 3 && item.retryDelaySeconds === 5
    && item.requiresManualRetry === (item.state === "isolated");
}
