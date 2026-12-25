export type SystemPowerAction = "restart" | "shutdown";
export interface SystemPowerTask {
  id: string;
  action: SystemPowerAction;
  state: "accepted" | "running" | "dispatched" | "failed";
  error: "submission_not_delivered" | "authorization_expired" | "system_power_action_refused" | null;
}
export interface SystemPowerSnapshot { schemaVersion: 1; task: SystemPowerTask | null }
export function isSystemPowerSnapshot(value: unknown): value is SystemPowerSnapshot {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const item = value as Record<string, unknown>;
  if (Object.keys(item).length !== 2 || item.schemaVersion !== 1 || !("task" in item)) return false;
  if (item.task === null) return true;
  if (!item.task || typeof item.task !== "object" || Array.isArray(item.task)) return false;
  const task = item.task as Record<string, unknown>;
  return Object.keys(task).length === 4 && typeof task.id === "string" && /^[0-9a-f]{64}$/.test(task.id)
    && ["restart", "shutdown"].includes(task.action as string)
    && ["accepted", "running", "dispatched", "failed"].includes(task.state as string)
    && (task.state === "failed"
      ? ["submission_not_delivered", "authorization_expired", "system_power_action_refused"].includes(task.error as string)
      : task.error === null);
}
