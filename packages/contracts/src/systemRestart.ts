export interface SystemRestartTask {
  id: string;
  state: "accepted" | "running" | "succeeded" | "failed";
  error: "submission_not_delivered" | "system_restart_action_refused" | null;
}
export interface SystemRestartSnapshot { schemaVersion: 1; task: SystemRestartTask | null }
export function isSystemRestartSnapshot(value: unknown): value is SystemRestartSnapshot {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const item = value as Record<string,unknown>;
  if (Object.keys(item).length !== 2 || item.schemaVersion !== 1 || !("task" in item)) return false;
  if (item.task === null) return true;
  if (!item.task || typeof item.task !== "object" || Array.isArray(item.task)) return false;
  const task = item.task as Record<string,unknown>;
  return Object.keys(task).length === 3 && typeof task.id === "string" && /^[0-9a-f]{64}$/.test(task.id)
    && ["accepted", "running", "succeeded", "failed"].includes(task.state as string)
    && (task.state === "failed" ? ["submission_not_delivered", "system_restart_action_refused"].includes(task.error as string) : task.error === null);
}
