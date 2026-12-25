import { isPackageTaskStatus, type PackageTaskStatus } from "./packageRecovery.ts";

export interface PackageTaskList {
  schemaVersion: 1;
  readOnly: true;
  canExecute: false;
  queue: { capacity: 16; tasks: PackageTaskStatus[] | null };
  journal: { capacity: 256; tasks: PackageTaskStatus[] | null };
}
const record = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);
const keys = (value: Record<string, unknown>, expected: string[]) => Object.keys(value).length === expected.length && Object.keys(value).every((key) => expected.includes(key));
function window(value: unknown, source: "queue" | "journal", capacity: number): boolean {
  if (!record(value) || !keys(value, ["capacity", "tasks"]) || value.capacity !== capacity) return false;
  if (value.tasks === null) return true;
  if (!Array.isArray(value.tasks) || value.tasks.length > capacity || !value.tasks.every((task) => isPackageTaskStatus(task) && task.source === source)) return false;
  const ids = value.tasks.map((task) => task.taskId);
  return new Set(ids).size === ids.length && (source !== "queue" || value.tasks.filter((task) => task.state === "running").length <= 1);
}
export function isPackageTaskList(value: unknown): value is PackageTaskList {
  return record(value) && keys(value, ["schemaVersion", "readOnly", "canExecute", "queue", "journal"])
    && value.schemaVersion === 1 && value.readOnly === true && value.canExecute === false
    && window(value.queue, "queue", 16) && window(value.journal, "journal", 256)
    && ((value.queue as PackageTaskList["queue"]).tasks !== null || (value.journal as PackageTaskList["journal"]).tasks !== null);
}
