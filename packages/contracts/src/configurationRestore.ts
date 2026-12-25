import type { SystemUpdatePhase } from "./systemUpdate.ts";

export type ConfigurationRestoreAction = "prepare" | "schedule" | "cancel" | "restart";
export interface ConfigurationRestoreIdentity {
  manifestSha256: string;
  recoveryPointId: string;
}
export interface ConfigurationRestoreIntent extends ConfigurationRestoreIdentity {
  action: ConfigurationRestoreAction;
}
export interface ConfigurationRestoreTask extends ConfigurationRestoreIntent {
  id: string;
  state: "accepted" | "running" | "succeeded" | "failed";
  error: "submission_not_delivered" | "system_update_action_refused" | null;
}
export interface ConfigurationRestoreSnapshot {
  schemaVersion: 1;
  phase: Exclude<SystemUpdatePhase, "unsupported">;
  operation: ConfigurationRestoreIdentity | null;
}

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
function exactKeys(value: Record<string, unknown>, keys: string[]): boolean {
  const actual = Object.keys(value);
  return actual.length === keys.length && actual.every((key) => keys.includes(key));
}
function identifier(value: unknown): value is string {
  return typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
}
function pointId(value: unknown): value is string {
  return typeof value === "string" && /^[0-9]{20}$/.test(value)
    && value > "00000000000000000000" && value <= "18446744073709551615";
}
export function isConfigurationRestoreTask(value: unknown): value is ConfigurationRestoreTask {
  if (!record(value) || !exactKeys(value, ["id", "action", "manifestSha256", "recoveryPointId", "state", "error"])) return false;
  if (!identifier(value.id) || !identifier(value.manifestSha256) || !pointId(value.recoveryPointId)
    || !["prepare", "schedule", "cancel", "restart"].includes(value.action as string)
    || !["accepted", "running", "succeeded", "failed"].includes(value.state as string)) return false;
  return value.state === "failed"
    ? value.error === "submission_not_delivered" || value.error === "system_update_action_refused"
    : value.error === null;
}
export function isConfigurationRestoreSnapshot(value: unknown): value is ConfigurationRestoreSnapshot {
  if (!record(value) || !exactKeys(value, ["schemaVersion", "phase", "operation"]) || value.schemaVersion !== 1) return false;
  if (value.phase === "idle" || value.phase === "inconsistent") return value.operation === null;
  return ["preparing", "interrupted", "prepared", "awaitingBoot", "trial", "confirmed"].includes(value.phase as string)
    && (value.operation === null || (record(value.operation) && exactKeys(value.operation, ["manifestSha256", "recoveryPointId"])
      && identifier(value.operation.manifestSha256) && pointId(value.operation.recoveryPointId)));
}
