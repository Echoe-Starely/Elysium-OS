import { isPackageIntent, type PackageAction } from "./packagePreflight.ts";

export interface PackageTargetChange {
  action: PackageAction | "downgrade";
  fromVersion: string | null;
  toVersion: string | null;
}

/** Durable journal state, not live progress or a retry/recovery permission. */
export interface PackageOperation {
  id: string;
  action: PackageAction;
  package: string;
  state: "prepared" | "applying" | "succeeded" | "rolledBack" | "cancelled" | "recoveryRequired";
  changeCount: number;
  targetChange: PackageTargetChange | null;
}

export interface PackageOperationHistory {
  schemaVersion: 1;
  readOnly: true;
  canExecute: false;
  operations: PackageOperation[];
}

const record = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);
const keys = (value: Record<string, unknown>, expected: string[]) =>
  Object.keys(value).length === expected.length && Object.keys(value).every((key) => expected.includes(key));
// Match the journal's validated version bytes, rather than the solver's grammar.
const version = (value: unknown): value is string => typeof value === "string" && /^[!-~]{1,256}$/.test(value);

function targetChange(value: unknown): value is PackageTargetChange | null {
  if (value === null) return true;
  if (!record(value) || !keys(value, ["action", "fromVersion", "toVersion"])) return false;
  if (value.action === "install") return value.fromVersion === null && version(value.toVersion);
  if (value.action === "remove") return version(value.fromVersion) && value.toVersion === null;
  return (value.action === "upgrade" || value.action === "downgrade")
    && version(value.fromVersion) && version(value.toVersion) && value.fromVersion !== value.toVersion;
}

export function isPackageOperationHistory(value: unknown): value is PackageOperationHistory {
  if (!record(value) || !keys(value, ["schemaVersion", "readOnly", "canExecute", "operations"])
    || value.schemaVersion !== 1 || value.readOnly !== true || value.canExecute !== false
    || !Array.isArray(value.operations) || value.operations.length > 256) return false;
  const seen = new Set<string>();
  return value.operations.every((operation: unknown) => {
    if (!record(operation) || !keys(operation, ["id", "action", "package", "state", "changeCount", "targetChange"])
      || typeof operation.id !== "string" || !/^tx-[a-f0-9]{64}$/.test(operation.id) || seen.has(operation.id)
      || !isPackageIntent({ action: operation.action, package: operation.package })
      || !["prepared", "applying", "succeeded", "rolledBack", "cancelled", "recoveryRequired"].includes(operation.state as string)
      || typeof operation.changeCount !== "number" || !Number.isInteger(operation.changeCount)
      || operation.changeCount < 1 || operation.changeCount > 512 || !targetChange(operation.targetChange)) return false;
    seen.add(operation.id);
    return true;
  });
}
