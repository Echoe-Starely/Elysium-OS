export type PackageAction = "install" | "upgrade" | "remove";
export interface PackageIntent { action: PackageAction; package: string }
export interface PackageChange {
  action: PackageAction | "downgrade";
  package: string;
  fromVersion: string | null;
  toVersion: string | null;
}
export interface PackagePreflight {
  schemaVersion: 1;
  readOnly: true;
  canExecute: false;
  intent: PackageIntent;
  catalogStatus: "unavailable" | "verifiedFrozenIndexes";
  dependencyStatus: "notEvaluated" | "solved";
  stateFingerprint: string | null;
  changes: PackageChange[];
  blockers: string[];
  recovery: "unavailable";
}
const record = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const keys = (v: Record<string, unknown>, allowed: string[]) => Object.keys(v).length === allowed.length && Object.keys(v).every((k) => allowed.includes(k));
const name = (v: unknown): v is string => typeof v === "string" && /^[a-zA-Z0-9][a-zA-Z0-9+._-]{0,127}$/.test(v) && !v.endsWith(".apk");
const version = (v: unknown): v is string => typeof v === "string" && /^[a-zA-Z0-9+._~:-]{1,256}$/.test(v);
export function isPackageIntent(v: unknown): v is PackageIntent {
  return record(v) && keys(v, ["action", "package"]) && ["install", "upgrade", "remove"].includes(v.action as string) && name(v.package);
}
const reasons = ["executionDisabled", "recoveryUnavailable", "coreSystemChange", "noChanges", "targetRetained", "preflightBusy", "catalogUnavailable", "catalogMismatch", "unsupportedManager", "trustUnavailable", "stateChanged", "solverUnavailable", "solverRejected", "unsupportedSolverOutput", "unsupportedPlatform", "targetNotInstalled"];
export function isPackagePreflight(v: unknown): v is PackagePreflight {
  if (!record(v) || !keys(v, ["schemaVersion", "readOnly", "canExecute", "intent", "catalogStatus", "dependencyStatus", "stateFingerprint", "changes", "blockers", "recovery"])
    || v.schemaVersion !== 1 || v.readOnly !== true || v.canExecute !== false || v.recovery !== "unavailable" || !isPackageIntent(v.intent)
    || !["unavailable", "verifiedFrozenIndexes"].includes(v.catalogStatus as string)
    || !["notEvaluated", "solved"].includes(v.dependencyStatus as string)
    || !Array.isArray(v.changes) || v.changes.length > 512 || !Array.isArray(v.blockers) || v.blockers.length > reasons.length
    || !v.blockers.every((r) => reasons.includes(r)) || new Set(v.blockers).size !== v.blockers.length
    || !v.blockers.includes("executionDisabled") || !v.blockers.includes("recoveryUnavailable")) return false;
  const solved = v.dependencyStatus === "solved";
  if (solved !== (v.catalogStatus === "verifiedFrozenIndexes")
    || (solved ? typeof v.stateFingerprint !== "string" || !/^[a-f0-9]{64}$/.test(v.stateFingerprint) : v.stateFingerprint !== null || v.changes.length !== 0)) return false;
  const seen = new Set<string>();
  return v.changes.every((c) => {
    if (!record(c) || !keys(c, ["action", "package", "fromVersion", "toVersion"]) || !name(c.package) || seen.has(c.package)) return false;
    seen.add(c.package);
    if (c.action === "install") return c.fromVersion === null && version(c.toVersion);
    if (c.action === "remove") return version(c.fromVersion) && c.toVersion === null;
    return (c.action === "upgrade" || c.action === "downgrade") && version(c.fromVersion) && version(c.toVersion);
  });
}
