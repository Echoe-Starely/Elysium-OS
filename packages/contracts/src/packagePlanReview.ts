import { isPackageIntent, isPackagePreflight, type PackageIntent, type PackagePreflight } from "./packagePreflight.ts";

export interface PackagePlanReviewRequest {
  intent: PackageIntent;
  expectedPlanId: string | null;
}
export interface PackagePlanReview {
  schemaVersion: 1;
  readOnly: true;
  canExecute: false;
  planId: string | null;
  preflight: PackagePreflight;
}
const record = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const keys = (v: Record<string, unknown>, allowed: string[]) => Object.keys(v).length === allowed.length && Object.keys(v).every((k) => allowed.includes(k));
export const isPackagePlanId = (v: unknown): v is string => typeof v === "string" && v.length === 67 && /^tx-[a-f0-9]{64}$/.test(v);
export function isPackagePlanReviewRequest(v: unknown): v is PackagePlanReviewRequest {
  return record(v) && keys(v, ["intent", "expectedPlanId"]) && isPackageIntent(v.intent)
    && (v.expectedPlanId === null || isPackagePlanId(v.expectedPlanId));
}
export function isPackagePlanReview(v: unknown): v is PackagePlanReview {
  if (!record(v) || !keys(v, ["schemaVersion", "readOnly", "canExecute", "planId", "preflight"])
    || v.schemaVersion !== 1 || v.readOnly !== true || v.canExecute !== false || !isPackagePreflight(v.preflight)) return false;
  const p = v.preflight;
  const comparable = p.dependencyStatus === "solved" && p.blockers.length === 2 && p.changes.length > 0
    && p.changes.every((c) => c.fromVersion === null || c.toVersion === null || c.fromVersion !== c.toVersion);
  return comparable ? isPackagePlanId(v.planId) : v.planId === null;
}
