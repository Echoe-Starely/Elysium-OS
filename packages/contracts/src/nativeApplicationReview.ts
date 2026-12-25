import { isNativeApplication, type NativeApplication } from "./nativeApplications.ts";
import { isPackagePlanId, isPackagePlanReview, type PackagePlanReview } from "./packagePlanReview.ts";

export interface NativeApplicationReviewRequest {
  expected: { applicationRevision: string; planId: string } | null;
}
export interface NativeApplicationReview {
  schemaVersion: 1;
  readOnly: true;
  canExecute: false;
  applicationRevision: string;
  application: NativeApplication;
  review: PackagePlanReview;
}
const record = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);
const keys = (value: Record<string, unknown>, expected: string[]) => Object.keys(value).length === expected.length && Object.keys(value).every((key) => expected.includes(key));
export const isNativeApplicationRevision = (value: unknown): value is string => typeof value === "string" && value.length === 68 && /^app-[a-f0-9]{64}$/.test(value);

export function isNativeApplicationReviewRequest(value: unknown): value is NativeApplicationReviewRequest {
  return record(value) && keys(value, ["expected"]) && (value.expected === null || (record(value.expected)
    && keys(value.expected, ["applicationRevision", "planId"]) && isNativeApplicationRevision(value.expected.applicationRevision) && isPackagePlanId(value.expected.planId)));
}
export function isNativeApplicationReview(value: unknown): value is NativeApplicationReview {
  return record(value) && keys(value, ["schemaVersion", "readOnly", "canExecute", "applicationRevision", "application", "review"])
    && value.schemaVersion === 1 && value.readOnly === true && value.canExecute === false && isNativeApplicationRevision(value.applicationRevision)
    && isNativeApplication(value.application) && value.application.state === "installed" && isPackagePlanReview(value.review)
    && value.review.preflight.intent.action === "upgrade" && value.review.preflight.intent.package === value.application.package;
}
