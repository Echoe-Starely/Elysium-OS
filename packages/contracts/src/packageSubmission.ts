import { isPackagePlanId } from "./packagePlanReview.ts";

export interface PackageTaskSubmissionRequest {
  intent: { action: "upgrade"; package: "rpcd" };
  expectedPlanId: string;
}

export interface PackageTaskAccepted {
  schemaVersion: 1;
  taskId: string;
  state: "running";
  statusUrl: string;
}

const record = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);
const exactKeys = (value: Record<string, unknown>, keys: string[]) => Object.keys(value).length === keys.length && Object.keys(value).every((key) => keys.includes(key));

export function isPackageTaskSubmissionRequest(value: unknown): value is PackageTaskSubmissionRequest {
  return record(value) && exactKeys(value, ["intent", "expectedPlanId"])
    && isPackagePlanId(value.expectedPlanId) && record(value.intent)
    && exactKeys(value.intent, ["action", "package"]) && value.intent.action === "upgrade" && value.intent.package === "rpcd";
}

export function isPackageTaskAccepted(value: unknown): value is PackageTaskAccepted {
  return record(value) && exactKeys(value, ["schemaVersion", "taskId", "state", "statusUrl"])
    && value.schemaVersion === 1 && isPackagePlanId(value.taskId) && value.state === "running"
    && value.statusUrl === `/api/v1/ecosystem/tasks/${value.taskId}`;
}
