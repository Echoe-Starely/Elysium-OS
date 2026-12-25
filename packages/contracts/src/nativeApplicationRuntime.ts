import { isNativeApplication, type NativeApplication } from "./nativeApplications.ts";
import { isNativeApplicationRevision } from "./nativeApplicationReview.ts";

export interface NativeServiceRuntime {
  name: string;
  registered: boolean;
  instances: number;
  runningInstances: number;
}
export interface NativeApplicationRuntime {
  schemaVersion: 1;
  source: "openwrt";
  readOnly: true;
  canExecute: false;
  scope: "procdRuntimeObservationOnly";
  healthStatus: "notEvaluated";
  observedAtEpochSeconds: number;
  applicationRevision: string;
  application: NativeApplication;
  services: NativeServiceRuntime[];
}
const record = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);
const keys = (value: Record<string, unknown>, expected: string[]) => Object.keys(value).length === expected.length && Object.keys(value).every((key) => expected.includes(key));
const count = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) >= 0 && (value as number) <= 1024;

export function isNativeApplicationRuntime(value: unknown): value is NativeApplicationRuntime {
  if (!record(value) || !keys(value, ["schemaVersion", "source", "readOnly", "canExecute", "scope", "healthStatus", "observedAtEpochSeconds", "applicationRevision", "application", "services"])
    || value.schemaVersion !== 1 || value.source !== "openwrt" || value.readOnly !== true || value.canExecute !== false
    || value.scope !== "procdRuntimeObservationOnly" || value.healthStatus !== "notEvaluated" || !Number.isSafeInteger(value.observedAtEpochSeconds) || (value.observedAtEpochSeconds as number) < 0
    || !isNativeApplicationRevision(value.applicationRevision) || !isNativeApplication(value.application) || value.application.state !== "installed"
    || !Array.isArray(value.services) || value.services.length !== value.application.services.length) return false;
  const application = value.application;
  let total = 0;
  return value.services.every((service, index) => {
    if (!record(service) || !keys(service, ["name", "registered", "instances", "runningInstances"]) || service.name !== application.services[index]
      || typeof service.registered !== "boolean" || !count(service.instances) || !count(service.runningInstances) || service.runningInstances > service.instances
      || (!service.registered && service.instances !== 0)) return false;
    total += service.instances;
    return total <= 1024;
  });
}
