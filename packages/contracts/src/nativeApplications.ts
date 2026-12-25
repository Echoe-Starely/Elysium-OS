import { isPackageIntent } from "./packagePreflight.ts";

export interface NativeApplication {
  schemaVersion: 1;
  id: string;
  name: string;
  version: string;
  package: string;
  runtime: "systemService";
  services: string[];
  requestedCapabilities: string[];
  packageVersion: string | null;
  state: "installed" | "packageMissing" | "ownershipUnavailable" | "ownershipMismatch";
  trustStatus: "notEvaluated";
}
export interface NativeApplicationCatalogue {
  schemaVersion: 1;
  source: "openwrt" | "mock";
  observedAtEpochSeconds: number;
  readOnly: true;
  grantsCapabilities: false;
  applications: NativeApplication[];
}
const record = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);
const keys = (value: Record<string, unknown>, expected: string[]) => Object.keys(value).length === expected.length && Object.keys(value).every((key) => expected.includes(key));
const unique = (value: unknown, limit: number, valid: (entry: unknown) => boolean): value is string[] => Array.isArray(value) && value.length <= limit && value.every(valid) && new Set(value).size === value.length;
export const isNativeApplicationId = (value: unknown): value is string => typeof value === "string" && value.length >= 3 && value.length <= 96 && value.split(".").every((part) => part.trim() === part && /^[a-z][a-z0-9-]*$/.test(part));
const service = (value: unknown) => typeof value === "string" && value.length > 0 && value.length <= 128 && value.trim() === value && value !== "." && value !== ".." && /^[A-Za-z0-9+._-]+$/.test(value);
const capability = (value: unknown) => typeof value === "string" && ["system.read", "system.update.write", "network.read", "network.write", "package.write"].includes(value);

export function isNativeApplication(value: unknown): value is NativeApplication {
  if (!record(value) || !keys(value, ["schemaVersion", "id", "name", "version", "package", "runtime", "services", "requestedCapabilities", "packageVersion", "state", "trustStatus"])
    || value.schemaVersion !== 1 || !isNativeApplicationId(value.id) || typeof value.name !== "string" || value.name.length === 0
    || new TextEncoder().encode(value.name).length > 128 || /[\u0000-\u001f\u007f-\u009f]/.test(value.name)
    || typeof value.version !== "string" || value.version.length === 0 || value.version.length > 64 || value.version.trim() !== value.version || !/^[A-Za-z0-9.+_-]+$/.test(value.version)
    || typeof value.package !== "string" || value.package.trim() !== value.package || !isPackageIntent({ action: "upgrade", package: value.package }) || value.runtime !== "systemService"
    || !unique(value.services, 16, service) || value.services.length === 0 || !unique(value.requestedCapabilities, 4, capability)
    || value.trustStatus !== "notEvaluated" || !["installed", "packageMissing", "ownershipUnavailable", "ownershipMismatch"].includes(value.state as string)) return false;
  return value.state === "packageMissing" ? value.packageVersion === null
    : typeof value.packageVersion === "string" && value.packageVersion.length > 0 && value.packageVersion.length <= 256 && !/[\u0000-\u001f\u007f-\u009f]/.test(value.packageVersion);
}

export function isNativeApplicationCatalogue(value: unknown): value is NativeApplicationCatalogue {
  if (!record(value) || !keys(value, ["schemaVersion", "source", "observedAtEpochSeconds", "readOnly", "grantsCapabilities", "applications"])
    || value.schemaVersion !== 1 || !["openwrt", "mock"].includes(value.source as string)
    || !Number.isSafeInteger(value.observedAtEpochSeconds) || (value.observedAtEpochSeconds as number) < 0
    || value.readOnly !== true || value.grantsCapabilities !== false || !Array.isArray(value.applications) || value.applications.length > 64
    || !value.applications.every(isNativeApplication)) return false;
  const ids = value.applications.map((application) => application.id);
  return new Set(ids).size === ids.length && (value.source !== "mock" || ids.length === 0);
}
