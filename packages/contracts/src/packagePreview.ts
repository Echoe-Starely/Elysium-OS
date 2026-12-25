import { isPackageIntent, type PackageAction, type PackageIntent } from "./packagePreflight.ts";

const blockers = ["already_installed", "already_latest", "not_installed", "task_in_progress"] as const;
export type PackagePreviewBlocker = typeof blockers[number];

export interface PackagePreviewPlan {
  schemaVersion: 1;
  source: "mock";
  intent: PackageIntent;
  planId: string;
  fromVersion: string | null;
  toVersion: string | null;
  blocker: PackagePreviewBlocker | null;
}

export interface PackagePreviewTask {
  id: string;
  action: PackageAction;
  state: "queued" | "running" | "succeeded" | "failed";
  fromVersion: string | null;
  toVersion: string | null;
  error: "simulated_failure" | null;
}

export interface PackagePreviewSnapshot {
  schemaVersion: 1;
  source: "mock";
  package: string;
  installedVersion: string | null;
  tasks: PackagePreviewTask[];
}

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function version(value: unknown): value is string | null {
  return value === null || (typeof value === "string" && /^[a-zA-Z0-9+._~:-]{1,256}$/.test(value));
}

function versionChange(action: unknown, from: unknown, to: unknown): boolean {
  if (!version(from) || !version(to)) return false;
  if (action === "install") return from === null && to !== null;
  if (action === "remove") return from !== null && to === null;
  return action === "upgrade" && from !== null && to !== null && from !== to;
}

export function isPackagePreviewPlan(value: unknown): value is PackagePreviewPlan {
  if (!record(value) || value.schemaVersion !== 1 || value.source !== "mock" || !isPackageIntent(value.intent)
    || typeof value.planId !== "string" || !/^preview-[a-f0-9]{16}-\d{1,10}-(install|upgrade|remove)$/.test(value.planId)
    || !value.planId.endsWith(`-${value.intent.action}`)) return false;
  return value.blocker === null
    ? versionChange(value.intent.action, value.fromVersion, value.toVersion)
    : blockers.some((blocker) => blocker === value.blocker) && version(value.fromVersion) && version(value.toVersion);
}

export function isPackagePreviewTask(value: unknown): value is PackagePreviewTask {
  return record(value) && typeof value.id === "string" && /^preview-[a-f0-9]{16}-\d{1,10}$/.test(value.id)
    && versionChange(value.action, value.fromVersion, value.toVersion)
    && (value.state === "failed" ? value.error === "simulated_failure"
      : (value.state === "queued" || value.state === "running" || value.state === "succeeded") && value.error === null);
}

export function isPackagePreviewSnapshot(value: unknown): value is PackagePreviewSnapshot {
  return record(value) && value.schemaVersion === 1 && value.source === "mock"
    && isPackageIntent({ action: "install", package: value.package }) && version(value.installedVersion)
    && Array.isArray(value.tasks) && value.tasks.length <= 8 && value.tasks.every(isPackagePreviewTask)
    && new Set(value.tasks.map((task) => task.id)).size === value.tasks.length;
}
