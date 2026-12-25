import type { SystemBootMode } from "./systemBoot.ts";

export interface BootDiagnosticsEntry {
  slot: "A" | "B" | "system";
  mode: SystemBootMode;
  milestone: "dataReady" | "networkReady" | "managementReady";
  deadlineReached: boolean;
}

export interface BootDiagnosticsSnapshot {
  schemaVersion: 1;
  current: BootDiagnosticsEntry;
  previous: BootDiagnosticsEntry | null;
}

function isEntry(value: unknown): value is BootDiagnosticsEntry {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const item = value as Record<string, unknown>;
  return Object.keys(item).length === 4
    && (item.slot === "A" || item.slot === "B" || item.slot === "system")
    && (item.mode === "normal" || item.mode === "safe")
    && (item.milestone === "dataReady" || item.milestone === "networkReady" || item.milestone === "managementReady")
    && typeof item.deadlineReached === "boolean" && (item.milestone !== "managementReady" || !item.deadlineReached);
}

export function isBootDiagnosticsSnapshot(value: unknown): value is BootDiagnosticsSnapshot {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const item = value as Record<string, unknown>;
  return Object.keys(item).length === 3 && item.schemaVersion === 1
    && isEntry(item.current) && (item.previous === null || isEntry(item.previous));
}
