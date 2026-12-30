import type { SystemStatusSnapshot } from "@elysium/os-contracts";

type Event = SystemStatusSnapshot["events"][number];
type Group = { key: string; latest: Event; entries: Event[]; count: number };

// Preserve the device's newest-first ordering. Management actions stay auditable
// as individual records, even if they have the same label.
export function groupEvents(events: Event[]) {
  const groups = new Map<string, Group>();
  for (const row of events) {
    const key = JSON.stringify([row.category, row.severity, row.detail, row.title, row.titleEn,
      row.category === "management" ? row.id : null]);
    const group = groups.get(key) ?? { key, latest: row, entries: [], count: 0 };
    group.entries.push(row);
    group.count += row.occurrences;
    groups.set(key, group);
  }
  return Array.from(groups.values());
}

export function recentWarnings(status?: SystemStatusSnapshot) {
  if (!status) return [];
  const now = status.observedAtEpochSeconds * 1000;
  return status.events.filter(row => {
    if (row.severity === "info" || !row.recordedAt) return false;
    const age = now - Date.parse(row.recordedAt);
    return age >= 0 && age <= 300_000;
  });
}
