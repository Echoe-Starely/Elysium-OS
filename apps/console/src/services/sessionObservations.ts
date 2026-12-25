import type { AuthSession } from "@elysium/os-contracts";

const names = ["trend", "storage", "storage-summary", "storage-panel", "storage-layout"] as const;
type ObservationName = typeof names[number];
const prefix = "elysium-os.observation.v1.";

function scope(session: AuthSession | undefined) {
  if (!session?.authenticated || !session.capabilities.includes("system.read") || !session.csrfToken) return;
  // The server has already confirmed access. This checksum only distinguishes
  // successive sessions at the same origin without storing their credentials.
  let tag = 2166136261;
  for (const ch of JSON.stringify([session.username, session.csrfToken])) tag = Math.imul(tag ^ ch.charCodeAt(0), 16777619);
  return `${session.expiresAt ?? "preview"}:${tag >>> 0}`;
}

export function readSessionObservation(name: ObservationName, session: AuthSession | undefined, maxAgeMs: number): unknown {
  try {
    const owner = scope(session);
    if (!owner) return;
    const stored = JSON.parse(window.sessionStorage.getItem(prefix + name) ?? "null");
    if (stored?.owner !== owner || !Number.isFinite(stored.savedAt)) return;
    const age = Date.now() - stored.savedAt;
    if (age >= 0 && age < maxAgeMs) return stored.value;
  } catch { /* History is optional if storage is disabled or corrupt. */ }
}

export function writeSessionObservation(name: ObservationName, session: AuthSession | undefined, value: unknown) {
  try {
    const owner = scope(session);
    if (owner) window.sessionStorage.setItem(prefix + name, JSON.stringify({ owner, savedAt: Date.now(), value }));
  } catch { /* Live updates still work without browser storage. */ }
}

export function clearSessionObservations() {
  try {
    for (const name of names) window.sessionStorage.removeItem(prefix + name);
  } catch { /* Storage can be disabled. */ }
}
