/** A latency probe measures the running proxy generation, never a browser or arbitrary URL. */
export interface WorldLatency {
  schemaVersion: 1;
  generation: string;
  target: string;
  delay: number | null;
}

export function isWorldLatency(value: unknown): value is WorldLatency {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const item = value as Record<string, unknown>;
  return item.schemaVersion === 1 && typeof item.generation === "string" && /^[a-f0-9]{64}$/.test(item.generation)
    && typeof item.target === "string" && (/^[NG][a-f0-9]{64}$/.test(item.target) || item.target === "DIRECT")
    && (item.delay === null || typeof item.delay === "number" && Number.isSafeInteger(item.delay) && item.delay >= 0 && item.delay <= 60_000);
}
