import type { AuthSession, SystemSnapshot } from "@elysium/os-contracts";
import { readSessionObservation } from "./sessionObservations";

export const trendWindowMs = 5 * 60_000;
export const sampleIntervalMs = 5_000;
const maxPoints = 60;

export interface TrendSample {
  time: number;
  receivedAt: number;
  uptimeSeconds: number;
  downloadMbps: number | null;
  uploadMbps: number | null;
  cpuPercent: number | null;
  cpuUsageWindowSeconds?: 5;
}

function isMetric(value: unknown): value is number | null {
  return value === null || typeof value === "number" && Number.isFinite(value) && value >= 0;
}
function isSample(value: unknown): value is TrendSample {
  if (!value || typeof value !== "object") return false;
  const s = value as Partial<TrendSample>;
  return Number.isSafeInteger(s.time) && Number.isSafeInteger(s.receivedAt)
    && Number.isSafeInteger(s.uptimeSeconds) && s.uptimeSeconds! >= 0
    && isMetric(s.downloadMbps) && isMetric(s.uploadMbps) && isMetric(s.cpuPercent)
    && (s.cpuUsageWindowSeconds === undefined || s.cpuUsageWindowSeconds === 5)
    && (s.cpuPercent === null || s.cpuPercent <= 100);
}

export function restoreTrendSamples(session: AuthSession | undefined): TrendSample[] {
  const rows = readSessionObservation("trend", session, trendWindowMs);
  if (!Array.isArray(rows) || rows.length > maxPoints || !rows.every(isSample)) return [];
  if (rows.some((row, index) => index > 0 && (row.time <= rows[index - 1].time || row.receivedAt < rows[index - 1].receivedAt))) return [];
  const now = Date.now();
  return rows.filter(row => row.receivedAt <= now && row.receivedAt > now - trendWindowMs);
}

export function appendTrendSample(previous: TrendSample[], snapshot: SystemSnapshot): TrendSample[] {
  const time = Date.parse(snapshot.observedAt);
  if (!Number.isFinite(time)) return previous;
  const point: TrendSample = {
    time, receivedAt: Date.now(), uptimeSeconds: snapshot.device.uptimeSeconds,
    downloadMbps: snapshot.network.downloadMbps, uploadMbps: snapshot.network.uploadMbps, cpuPercent: snapshot.resources.cpuPercent,
    cpuUsageWindowSeconds: snapshot.resources.cpuUsageWindowSeconds,
  };
  const last = previous.at(-1);
  if (!last || time < last.time || point.uptimeSeconds < last.uptimeSeconds
      || point.receivedAt < last.receivedAt || (point.uptimeSeconds + 1) * 1000 < time - last.time) return [point];
  const sameWindow = last.cpuUsageWindowSeconds === point.cpuUsageWindowSeconds;
  if (time === last.time && sameWindow) return previous;
  const recent = previous.filter(row => row.time < time && row.time > time - trendWindowMs && row.receivedAt > point.receivedAt - trendWindowMs);
  // Keep the traffic history across a firmware change. Old CPU readings used a different interval.
  const compatible = sameWindow ? recent : recent.map(row => ({ ...row, cpuPercent: null }));
  return [...compatible, point].slice(-maxPoints);
}
