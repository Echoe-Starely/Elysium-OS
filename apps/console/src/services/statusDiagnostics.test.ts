import { afterEach, expect, it, vi } from "vitest";
import { systemStatusFixture } from "../fixtures/systemSnapshot";
import { diagnoseNetwork, isNetworkDiagnosis } from "./networkDiagnostics";
import { groupEvents, recentWarnings } from "./statusEvents";
import { HttpSystemGateway } from "./systemGateway";

const healthy = {
  schemaVersion: 1, source: "openwrt", observedAtEpochSeconds: 1_800_000_000,
  internet: "ok", dns: "ok", latencyMs: 23, endpoint: "dns.alidns.com",
};

afterEach(() => { vi.unstubAllGlobals(); });

it("never infers DNS from a reachable endpoint or latency from an unsuccessful test", () => {
  expect(isNetworkDiagnosis({ ...healthy, dns: "failed" })).toBe(true);
  expect(isNetworkDiagnosis({ ...healthy, endpoint: "cloudflare-dns.com", dns: "timeout" })).toBe(true);
  for (const internet of ["timeout", "unavailable", "tlsError", "failed"]) {
    expect(isNetworkDiagnosis({ ...healthy, internet, latencyMs: null, endpoint: null })).toBe(true);
    expect(isNetworkDiagnosis({ ...healthy, internet })).toBe(false);
  }
  for (const invalid of [{ endpoint: "other" }, { latencyMs: null }, { latencyMs: -2 }, { source: "mock" },
    { dns: "tlsError" }, { observedAtEpochSeconds: NaN }, { log: "raw data" }]) {
    expect(isNetworkDiagnosis({ ...healthy, ...invalid })).toBe(false);
  }
});

it("requests coverage separately and only posts an empty diagnostic with the current session", async () => {
  const fetcher = vi.fn().mockResolvedValueOnce(Response.json(systemStatusFixture))
    .mockResolvedValueOnce(Response.json(healthy))
    .mockResolvedValueOnce(Response.json({}, { status: 429 }))
    .mockResolvedValueOnce(Response.json({ ...healthy, dns: "bad" }));
  vi.stubGlobal("fetch", fetcher);
  const { signal } = new AbortController();
  await new HttpSystemGateway(fetcher).readStatus();
  expect(fetcher).toHaveBeenCalledTimes(1);
  expect(fetcher.mock.calls[0][0]).toBe("/api/v1/system/status?coverage=1");
  expect(await diagnoseNetwork("fixture", signal)).toEqual(healthy);
  expect(fetcher.mock.calls[1]).toEqual(["/api/v1/network/diagnostics", {
    method: "POST", cache: "no-store", signal, credentials: "same-origin",
    headers: { Accept: "application/json", "X-Elysium-CSRF": "fixture" },
  }]);
  await expect(diagnoseNetwork("fixture", signal)).rejects.toMatchObject({ status: 429 });
  await expect(diagnoseNetwork("fixture", signal)).rejects.toThrow("Invalid diagnostic result");
});

const event = {
  category: "world", title: "出站连接超时", detail: "World", severity: "danger" as const,
  id: "a", recordedAt: "2026-01-01T00:10:00Z", occurrences: 3,
};

it("keeps time details, distinct sources, levels and management actions when grouping", () => {
  const rows = [event, { ...event, id: "b", recordedAt: "2026-01-01T00:08:00Z" },
    { ...event, id: "c", severity: "warning" as const }, { ...event, id: "d", detail: "other" },
    { ...event, id: "e", category: "management" }, { ...event, id: "f", category: "management" }];
  const groups = groupEvents(rows);
  expect(groups).toHaveLength(5);
  expect(groups[0]).toMatchObject({ count: 6, latest: event, entries: rows.slice(0, 2) });
});

it("only includes dated alerts from the last five minutes by the device clock", () => {
  const history = [null, "2026-01-01T00:04:59Z", "2026-01-01T00:10:01Z"].map(recordedAt => ({ ...event, recordedAt }));
  expect(recentWarnings({ ...systemStatusFixture, observedAtEpochSeconds: Date.parse(event.recordedAt) / 1000,
    events: [event, ...history, { ...event, severity: "info" }] })).toEqual([event]);
});
