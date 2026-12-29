import { expect, it, vi } from "vitest";
import { isLiveTraffic, type LiveTraffic } from "@elysium/os-contracts";
import { HttpSystemGateway } from "./systemGateway";
import { trafficRate, trafficScale } from "./trafficRate";
import { mergeTraffic, nextTrafficRead } from "./liveTraffic";

it("distinguishes missing readings from zero and tiny decimal bit rates", () => {
  for (const x of [undefined, null, NaN, Infinity, -1]) {
    expect(trafficRate(x)).toEqual({ value: "—", unit: "" });
  }
  for (const [mbps, value, unit] of [
    [0, "0", "bps"], [0.0000004, "<1", "bps"], [0.000024, "24", "bps"],
    [0.000999, "999", "bps"], [0.001, "1.0", "Kbps"], [0.005, "5.0", "Kbps"],
    [0.05, "50.0", "Kbps"], [0.1, "100", "Kbps"], [0.999, "999", "Kbps"],
    [1, "1.0", "Mbps"], [1.42, "1.4", "Mbps"], [1000, "1.0", "Gbps"],
  ] as const) expect(trafficRate(mbps)).toEqual({ value, unit });
});

it("keeps four ordered ticks with a small linear range and no clipped peak", () => {
  expect(trafficScale(0.005)).toEqual({ ceiling: 0.006, ticks: ["6", "4", "2", "0"], unit: "Kbps" });
  expect(trafficScale(55).unit).toBe("Mbps");
  for (const peak of [0, 0.000002, 0.000999, 0.0352, 0.867, 2.5, 98, 1024, 45000]) {
    const scale = trafficScale(peak);
    expect(scale.ceiling).toBeGreaterThanOrEqual(peak);
    const ticks = scale.ticks.map(Number);
    expect(ticks.at(-1)).toBe(0);
    expect(new Set(ticks).size).toBe(4);
    expect(ticks).toEqual([...ticks].sort((a, b) => b - a));
  }
});

function series(from: number, to: number): LiveTraffic {
  return { asOfUnixMs: to * 1000 + 10, intervalMs: 1000, points:
    Array.from({length: to - from + 1}, (_, i) => ({
      timeUnixMs: (i + from) * 1000, downloadMbps: 0.00004, uploadMbps: 0.005,
    })),
  };
}

it("accepts only bounded, ordered, measured samples", () => {
  const s = series(1, 301);
  expect(isLiveTraffic(s)).toBe(true);
  expect(isLiveTraffic(series(0, 301))).toBe(false);
  expect(isLiveTraffic({ ...s, intervalMs: 0 })).toBe(false);
  expect(isLiveTraffic({ ...s, points: s.points.reverse() })).toBe(false);
  expect(isLiveTraffic({ ...s, points: [{timeUnixMs: 50, downloadMbps: -1, uploadMbps: 1}] })).toBe(false);
  expect(isLiveTraffic({ ...s, intervalMs: null, points: [{timeUnixMs: 50, downloadMbps: null, uploadMbps: null}] })).toBe(true);
});

it("merges only overlapping cursors, drops old samples and never creates data in a gap", () => {
  const first = series(0, 300);
  expect(mergeTraffic(first, series(300, 300))).toEqual(first);
  expect(mergeTraffic(first, series(300, 302))).toEqual(series(2, 302));
  expect(mergeTraffic(first, series(320, 322))).toEqual(series(320, 322));
  expect(mergeTraffic(first, series(1, 3))).toEqual(series(1, 3));
  expect(nextTrafficRead(80)).toBe(1000);
  expect(nextTrafficRead(1234)).toBe(200);
  expect(nextTrafficRead(5000)).toBe(1000);
});

it("requests only the traffic delta and respects cancellation and access errors", async () => {
  const sample = series(31, 32);
  const fetcher = vi.fn().mockResolvedValueOnce(Response.json(sample))
    .mockResolvedValueOnce(Response.json({ error: "not_authorized" }, {status: 401}));
  const api = new HttpSystemGateway(fetcher);
  const { signal } = new AbortController();
  expect(await api.readTraffic(31000, signal)).toEqual(sample);
  expect(fetcher).toHaveBeenCalledWith("/api/v1/system/traffic?since=31000", expect.objectContaining({
    signal, cache: "no-store", credentials: "same-origin", method: "GET",
  }));
  await expect(api.readTraffic(undefined, signal)).rejects.toMatchObject({ status: 401 });
});
