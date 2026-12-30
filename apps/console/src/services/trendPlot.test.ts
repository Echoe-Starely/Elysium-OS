import { expect, it } from "vitest";
import { plotSeries, plotWindow } from "./trendPlot";

const end = 600_000;
const row = (secondsAgo: number, downloadMbps: number | null, uploadMbps: number | null) =>
  ({ time: end - secondsAgo * 1000, downloadMbps, uploadMbps, cpuPercent: null });
const burst = row(16, 1.1, 74.8);
const history = [row(61, 1521, 900), row(60, 2, 0.1), row(17, 0.5, 0.1), burst, row(15, 1, 0), row(0, 0, 0)];
const minute = (rows: typeof history) => plotWindow(rows, end, 60_000);

it("uses the same inclusive inspection and rendering window without an offscreen peak", () => {
  const rows = minute([...history, row(-1, 3000, 3000)]);
  expect(rows).toEqual(history.slice(1));
  const down = plotSeries(rows, "downloadMbps", end, 60_000, 7000);
  expect(down.scale.unit).toBe("Mbps");
  expect(down.scale.ceiling).toBeLessThan(3);
  expect(down.path).toMatch(/^M0\.00 /);
  expect(down.path).toContain("M640.00 ");
  const five = plotSeries(plotWindow(history, end, 300_000), "downloadMbps", end, 300_000, 7000);
  expect(five.scale.unit).toBe("Gbps");
});

it("keeps a 74.8 Mbps upload visible alongside a real in-window gigabit download", () => {
  const rows = minute([row(60, 1521, 0.1), ...history.slice(2)]);
  const down = plotSeries(rows, "downloadMbps", end, 60_000, 7000);
  const up = plotSeries(rows, "uploadMbps", end, 60_000, 7000);
  expect(down.scale).toMatchObject({ unit: "Gbps", ceiling: 1800 });
  expect(up.scale).toMatchObject({ unit: "Mbps", ceiling: 75 });
  expect(up.top(burst)).toBeCloseTo((108 - 102 * 74.8 / 75) / 112 * 100);
  expect(up.top(burst)).toBeLessThan(6);
  expect(up.path).toContain("L469.33 6.27");
  expect(down.path).toContain("L469.33 ");
  expect(up.latest).toBeCloseTo(108 / 112 * 100);
  expect(up.connected).toBe(true);
});

it("retains zeros, breaks on missing samples or long gaps, and never invents live tips", () => {
  const rows = [row(12, 0, 0), row(11, 0, null), row(10, 0, 0.005), row(1, 0, 0), row(0, null, null)];
  const up = plotSeries(rows, "uploadMbps", end, 60_000, 7000);
  expect(up.scale.unit).toBe("Kbps");
  expect(up.path.match(/M/g)).toHaveLength(3);
  expect(up.path).not.toContain("L");
  expect(up.top(rows[1])).toBeUndefined();
  expect(up.latest).toBeUndefined();
  expect(up.connected).toBe(false);
  expect(plotSeries(rows, "downloadMbps", end, 60_000, 7000).connected).toBe(true);
  expect(plotSeries([], "uploadMbps", end, 60_000, 7000).path).toBe("");
});

const cpuSample = (s: number, cpuPercent: number | null) => ({ ...row(s, null, null), cpuPercent });

it("shows low CPU usage on a zero-based percentage scale driven by the visible window", () => {
  const samples = [cpuSample(61, 99), cpuSample(10, 0), cpuSample(5, 1.4), cpuSample(0, 1.6)];
  const cpu = plotSeries(plotWindow(samples, end, 60_000), "cpuPercent", end, 60_000, 15_000);
  expect(cpu.scale).toEqual({ ceiling: 6, ticks: ["6", "4", "2", "0"], unit: "%" });
  expect(cpu.top(samples[1])).toBeCloseTo(108 / 112 * 100);
  expect(cpu.latest).toBeCloseTo((108 - 102 * 1.6 / 6) / 112 * 100);
  expect(cpu.connected).toBe(true);
  const five = plotSeries(samples, "cpuPercent", end, 300_000, 15_000);
  expect(five.scale.ceiling).toBe(100);
  expect(five.top(cpuSample(0, 100))).toBeCloseTo(6 / 112 * 100);
});

it("keeps CPU gaps and unavailable samples distinct from zero", () => {
  const samples = [cpuSample(40, 25), cpuSample(15, 0), cpuSample(10, null), cpuSample(5, 2), cpuSample(0, null)];
  const cpu = plotSeries(samples, "cpuPercent", end, 60_000, 15_000);
  expect(cpu.scale.ceiling).toBe(30);
  expect(cpu.path.match(/M/g)).toHaveLength(3);
  expect(cpu.connected).toBe(false);
  expect(cpu.latest).toBeUndefined();
  expect(cpu.top(samples[2])).toBeUndefined();
  expect(plotSeries([], "cpuPercent", end, 60_000, 15_000).path).toBe("");
});
