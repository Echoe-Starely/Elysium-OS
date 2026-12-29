import { effectScope, ref } from "vue";
import { afterEach, expect, it, vi } from "vitest";
import type { LiveTraffic } from "@elysium/os-contracts";
import { GatewayHttpError } from "./authGateway";
import { watchTraffic } from "./liveTraffic";
import { systemGateway } from "./systemGateway";

function sample(timeUnixMs: number, age = 10): LiveTraffic {
  return { asOfUnixMs: timeUnixMs + age, intervalMs: 1000,
    points: [{ timeUnixMs, downloadMbps: 0.004, uploadMbps: 0 }] };
}

function pending() {
  let resolve!: (v: LiveTraffic) => void;
  const promise = new Promise<LiveTraffic>(accept => { resolve = accept; });
  return { promise, resolve };
}

function start() {
  vi.useFakeTimers();
  vi.stubGlobal("window", globalThis);
  const active = ref(false);
  const expired = vi.fn();
  const read = vi.spyOn(systemGateway, "readTraffic");
  const scope = effectScope();
  const stream = scope.run(() => watchTraffic(() => active.value, expired))!;
  return { ...stream, active, expired, read, scope };
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

it("waits for a fresh observation on entry, then expires a repeated timestamp without inventing zero", async () => {
  const { active, read, data, state, scope } = start();
  read.mockResolvedValueOnce(sample(1000, 4100)).mockResolvedValue(sample(6000, 100));
  active.value = true;
  await vi.advanceTimersByTimeAsync(249);
  expect(state.value).toBe("waiting");
  await vi.advanceTimersByTimeAsync(1);
  expect(state.value).toBe("ready");
  await vi.advanceTimersByTimeAsync(2401);
  expect(state.value).toBe("paused");
  expect(read.mock.calls.length).toBeLessThanOrEqual(6);
  expect(data.value?.points).toEqual(sample(6000).points);
  read.mockResolvedValue(sample(9000));
  await vi.advanceTimersByTimeAsync(1000);
  expect(state.value).toBe("ready");
  expect(data.value?.points.at(-1)?.timeUnixMs).toBe(9000);
  scope.stop();
  expect(vi.getTimerCount()).toBe(0);
});

it("counts transit time, cancels pending reads and ignores responses after leaving", async () => {
  const { active, read, data, state, scope } = start();
  const slow = pending();
  read.mockReturnValueOnce(slow.promise).mockResolvedValue(sample(2000, 500));
  active.value = true;
  const signal = read.mock.calls[0][1];
  active.value = false;
  expect(signal.aborted).toBe(true);
  active.value = true;
  slow.resolve(sample(1000));
  await vi.advanceTimersByTimeAsync(1);
  expect(data.value?.points.at(-1)?.timeUnixMs).toBe(2000);
  const held = pending();
  read.mockReturnValue(held.promise);
  await vi.advanceTimersByTimeAsync(2000);
  expect(state.value).toBe("paused");
  expect(read).toHaveBeenCalledTimes(3);
  held.resolve(sample(3000, 1300));
  await vi.advanceTimersByTimeAsync(1);
  expect(state.value).toBe("paused");
  scope.stop();
  expect(vi.getTimerCount()).toBe(0);
});

it("stops on a legacy endpoint or expired session and never substitutes sample data", async () => {
  const { active, read, data, legacy, expired, scope } = start();
  read.mockRejectedValueOnce(new GatewayHttpError("", 404, null))
    .mockRejectedValueOnce(new GatewayHttpError("", 401, null));
  active.value = true;
  await vi.advanceTimersByTimeAsync(6000);
  expect(legacy.value).toBe(true);
  expect(read).toHaveBeenCalledTimes(1);
  expect(expired).not.toHaveBeenCalled();
  active.value = false;
  active.value = true;
  await vi.advanceTimersByTimeAsync(6000);
  expect(read).toHaveBeenCalledTimes(2);
  expect(legacy.value).toBe(false);
  expect(expired).toHaveBeenCalledTimes(1);
  expect(data.value).toBeUndefined();
  scope.stop();
});
