import { h, reactive } from "vue";
import { renderToString } from "vue/server-renderer";
import { afterEach, expect, it, vi } from "vitest";
import { isUplinkProbe, type UplinkProbe, type UplinkRuntimeSnapshot } from "@elysium/os-contracts";
import { HttpNetworkGateway } from "../services/networkGateway";
import { createProbeController, dialApplyError, permitMatches, probeEligibility, probeResult, speedComparison } from "../services/uplinkProbe";
import NetworkDialProbe from "./NetworkDialProbe.vue";

const idle: UplinkProbe = {
  id: 0, phase: "idle", outcome: "pending", stableHardwareId: "", primaryIp: null, secondaryIp: null,
  primaryOnline: false, restored: false, speedTest: false, speedError: false, single: null, dual: null,
};
const dialing: UplinkProbe = {
  ...idle, id: 42, phase: "dialing", stableHardwareId: "port", primaryIp: "192.0.2.2", primaryOnline: true,
};
const verified: UplinkProbe = {
  ...dialing, phase: "finished", outcome: "verified", secondaryIp: "198.51.100.2", speedTest: true, restored: true,
  single: { downloadMbps: 200, uploadMbps: 40 }, dual: { downloadMbps: 361.22, uploadMbps: 39.85 },
};
function gateway() {
  return {
    readProbe: vi.fn(async () => idle),
    startProbe: vi.fn(async () => dialing),
    cancelProbe: vi.fn(async () => ({ ...dialing, phase: "restoring" } as UplinkProbe)),
  };
}
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

it("accepts bounded status data and rejects credentials or malformed measurements", () => {
  for (const probe of [idle, dialing, verified, { ...verified, permitSeconds: 120 }]) expect(isUplinkProbe(probe)).toBe(true);
  for (const invalid of [
    { ...verified, id: 0 }, { ...verified, phase: "active" }, { ...verified, outcome: "ok" },
    { ...verified, password: "private" }, { ...verified, primaryIp: "not-an-ip" },
    { ...verified, permitSeconds: 121 }, { ...verified, permitSeconds: -1 }, { ...verified, permitSeconds: 1.5 },
    { ...verified, single: { ...verified.single, username: "private" } },
    { ...verified, dual: { downloadMbps: -1, uploadMbps: 0 } },
    { ...verified, dual: { downloadMbps: 0, uploadMbps: Infinity } },
  ]) expect(isUplinkProbe(invalid)).toBe(false);
});

it("sends only the identifier and explicit speed opt-in, and scopes cancellation to the task", async () => {
  const calls: Array<{ url: string; body: unknown; csrf?: string | null }> = [];
  const http = new HttpNetworkGateway(async (url, init) => {
    calls.push({ url: String(url), body: init?.body && JSON.parse(String(init.body)),
      csrf: new Headers(init?.headers).get("X-Elysium-CSRF") });
    return Response.json(dialing);
  }, () => "session");
  await http.readProbe();
  await http.startProbe("port", false);
  await http.cancelProbe(42);
  const url = "/api/v1/network/uplinks/probe";
  expect(calls).toEqual([
    { url, body: undefined, csrf: null },
    { url, body: { stableHardwareId: "port", speedTest: false }, csrf: "session" },
    { url: url + "/cancel", body: { id: 42 }, csrf: "session" },
  ]);
});

it("limits testing to a saved, online, single PPPoE session without unsaved edits", () => {
  const saved: UplinkRuntimeSnapshot = {
    schemaVersion: 1, source: "simulation", observedAtEpochSeconds: 123,
    uplinks: [{
      stableHardwareId: "port", kernelName: "eth0", interfaceName: "wan", connection: "pppoe", state: "online",
      reason: "none", physicalLink: "connected", health: "online", ipv4Address: "192.0.2.1", uptimeSeconds: 5,
      canReconnect: true, automaticReconnect: { state: "notNeeded", enabled: true, attempts: 0, nextAttemptAt: null },
    }],
  };
  expect(probeEligibility(saved, "port", false)).toBe("");
  const valid = { ...verified, permitSeconds: 100, primaryIp: "192.0.2.1" };
  expect(permitMatches(valid, saved, "port")).toBe(true);
  for (const invalid of [
    { ...valid, primaryOnline: false }, { ...valid, restored: false }, { ...valid, secondaryIp: null },
    { ...valid, permitSeconds: 0 }, { ...valid, permitSeconds: undefined }, { ...valid, primaryIp: "192.0.2.3" },
    { ...valid, stableHardwareId: "other" }, { ...valid, outcome: "rejected" as const },
  ]) expect(permitMatches(invalid, saved, "port")).toBe(false);
  expect(probeEligibility(saved, "port", true)).toBeTruthy();
  expect(probeEligibility(saved, "another", false)).toBeTruthy();
  expect(probeEligibility({ ...saved, uplinks: [...saved.uplinks, ...saved.uplinks] }, "port", false)).toBeTruthy();
  saved.uplinks[0].state = "offline";
  expect(permitMatches(valid, saved, "port")).toBe(false);
  expect(probeEligibility(saved, "port", false)).toBeTruthy();
  saved.uplinks[0].state = "online";
  saved.uplinks[0].connection = "dhcp";
  expect(probeEligibility(saved, "port", false)).toBeTruthy();
});

it("expires the device's permit even with a skewed clock and no further polling", async () => {
  vi.useFakeTimers();
  const remote = gateway();
  remote.readProbe.mockResolvedValue({ ...verified, permitSeconds: 2 });
  const probe = createProbeController(remote, () => true);
  probe.mount();
  await vi.advanceTimersByTimeAsync(0);
  expect(probe.permitId.value).toBe(42);
  await vi.advanceTimersByTimeAsync(2_000);
  expect(probe.permitId.value).toBeUndefined();
  expect(remote.readProbe).toHaveBeenCalledOnce();
  probe.dispose();
});

it("distinguishes a restored configuration, an unreachable WAN and an unconfirmed response", () => {
  expect(dialApplyError(new Error("secondary PPPoE failed; restored primary configuration"))).toContain("已恢复主线配置");
  expect(dialApplyError(new Error("secondary PPPoE failed; waiting for primary internet"))).toContain("尚未确认");
  expect(dialApplyError(new Error("a recent successful dual PPPoE check on the same primary connection is required"))).toContain("失效");
  expect(dialApplyError(new Error("untrusted details"))).toContain("未能确认");
});

it("serializes starts and keeps controls locked until cancellation has completed cleanup", async () => {
  vi.useFakeTimers();
  const remote = gateway();
  const probe = createProbeController(remote, () => true);
  probe.mount();
  await vi.advanceTimersByTimeAsync(0);
  await Promise.all([probe.start("port", true), probe.start("port", false)]);
  expect(remote.startProbe).toHaveBeenCalledOnce();
  expect(remote.startProbe).toHaveBeenCalledWith("port", true);
  await Promise.all([probe.cancel(), probe.cancel()]);
  expect(remote.cancelProbe).toHaveBeenCalledOnce();
  expect(remote.cancelProbe).toHaveBeenCalledWith(42);
  expect(probe.locked.value).toBe(true);
  remote.readProbe.mockResolvedValueOnce({ ...dialing, phase: "finished", outcome: "cancelled", restored: true });
  await vi.advanceTimersByTimeAsync(1250);
  expect(probe.locked.value).toBe(false);
  probe.dispose();
});

it("checks a lost submission reply without resending, then resumes the device task on reopen", async () => {
  vi.useFakeTimers();
  const remote = gateway();
  const probe = createProbeController(remote, () => true);
  probe.mount();
  await vi.advanceTimersByTimeAsync(0);
  remote.startProbe.mockRejectedValueOnce(new Error("reply lost"));
  remote.readProbe.mockRejectedValueOnce(new Error("offline"));
  await probe.start("port", true);
  expect(probe.locked.value).toBe(true);
  await probe.start("port", true);
  expect(remote.startProbe).toHaveBeenCalledOnce();
  remote.readProbe.mockResolvedValue(dialing);
  await vi.advanceTimersByTimeAsync(4000);
  expect(probe.active.value).toBe(true);
  probe.dispose();
  expect(remote.cancelProbe).not.toHaveBeenCalled();
  const reopened = createProbeController(remote, () => true);
  reopened.mount();
  await vi.advanceTimersByTimeAsync(0);
  expect(reopened.task.value?.id).toBe(42);
  reopened.dispose();
});

it("presents measured changes without inventing missing rates or dividing by zero", () => {
  const rows = speedComparison(verified.single, verified.dual);
  expect(rows[0]).toMatchObject({ delta: "+161.22", percentage: "+80.61%" });
  expect(rows[1]).toMatchObject({ delta: "-0.15", percentage: "-0.38%" });
  expect(speedComparison(verified.single, null)[0]).toMatchObject({ after: "—", delta: "—", percentage: "" });
  expect(speedComparison({ downloadMbps: 0, uploadMbps: 0 }, verified.dual)[0].percentage).toBe("");
});

it("distinguishes a dropped original session and cleanup failure from a second-session timeout", async () => {
  const probe = reactive(createProbeController(gateway(), () => true));
  probe.task = { ...verified, outcome: "displaced", primaryOnline: false, restored: false };
  const html = await renderToString(h(NetworkDialProbe, { probe, disabled: false, writable: true, reason: "", portId: "port" }));
  for (const text of ["主线连接异常", "未确认临时拨号已清理", "192.0.2.2", "198.51.100.2", "+161.22"]) expect(html).toContain(text);
  expect(html).not.toContain("添加第二路拨号");
  expect(html).not.toContain("主线可直连外网");
  expect(probeResult({ ...dialing, outcome: "rejected" })).toContain("未能");
  probe.dispose();
});

it("labels direct measurements and explains a failed test without a proxy fallback", async () => {
  const probe = reactive(createProbeController(gateway(), () => true));
  probe.task = { ...verified, dual: null, speedError: true };
  const html = await renderToString(h(NetworkDialProbe, { probe, disabled: false, writable: true, reason: "", portId: "port" }));
  for (const text of ["实测直连速率", "speedtest.dukekunshan.edu.cn:8080", "直连测速未完成", "不会通过代理补测"]) expect(html).toContain(text);
  expect(html).not.toContain("+161.22");
  probe.dispose();
});
