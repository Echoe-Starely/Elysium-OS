import { expect, it } from "vitest";
import { isSystemUpdateTask } from "@elysium/os-contracts";
import { HttpSystemUpdateGateway, downloadEta, systemTaskError, systemUpdateDownloadProgress } from "./systemUpdateGateway";

const task = {
  id: "a".repeat(64),
  action: "download",
  manifestSha256: "b".repeat(64),
  state: "running",
  error: null,
} as const;

it("accepts optional bounded progress only while a system download is running", () => {
  expect(isSystemUpdateTask(task)).toBe(true);
  expect(isSystemUpdateTask({ ...task, downloadedBytes: 0, totalBytes: 542_557_758 })).toBe(true);
  expect(isSystemUpdateTask({ ...task, downloadedBytes: 271_278_879, totalBytes: 542_557_758 })).toBe(true);
  expect(isSystemUpdateTask({ ...task, downloadedBytes: 542_557_758, totalBytes: 542_557_758 })).toBe(true);
  for (const invalid of [
    { ...task, downloadedBytes: 1 },
    { ...task, totalBytes: 1 },
    { ...task, downloadedBytes: -1, totalBytes: 2 },
    { ...task, downloadedBytes: 3, totalBytes: 2 },
    { ...task, downloadedBytes: 1.5, totalBytes: 2 },
    { ...task, downloadedBytes: 0, totalBytes: 0 },
    { ...task, action: "install", downloadedBytes: 1, totalBytes: 2 },
    { ...task, state: "succeeded", downloadedBytes: 2, totalBytes: 2 },
    { ...task, state: "accepted", downloadedBytes: 0, totalBytes: 2 },
  ]) expect(isSystemUpdateTask(invalid)).toBe(false);
});

it("formats measured system download progress without rounding incomplete transfers to 100%", () => {
  expect(systemUpdateDownloadProgress({ ...task, downloadedBytes: 2047, totalBytes: 2048 }))
    .toEqual({ received: 2047, total: 2048, percent: 99 });
  expect(systemUpdateDownloadProgress({ ...task, downloadedBytes: 0, totalBytes: 2048 })?.percent).toBe(0);
  expect(systemUpdateDownloadProgress({ ...task, downloadedBytes: 2048, totalBytes: 2048 })?.percent).toBe(100);
  expect(systemUpdateDownloadProgress(task)).toBeUndefined();
  expect(systemUpdateDownloadProgress({ ...task, state: "accepted", downloadedBytes: 0, totalBytes: 2048 })).toBeUndefined();
});

it("keeps actionable failures after reattaching to a router download", () => {
  for (const error of ["update_storage_full", "invalid_update_bundle", "application_state_invalid",
    "update_upload_interrupted", "system_update_action_refused", "submission_not_delivered"] as const) {
    const failed = { ...task, state: "failed", error } as const;
    expect(isSystemUpdateTask(failed)).toBe(true);
    expect(systemUpdateDownloadProgress(failed)).toBeUndefined();
    expect(systemTaskError(failed)).not.toContain("仓库授权");
    expect(isSystemUpdateTask({ ...failed, state: "running" })).toBe(false);
  }
  expect(isSystemUpdateTask({ ...task, state: "failed", error: "arbitrary" })).toBe(false);
});

it("validates live transfer statistics and cancellation separately from installation", () => {
  const transfer = { phase: "downloading", route: "world", bytesPerSecond: 256, etaSeconds: 3 };
  const live = { ...task, downloadedBytes: 256, totalBytes: 1024, transfer };
  expect(isSystemUpdateTask(live)).toBe(true);
  expect(isSystemUpdateTask({ ...task, state: "cancelled" })).toBe(true);
  expect(isSystemUpdateTask({ ...task, state: "cancelled", action: "install" })).toBe(false);
  expect(isSystemUpdateTask({ ...task, transfer })).toBe(false);
  expect(isSystemUpdateTask({ ...live, state: "cancelled" })).toBe(false);
  for (const patch of [{ phase: "paused" }, { route: "other" }, { bytesPerSecond: -1 },
    { etaSeconds: 2.5 }, { etaSeconds: null }, { bytesPerSecond: 0 }, { secret: "" }]) {
    expect(isSystemUpdateTask({ ...live, transfer: { ...transfer, ...patch } })).toBe(false);
  }
  expect(isSystemUpdateTask({ ...live, transfer: { ...transfer, route: "direct", bytesPerSecond: 0, etaSeconds: null } })).toBe(true);
  expect(downloadEta(null)).toBe("—");
  expect(downloadEta(65)).toBe("1 分 5 秒");
  expect(downloadEta(3660)).toBe("1 小时 1 分");
});

it("authenticates controls and rejects a reply from a different download", async () => {
  const paused = { ...task, transfer: { phase: "paused", route: "world", bytesPerSecond: null, etaSeconds: null } };
  let id = task.id;
  const gateway = new HttpSystemUpdateGateway(async (url, request) => {
    expect(url).toBe("/api/v1/system/update/task");
    expect(request?.method).toBe("POST");
    expect(new Headers(request?.headers).get("X-Elysium-CSRF")).toBe("test-token");
    expect(JSON.parse(String(request?.body))).toEqual({ action: "pauseDownload", taskId: task.id, manifestSha256: task.manifestSha256 });
    return Response.json({ schemaVersion: 1, task: { ...paused, id } });
  });
  expect(await gateway.controlDownload("pauseDownload", task, "test-token")).toEqual(paused);
  id = "c".repeat(64);
  await expect(gateway.controlDownload("pauseDownload", task, "test-token")).rejects.toThrow();
});
