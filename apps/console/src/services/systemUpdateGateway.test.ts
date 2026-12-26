import { expect, it } from "vitest";
import { isSystemUpdateTask } from "@elysium/os-contracts";
import { systemTaskError, systemUpdateDownloadProgress } from "./systemUpdateGateway";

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
