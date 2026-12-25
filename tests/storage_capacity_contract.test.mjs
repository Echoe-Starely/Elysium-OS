import assert from "node:assert/strict";
import test from "node:test";
import { isStorageCapacityIntent, isStorageCapacityPlan, isStorageCapacityTask, isStorageCapacitySnapshot }
  from "../packages/contracts/src/storageCapacity.ts";

const digest = "1".repeat(64);
const plan = {
  schemaVersion: 1, planId: digest, status: "EXPANSION_AVAILABLE",
  diskGuid: "01234567-89ab-cdef-0123-456789abcdef", dataPartuuid: "01234567-89ab-cdef-0123-456789abcdee",
  currentPartitionBytes: 805306368, targetPartitionBytes: 95000002560,
  filesystemBytes: 805306368, kernelPartitionBytes: 805306368, rebootRequired: false,
  staleBackupGptDetected: true, dataStartSector: 63047680, partitionMoveRequired: false, powerLossAtomic: false,
};
const task = { id: digest, action: "expandApplications", planId: digest, state: "accepted", error: null };
const snapshot = {
  schemaVersion: 1, busy: false, plan, task: null,
  capabilities: {
    expandApplications: { available: true, requiresMaintenance: false },
    resizeSystem: { available: false, requiresMaintenance: true },
    shrinkApplications: { available: false, requiresMaintenance: true },
    movePartitions: { available: false, requiresMaintenance: true },
  },
};

test("capacity intent permits only a physical Data expansion using a current digest", () => {
  assert.equal(isStorageCapacityIntent({ action: "expandApplications", planId: digest }), true);
  for (const value of [{ action: "resizeSystem", planId: digest }, { action: "expandApplications", planId: "disk" },
    { action: "expandApplications", planId: digest, disk: "/dev/nvme0n1" }]) {
    assert.equal(isStorageCapacityIntent(value), false);
  }
});

test("capacity plan validates actual byte geometry and refuses extra/private native fields", () => {
  assert.equal(isStorageCapacityPlan(plan), true);
  assert.equal(isStorageCapacityPlan({ ...plan, status: "READY" }), true);
  for (const override of [{ currentPartitionBytes: -1 }, { targetPartitionBytes: 1 }, { filesystemBytes: 805306369 },
    { kernelPartitionBytes: 1 }, { dataStartSector: 0 }, { diskGuid: "not-a-uuid" }, { partitionMoveRequired: true },
    { powerLossAtomic: true }, { targetPartitionBytes: 2 ** 45 }, { recoveryBackup: "/private/backup" }]) {
    assert.equal(isStorageCapacityPlan({ ...plan, ...override }), false);
  }
});

test("partial native success remains rebootRequired or failed, never succeeded", () => {
  for (const state of ["accepted", "running", "rebootRequired", "succeeded"]) {
    assert.equal(isStorageCapacityTask({ ...task, state }), true);
  }
  assert.equal(isStorageCapacityTask({ ...task, state: "failed", error: "filesystem_growth_pending" }), true);
  assert.equal(isStorageCapacityTask({ ...task, state: "succeeded", error: "filesystem_growth_pending" }), false);
  assert.equal(isStorageCapacityTask({ ...task, state: "failed", error: null }), false);
  assert.equal(isStorageCapacityTask({ ...task, recoveryBackup: "/private/backup" }), false);
});

test("snapshot does not advertise unavailable physical resize/move and disables new work when busy", () => {
  assert.equal(isStorageCapacitySnapshot(snapshot), true);
  assert.equal(isStorageCapacitySnapshot({ ...snapshot, task }), false);
  const busy = { ...snapshot, busy: true, task, capabilities: { ...snapshot.capabilities,
    expandApplications: { available: false, requiresMaintenance: false } } };
  assert.equal(isStorageCapacitySnapshot(busy), true);
  assert.equal(isStorageCapacitySnapshot({ ...busy, plan: null }), true);
  assert.equal(isStorageCapacitySnapshot({ ...snapshot, capabilities: { ...snapshot.capabilities,
    resizeSystem: { available: true, requiresMaintenance: true } } }), false);
  assert.equal(isStorageCapacitySnapshot({ ...snapshot, password: "private" }), false);
});
