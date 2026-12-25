import { readFile } from "node:fs/promises";
import assert from "node:assert/strict";
import { isPackageTaskList } from "../packages/contracts/src/index.ts";

const [path, mode] = process.argv.slice(2);
if (!path) throw new Error("Usage: node Validate-PackageTaskList.mjs result.json [--installed-package]");
assert.ok(mode === undefined || mode === "--installed-package");
const result = JSON.parse(await readFile(path, "utf8"));
assert.equal(result.status, "PASS");
if (mode === "--installed-package") {
  const checks = result.facts.packageLifecycle.checks;
  for (const list of [checks.packageTaskListAfterRecovery, checks.packageTaskListAfterBoot]) {
    assert.ok(isPackageTaskList(list));
    assert.equal(list.queue.tasks, null);
    assert.deepEqual(list.journal.tasks, []);
  }
  assert.deepEqual(checks.packageTaskListAfterRecovery, checks.packageTaskListAfterBoot);
  assert.equal(checks.packageTaskListAnonymous, 401);
  assert.equal(checks.packageTaskListUnconfigured, 503);
  assert.equal(result.isolation.baseImageUnmodified, true);
  console.log(JSON.stringify({ status: "PASS", scope: "packageTaskDiscoveryAgainstInstalledSdk", package: result.productPackage.filename, unavailableNotEmpty: true, verifiedEmptyHistory: true, rebootPreserved: true }));
  process.exit(0);
}
for (const field of ["nativeTaskListBefore", "nativeTaskListRunning", "nativeTaskListSucceeded", "nativeTaskListAfterBoot"]) assert.ok(isPackageTaskList(result[field]), field);
assert.equal(result.nativeTaskListAnonymous, 401);
assert.deepEqual(result.nativeTaskListReconnect, { login: 200, logout: 200, oldSession: 401 });
const id = result.nativeHttpAccepted.taskId;
assert.deepEqual(result.nativeTaskListBefore.queue.tasks, []);
assert.deepEqual(result.nativeTaskListBefore.journal.tasks, []);
assert.equal(result.nativeTaskListRunning.queue.tasks[0].taskId, id);
assert.equal(result.nativeTaskListRunning.queue.tasks[0].state, "running");
assert.equal(result.nativeTaskListRunning.journal.tasks, null);
for (const window of ["queue", "journal"]) {
  assert.equal(result.nativeTaskListSucceeded[window].tasks[0].taskId, id);
  assert.equal(result.nativeTaskListSucceeded[window].tasks[0].state, "succeeded");
}
assert.deepEqual(result.nativeTaskListAfterBoot.queue.tasks, []);
assert.equal(result.nativeTaskListAfterBoot.journal.tasks[0].taskId, id);
assert.equal(result.nativeTaskListAfterBoot.journal.tasks[0].state, "succeeded");
assert.equal(result.baseBefore, result.baseAfter);
console.log(JSON.stringify({ status: "PASS", scope: "packageTaskDiscoveryDuringNativeUpgrade", originalTaskId: id, reconnectPreserved: true, unavailableJournalExplicit: true, rebootRecovered: true }));
