import { readFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import assert from "node:assert/strict";
import { isPackageOperationHistory } from "../packages/contracts/src/index.ts";

const [directory, phase] = process.argv.slice(2);
assert.ok(directory && ["beforeReboot", "afterReboot"].includes(phase));
const read = async (name) => JSON.parse(await readFile(`${directory}/${name}.json`, "utf8"));
const plan = await read("operation-history-plan");
const canonical = (fingerprint) => ({ action: plan.action, package: plan.package, beforeFingerprint: fingerprint,
  changes: plan.changes.map((change) => ({ action: change.action, package: change.package, fromVersion: change.fromVersion, toVersion: change.toVersion })) });
const id = (value) => `tx-${createHash("sha256").update(JSON.stringify(value)).digest("hex")}`;
const other = plan.beforeFingerprint === "b".repeat(64) ? "c".repeat(64) : "b".repeat(64);
const expectedStates = new Map([[id(canonical(plan.beforeFingerprint)), "cancelled"], [id(canonical(other)), "recoveryRequired"]]);
assert.equal(expectedStates.size, 2);
const target = plan.changes.find((change) => change.package === plan.package);
const expectedTarget = target ? { action: target.action, fromVersion: target.fromVersion, toVersion: target.toVersion } : null;
const names = ["startup", "restart", "quiescent", "after-refusals", ...(phase === "afterReboot" ? ["reboot"] : [])];
let first;
for (const name of names) {
  const payload = await read(`operation-history-${name}`);
  assert.ok(isPackageOperationHistory(payload), `${name}: public contract`);
  assert.equal(payload.operations.length, 2);
  for (const operation of payload.operations) {
    assert.equal(operation.state, expectedStates.get(operation.id), `${name}: id and durable state from original seed`);
    assert.equal(operation.action, plan.action);
    assert.equal(operation.package, plan.package);
    assert.equal(operation.changeCount, plan.changes.length);
    assert.deepEqual(operation.targetChange, expectedTarget);
  }
  if (first) assert.deepEqual(payload, first, `${name}: reads/restarts/reboot preserve the complete history`);
  first = payload;
}
for (const refusal of ["unknown-workload", "corrupt"]) {
  assert.deepEqual(await read(`operation-history-${refusal}`), { error: "package_recovery_unavailable" });
}
console.log(JSON.stringify({ status: "PASS", contract: "isPackageOperationHistory", phase, snapshots: names.length,
  originalSeedIdentitiesVerified: true, quiescentWorkloadChecks: true, completeHistoryRefusedOnCorruption: true, canExecute: false }));
