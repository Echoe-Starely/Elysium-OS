import { readFile } from "node:fs/promises";
import assert from "node:assert/strict";
import { isPackageRecoveryStatus } from "../packages/contracts/src/index.ts";
const [directory] = process.argv.slice(2);
if (!directory) throw new Error("Usage: node Validate-PackageRecovery.mjs evidence-directory");
const first = JSON.parse(await readFile(`${directory}/package-recovery-startup.json`, "utf8"));
const second = JSON.parse(await readFile(`${directory}/package-recovery-restart.json`, "utf8"));
for (const report of [first, second]) {
  assert.ok(isPackageRecoveryStatus(report), "Actual product response must satisfy the public contract");
  assert.equal(report.transactions, 2);
  assert.equal(report.cancelled, 1);
  assert.equal(report.recoveryRequired, 1);
  assert.equal(report.incomplete, 0);
}
assert.deepEqual(second, first, "A second startup must preserve terminal state");
console.log(JSON.stringify({ result: "PASS", contract: "isPackageRecoveryStatus", restartIdempotent: true, canExecute: false }));
