import { readFile } from "node:fs/promises";
import assert from "node:assert/strict";
import { isPackageTaskAccepted, isPackageTaskStatus, isPackageTaskSubmissionRequest } from "../packages/contracts/src/index.ts";

const [path] = process.argv.slice(2);
if (!path) throw new Error("Usage: node Validate-PackageTaskSubmission.mjs sdk-runtime-receipt.json");
const receipt = JSON.parse(await readFile(path, "utf8"));
assert.equal(receipt.status, "PASS");
const { accepted, afterBoot, statesObserved } = receipt.runtime;
assert.ok(isPackageTaskAccepted(accepted));
assert.ok(isPackageTaskSubmissionRequest({ intent: { action: "upgrade", package: "rpcd" }, expectedPlanId: accepted.taskId }));
assert.ok(isPackageTaskStatus(afterBoot));
assert.equal(afterBoot.taskId, accepted.taskId);
assert.equal(afterBoot.source, "journal");
assert.equal(afterBoot.state, "succeeded");
assert.deepEqual([...statesObserved].sort(), ["running", "succeeded"]);
assert.equal(receipt.runtime.baseBefore, receipt.runtime.baseAfter);
console.log(JSON.stringify({ status: "PASS", scope: "publicSubmissionContractAgainstNativeSdkRuntime", taskId: accepted.taskId, accepted: true, durableResult: true, sameIdentity: true }));
