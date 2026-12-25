import { readFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import assert from "node:assert/strict";
import { isPackagePlanReview } from "../packages/contracts/src/index.ts";
const [directory] = process.argv.slice(2);
if (!directory) throw new Error("Usage: node Validate-PackagePlanReview.mjs evidence-directory");
const read = async (name) => JSON.parse(await readFile(`${directory}/${name}`, "utf8"));
const identity = (p) => `tx-${createHash("sha256").update(JSON.stringify({ action: p.intent.action, package: p.intent.package, beforeFingerprint: p.stateFingerprint,
  changes: p.changes.map((c) => ({ action: c.action, package: c.package, fromVersion: c.fromVersion, toVersion: c.toVersion })) })).digest("hex")}`;
const snapshots = await Promise.all(["initial", "repeat", "restored"].map((s) => read(`plan-review-${s}.json`)));
for (const review of snapshots) {
  assert.ok(isPackagePlanReview(review));
  assert.equal(review.planId, identity(review.preflight));
  assert.equal(review.canExecute, false);
  assert.deepEqual(review.preflight.intent, { action: "install", package: "libxtables12" });
}
assert.deepEqual(snapshots[1], snapshots[0]);
assert.deepEqual(snapshots[2], snapshots[0]);
const preview = await read("plan-review-preflight.json");
assert.deepEqual(preview.changes, [{ action: "install", package: "libxtables12", fromVersion: null, toVersion: "1.8.10-r3" }]);
assert.deepEqual(snapshots[0].preflight, preview);
const drift = await read("plan-review-state-changed.json");
assert.deepEqual(Object.keys(drift).sort(), ["error", "review"]);
assert.equal(drift.error, "package_plan_changed");
assert.ok(isPackagePlanReview(drift.review));
assert.equal(drift.review.planId, identity(drift.review.preflight));
assert.notEqual(drift.review.planId, snapshots[0].planId);
assert.notEqual(drift.review.preflight.stateFingerprint, preview.stateFingerprint);
assert.deepEqual(drift.review.preflight.changes, preview.changes);
const blocked = await read("plan-review-blocked.json");
assert.ok(isPackagePlanReview(blocked));
assert.equal(blocked.planId, null);
assert.ok(blocked.preflight.blockers.includes("coreSystemChange"));
console.log(JSON.stringify({ status: "PASS", scope: "readOnlyPlanRevalidationOnly", snapshots: 3, independentPlanIdentities: true,
  actualStateDriftRejected: true, originalWorldRestored: true, blockedPlanHasNoIdentity: true, packageExecutionEndpoint: false }));
