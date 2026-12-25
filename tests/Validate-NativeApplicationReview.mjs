import { readFile } from "node:fs/promises";
import assert from "node:assert/strict";
import { isNativeApplicationReview } from "../packages/contracts/src/index.ts";

const [path] = process.argv.slice(2);
if (!path) throw new Error("Usage: node Validate-NativeApplicationReview.mjs installed-sdk-result.json");
const result = JSON.parse(await readFile(path, "utf8"));
assert.equal(result.status, "PASS");
const checks = result.facts.packageLifecycle.checks;
const observation = checks.nativeApplicationReview;
for (const review of [observation.review, observation.restoredReview]) {
  assert.ok(isNativeApplicationReview(review));
  assert.equal(review.application.id, "elysium.system");
  assert.equal(review.application.packageVersion, result.facts.packageLifecycle.package);
  assert.deepEqual(review.review.preflight.intent, { action: "upgrade", package: "elysiumd" });
  assert.equal(review.review.planId, null);
  assert.equal(review.application.trustStatus, "notEvaluated");
}
assert.deepEqual(observation.review, observation.restoredReview);
for (const [field, status] of Object.entries({ anonymous: 401, defaultPolicy: 403, missingCsrf: 403, badOrigin: 403, wrongType: 415, extraField: 400, wrongMethod: 405, missingApplication: 404, restoredPolicy: 403, changedDeclarationStatus: 409, changedPlanStatus: 409 })) {
  assert.equal(observation[field], status, field);
}
assert.deepEqual(observation.applicationChanged, { error: "native_application_changed" });
assert.deepEqual(observation.planChanged, { error: "package_plan_changed" });
for (const field of ["credentialRestored", "declarationRestored", "packageDatabaseAndNetworkUnchanged", "onNewKernel"]) assert.equal(observation[field], true, field);
assert.equal(result.isolation.baseImageUnmodified, true);
console.log(JSON.stringify({ status: "PASS", scope: "nativeApplicationUpgradeReviewAgainstInstalledSdk", package: result.productPackage.filename, originalAuthorityRequired: true, readOnly: true, fixtureRestored: true }));
