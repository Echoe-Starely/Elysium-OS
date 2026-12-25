import { readFile } from "node:fs/promises";
import assert from "node:assert/strict";
import { isNativeApplicationCatalogue } from "../packages/contracts/src/index.ts";

const [path] = process.argv.slice(2);
if (!path) throw new Error("Usage: node Validate-NativeApplications.mjs installed-sdk-result.json");
const result = JSON.parse(await readFile(path, "utf8"));
assert.equal(result.status, "PASS");
const checks = result.facts.packageLifecycle.checks;
for (const catalogue of [checks.nativeApplications, checks.nativeApplicationsAfterBoot]) {
  assert.ok(isNativeApplicationCatalogue(catalogue));
  assert.equal(catalogue.source, "openwrt");
  assert.equal(catalogue.grantsCapabilities, false);
  assert.equal(catalogue.applications.length, 1);
  const application = catalogue.applications[0];
  assert.equal(application.id, "elysium.system");
  assert.equal(application.package, "elysiumd");
  assert.equal(application.packageVersion, result.facts.packageLifecycle.package);
  assert.equal(application.state, "installed");
  assert.equal(application.trustStatus, "notEvaluated");
}
assert.deepEqual(checks.nativeApplicationsAfterBoot.applications, checks.nativeApplications.applications);
assert.equal(checks.nativeApplicationsAnonymous, 401);
assert.equal(checks.nativeApplicationsWrite, 405);
assert.equal(result.isolation.baseImageUnmodified, true);
console.log(JSON.stringify({ status: "PASS", scope: "nativeApplicationDeclarationsAgainstInstalledSdk", package: result.productPackage.filename, ownershipObserved: true, noAuthorityGranted: true, rebootPreserved: true }));
