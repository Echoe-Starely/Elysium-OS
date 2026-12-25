import { readFile } from "node:fs/promises";
import assert from "node:assert/strict";
import { isNativeApplicationRuntime } from "../packages/contracts/src/index.ts";

const [path] = process.argv.slice(2);
if (!path) throw new Error("Usage: node Validate-NativeApplicationRuntime.mjs installed-sdk-result.json");
const result = JSON.parse(await readFile(path, "utf8"));
assert.equal(result.status, "PASS");
const checks = result.facts.packageLifecycle.checks;
for (const runtime of [checks.nativeApplicationRuntime, checks.nativeApplicationRuntimeAfterBoot]) {
  assert.ok(isNativeApplicationRuntime(runtime));
  assert.equal(runtime.application.id, "elysium.system");
  assert.equal(runtime.application.packageVersion, result.facts.packageLifecycle.package);
  const backend = runtime.services.find((service) => service.name === "elysiumd");
  assert.deepEqual(backend, { name: "elysiumd", registered: true, instances: 1, runningInstances: 1 });
  assert.equal(runtime.services.find((service) => service.name === "elysium-networkd").runningInstances, 0);
  assert.equal(runtime.healthStatus, "notEvaluated");
  assert.equal(runtime.canExecute, false);
}
assert.equal(checks.nativeApplicationRuntime.applicationRevision, checks.nativeApplicationRuntimeAfterBoot.applicationRevision);
assert.deepEqual(checks.nativeApplicationRuntime.application, checks.nativeApplicationRuntimeAfterBoot.application);
assert.equal(checks.nativeApplicationRuntimeAnonymous, 401);
assert.equal(checks.nativeApplicationRuntimeWrite, 405);
assert.equal(result.isolation.baseImageUnmodified, true);
console.log(JSON.stringify({ status: "PASS", scope: "nativeApplicationRuntimeAgainstInstalledSdk", package: result.productPackage.filename, ownedServicesOnly: true, readOnly: true, healthNotInferred: true, rebootPreserved: true }));
