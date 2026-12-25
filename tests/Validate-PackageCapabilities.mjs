import { readFile } from "node:fs/promises";
import assert from "node:assert/strict";
import { isPackageExecutionCapabilities } from "../packages/contracts/src/index.ts";

const [path, mode] = process.argv.slice(2);
if (!path) throw new Error("Usage: node Validate-PackageCapabilities.mjs native-http-result.json");
const result = JSON.parse(await readFile(path, "utf8"));
assert.equal(result.status, "PASS");
if (mode === "--installed-package") {
  const checks = result.facts.packageLifecycle.checks;
  for (const value of [checks.executionCapabilities, checks.executionCapabilitiesAfterBoot]) {
    assert.ok(isPackageExecutionCapabilities(value));
    assert.equal(value.submissionEnabled, false);
    assert.deepEqual(value.supportedIntents, []);
  }
  assert.deepEqual(checks.executionCapabilitiesAfterBoot, checks.executionCapabilities);
  assert.equal(checks.reboot.credentialUnchanged, true);
  assert.equal(result.isolation.baseImageUnmodified, true);
  console.log(JSON.stringify({ status: "PASS", scope: "publicCapabilitiesAgainstInstalledSdk", package: result.productPackage.filename, defaultDisabled: true, rebootPreserved: true }));
} else {
assert.equal(mode, undefined);
const disabled = result.nativeCapabilitiesDisabled;
const enabled = result.nativeCapabilitiesEnabled;
const rebooted = result.nativeCapabilitiesAfterBoot;
for (const value of [disabled, enabled, rebooted]) assert.ok(isPackageExecutionCapabilities(value));
assert.equal(disabled.submissionEnabled, false);
assert.deepEqual(disabled.supportedIntents, []);
assert.equal(enabled.submissionEnabled, true);
assert.deepEqual(enabled.supportedIntents, [{ action: "upgrade", package: "rpcd" }]);
assert.deepEqual(rebooted, enabled);
assert.equal(result.nativeCapabilitiesAnonymous, 401);
assert.equal(result.nativeHttpAfterBoot.state, "succeeded");
assert.equal(result.baseBefore, result.baseAfter);
console.log(JSON.stringify({ status: "PASS", scope: "publicCapabilitiesAgainstNativeRuntime", defaultDisabled: true, configuredSupport: true, rebootPreserved: true, authenticatedRead: true }));
}
