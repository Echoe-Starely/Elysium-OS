import { readFile } from "node:fs/promises";
import assert from "node:assert/strict";

const [path] = process.argv.slice(2);
if (!path) throw new Error("Usage: node Validate-HttpResourceBoundaries.mjs installed-sdk-result.json");
const result = JSON.parse(await readFile(path, "utf8"));
assert.equal(result.status, "PASS");
const checks = result.facts.packageLifecycle.checks;
for (const key of ["httpResourceThreadsBeforeBoot", "httpResourceThreadsAfterBoot", "httpResourceThreadsFinal"]) assert.equal(checks[key], 9, key);
assert.equal(checks.reboot.oldSessionRejected, true);
assert.equal(checks.reboot.credentialUnchanged, true);
assert.equal(checks.nativeWriteFlagsStillOff, true);
assert.equal(result.isolation.baseImageUnmodified, true);
console.log(JSON.stringify({ status: "PASS", scope: "httpWorkersAgainstInstalledSdk", package: result.productPackage.filename, httpWorkers: 8, totalThreads: 9, restartPreserved: true }));
