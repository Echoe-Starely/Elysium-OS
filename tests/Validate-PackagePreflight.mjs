import { readFile } from "node:fs/promises";
import assert from "node:assert/strict";
import { isPackagePreflight } from "../packages/contracts/src/index.ts";
const [directory] = process.argv.slice(2);
if (!directory) throw new Error("Usage: node Validate-PackagePreflight.mjs evidence-directory");
const manifest = JSON.parse(await readFile(new URL("../platform/openwrt/profiles/multi-uplink-artifacts.json", import.meta.url), "utf8"));
const plans = [];
for (const action of ["install", "upgrade", "remove"]) {
  const plan = JSON.parse(await readFile(`${directory}/preflight-${action}.json`, "utf8"));
  assert.ok(isPackagePreflight(plan), `${action}: public contract`);
  assert.equal(plan.intent.action, action);
  assert.equal(plan.dependencyStatus, "solved");
  assert.equal(plan.canExecute, false);
  plans.push(plan);
}
const [install, upgrade, remove] = plans;
assert.equal(install.intent.package, "mwan3");
assert.equal(install.changes.length, 23);
for (const change of install.changes) {
  assert.equal(change.action, "install");
  assert.ok(manifest.artifacts.some((p) => p.name === change.package && p.version === change.toVersion), `Frozen dependency: ${change.package}`);
}
assert.deepEqual(upgrade.changes, []);
assert.ok(upgrade.blockers.includes("noChanges"));
assert.deepEqual(remove.changes.map((c) => [c.action, c.package]), [["remove", "dropbear"]]);
assert.ok(remove.blockers.includes("coreSystemChange"));
assert.equal(new Set(plans.map((p) => p.stateFingerprint)).size, 1, "Preflight must not change package state");
console.log(JSON.stringify({result: "PASS", installChanges: 23, upgradeChanges: 0, removeChanges: 1, canExecute: false}));
