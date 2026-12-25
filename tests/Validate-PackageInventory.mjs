import { readFile } from "node:fs/promises";
import assert from "node:assert/strict";
import { isPackageInventory } from "../packages/contracts/src/index.ts";

const [inventoryPath, expectedPath, metadataPath] = process.argv.slice(2);
if (!inventoryPath || !expectedPath) throw new Error("Usage: node Validate-PackageInventory.mjs inventory.json expected.tsv [apk-query.json]");
const inventory = JSON.parse(await readFile(inventoryPath, "utf8"));
if (!isPackageInventory(inventory) || inventory.source !== "openwrt" || inventory.packageManager !== "apk") {
  throw new Error("Guest inventory failed the public contract or provenance check");
}
const expected = (await readFile(expectedPath, "utf8")).trim().split(/\r?\n/).filter(Boolean).sort();
const actual = inventory.packages.map(({ name, version, architecture }) => `${name}\t${version}\t${architecture}`).sort();
if (!actual.length || JSON.stringify(actual) !== JSON.stringify(expected)) throw new Error("API differs from APK name/version/architecture inventory");
let serviceCount = 0;
if (metadataPath) {
  const oracle = JSON.parse(await readFile(metadataPath, "utf8"));
  assert.equal(oracle.length, inventory.packages.length);
  const byIdentity = new Map(oracle.map((entry) => [`${entry.name}:${entry.arch}`, entry]));
  for (const entry of inventory.packages) {
    const reference = byIdentity.get(`${entry.name}:${entry.architecture}`);
    assert.ok(reference, `Missing oracle entry: ${entry.name}`);
    assert.equal(entry.metadata.buildOrigin, reference.origin ?? null, `${entry.name}: origin`);
    assert.deepEqual([...entry.metadata.depends].sort(), [...(reference.depends ?? [])].sort(), `${entry.name}: depends`);
    assert.deepEqual([...entry.metadata.provides].sort(), [...(reference.provides ?? [])].sort(), `${entry.name}: provides`);
    const services = (reference.contents ?? []).filter((path) => path.startsWith("etc/init.d/"))
      .map((path) => path.slice("etc/init.d/".length)).sort();
    assert.equal(entry.metadata.services.status, "known");
    assert.deepEqual(entry.metadata.services.initScripts, services, `${entry.name}: owned init scripts`);
    serviceCount += services.length;
  }
  assert.ok(serviceCount > 0, "Ownership oracle must include real init scripts");
}
console.log(JSON.stringify({ result: "PASS", contract: "isPackageInventory", packageCount: actual.length, manager: inventory.packageManager, source: inventory.source, metadataCompared: Boolean(metadataPath), serviceCount }, null, 2));
