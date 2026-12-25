import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { isNetworkPortInventory } from "../packages/contracts/src/index.ts";

const [inventoryArgument, expectedCountArgument, expectedCurrentWanArgument] = process.argv.slice(2);
const expectedCount = Number.parseInt(expectedCountArgument ?? "", 10);
if (!inventoryArgument || !Number.isInteger(expectedCount) || expectedCount < 1) {
  throw new Error("Usage: node tests/Validate-NetworkPortInventory.mjs <inventory.json> <expected-count> [expected-current-wan]");
}

const inventoryPath = resolve(inventoryArgument);
const inventory = JSON.parse(await readFile(inventoryPath, "utf8"));
const failures = [];

if (!isNetworkPortInventory(inventory)) {
  failures.push("the response does not satisfy the frontend NetworkPortInventory contract");
} else {
  if (inventory.source !== "openwrt") failures.push("source must be openwrt");
  if (inventory.readOnly !== true) failures.push("inventory must be explicitly read-only");
  const expectedCurrentWan = expectedCurrentWanArgument ?? "eth0";
  const expectedRoleSource = expectedCurrentWanArgument ? "saved" : "default";
  const expectedRevisionPresent = Boolean(expectedCurrentWanArgument);
  if ((inventory.roleStateRevision !== null) !== expectedRevisionPresent) {
    failures.push("role state revision does not match the expected role source");
  }
  if (inventory.ports.length !== expectedCount) {
    failures.push(`expected ${expectedCount} physical ports, received ${inventory.ports.length}`);
  }
  for (let index = 0; index < inventory.ports.length; index += 1) {
    const port = inventory.ports[index];
    if (port.kernelName !== `eth${index}`) {
      failures.push(`port ${index + 1} expected kernel name eth${index}, received ${port.kernelName}`);
    }
    if (port.label !== `端口 ${index + 1}`) {
      failures.push(`port ${index + 1} has an unexpected product label`);
    }
    const expectedRole = index === 0 ? "WAN" : "LAN";
    if (port.defaultRole !== expectedRole) {
      failures.push(`${port.kernelName} expected default role ${expectedRole}, received ${port.defaultRole}`);
    }
    const expectedCurrentRole = port.kernelName === expectedCurrentWan ? "WAN" : "LAN";
    if (port.currentRole !== expectedCurrentRole) {
      failures.push(`${port.kernelName} expected current role ${expectedCurrentRole}, received ${port.currentRole}`);
    }
    if (port.roleSource !== expectedRoleSource) {
      failures.push(`${port.kernelName} expected role source ${expectedRoleSource}, received ${port.roleSource}`);
    }
    if (!port.pciAddress || !port.vendorId || !port.deviceId || !port.driver) {
      failures.push(`${port.kernelName} is missing PCI or driver identity`);
    }
  }
}

if (failures.length > 0) {
  throw new Error(`network port inventory validation failed:\n- ${failures.join("\n- ")}`);
}

process.stdout.write(`${JSON.stringify({
  contract: "packages/contracts/src/index.ts#isNetworkPortInventory",
  schemaVersion: inventory.schemaVersion,
  source: inventory.source,
  readOnly: inventory.readOnly,
  portCount: inventory.ports.length,
  roleStateRevision: inventory.roleStateRevision,
  ports: inventory.ports.map(({ kernelName, pciAddress, vendorId, deviceId, driver, defaultRole, currentRole, roleSource }) => ({
    kernelName,
    pciAddress,
    vendorId,
    deviceId,
    driver,
    defaultRole,
    currentRole,
    roleSource,
  })),
  result: "PASS",
}, null, 2)}\n`);
