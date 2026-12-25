import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { isSystemSnapshot } from "../../packages/contracts/src/index.ts";

const [snapshotArgument, expectedRelease, expectedKernel] = process.argv.slice(2);
if (!snapshotArgument || !expectedRelease || !expectedKernel) {
  throw new Error("Usage: node Validate-SystemSnapshot.mjs <snapshot.json> <release> <kernel>");
}

const snapshotPath = resolve(snapshotArgument);
const snapshot = JSON.parse(await readFile(snapshotPath, "utf8"));
const failures = [];

if (!isSystemSnapshot(snapshot)) {
  failures.push("the response does not satisfy the frontend SystemSnapshot contract");
} else {
  if (snapshot.source !== "openwrt") failures.push("source must be openwrt");
  if (snapshot.device.architecture !== "x86_64") failures.push("architecture must be x86_64");
  if (snapshot.device.kernelVersion !== expectedKernel) {
    failures.push(`kernelVersion expected ${expectedKernel}, received ${snapshot.device.kernelVersion}`);
  }
  if (!snapshot.device.osVersion.includes(expectedRelease)
    || !snapshot.device.firmwareVersion.includes(expectedRelease)) {
    failures.push(`OS and firmware versions must identify OpenWrt ${expectedRelease}`);
  }
  if (!snapshot.device.hostname || !snapshot.device.model) {
    failures.push("hostname and model must not be empty");
  }
  if (!Number.isFinite(Date.parse(snapshot.observedAt))) {
    failures.push("observedAt must be a parseable timestamp");
  }
  if (snapshot.resources.memoryTotalBytes <= 0
    || snapshot.resources.memoryUsedBytes > snapshot.resources.memoryTotalBytes) {
    failures.push("memory totals are inconsistent");
  }
  if (snapshot.resources.storageTotalBytes <= 0
    || snapshot.resources.storageUsedBytes > snapshot.resources.storageTotalBytes) {
    failures.push("storage totals are inconsistent");
  }
  if (snapshot.ports.length !== 2 || new Set(snapshot.ports.map((port) => port.id)).size !== 2) {
    failures.push("the frozen QEMU profile must expose exactly two unique physical ports");
  }
  if (!snapshot.ports.some((port) => port.role === "WAN")
    || !snapshot.ports.some((port) => port.role === "LAN")) {
    failures.push("the frozen QEMU profile must expose both WAN and LAN roles");
  }
}

if (failures.length > 0) {
  throw new Error(`API-SNAPSHOT-001 failed:\n- ${failures.join("\n- ")}`);
}

process.stdout.write(`${JSON.stringify({
  validationId: "API-SNAPSHOT-001",
  contract: "packages/contracts/src/index.ts#isSystemSnapshot",
  schemaVersion: snapshot.schemaVersion,
  source: snapshot.source,
  hostname: snapshot.device.hostname,
  model: snapshot.device.model,
  architecture: snapshot.device.architecture,
  osVersion: snapshot.device.osVersion,
  firmwareVersion: snapshot.device.firmwareVersion,
  kernelVersion: snapshot.device.kernelVersion,
  ports: snapshot.ports.map(({ id, role, link }) => ({ id, role, link })),
  result: "PASS",
}, null, 2)}\n`);
