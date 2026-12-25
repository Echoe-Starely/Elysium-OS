import type { NetworkPortInventory } from "@elysium/os-contracts";

export const networkPortInventoryFixture: NetworkPortInventory = {
  schemaVersion: 2,
  source: "mock",
  readOnly: true,
  roleStateRevision: null,
  ports: [
    ["02", "eth0", "端口 1", "WAN"],
    ["03", "eth1", "端口 2", "LAN"],
    ["04", "eth2", "端口 3", "LAN"],
    ["05", "eth3", "端口 4", "LAN"],
  ].map(([slot, kernelName, label, role]) => ({
    hardwareId: `/sys/devices/pci0000:00/0000:${slot}:00.0|0000:${slot}:00.0|0x8086|0x15f3`,
    kernelName,
    label,
    pciAddress: `0000:${slot}:00.0`,
    vendorId: "0x8086",
    deviceId: "0x15f3",
    driver: "igc",
    defaultRole: role,
    currentRole: role,
    roleSource: "default",
  })) as NetworkPortInventory["ports"],
};
