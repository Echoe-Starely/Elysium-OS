import { t } from "./language";
import type { LinkState, NetworkPortInventory, PortRole, SystemSnapshot, UplinkRuntimeLine } from "@elysium/os-contracts";

export type PortReading = SystemSnapshot["ports"][number];
export type PortFact = { label: string; values: string[] };

export const portRoleLabel: Record<PortRole, string> = { get WAN() { return t('外网', 'WAN'); }, get LAN() { return t('内网', 'LAN'); }, get UNASSIGNED() { return t('未分配', 'Unassigned'); } };
export const linkLabel: Record<LinkState, string> = { get up() { return t('已连接', 'Connected'); }, get down() { return t('未连接', 'Disconnected'); }, get unknown() { return t('状态未知', 'Unknown'); } };

export function observedLink(port?: PortReading, line?: UplinkRuntimeLine): LinkState {
  if (port && port.link !== "unknown") return port.link;
  if (line?.physicalLink === "connected") return "up";
  if (line?.physicalLink === "disconnected") return "down";
  return "unknown";
}

export function negotiatedSpeed(port?: PortReading): string | undefined {
  if (port?.link !== "up" || !port.speedMbps || port.speedMbps < 0) return;
  return port.speedMbps >= 1000 ? `${port.speedMbps / 1000} Gbps` : `${port.speedMbps} Mbps`;
}

export function portNegotiation(port?: PortReading): string | undefined {
  if (port?.link !== "up") return;
  const duplex = port.duplex === "full" ? t('全双工', 'Full duplex') : port.duplex === "half" ? t('半双工', 'Half duplex') : undefined;
  return [negotiatedSpeed(port), duplex].filter(Boolean).join(" · ") || undefined;
}

function byteCount(bytes: number): string {
  const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
  let value = bytes;
  let index = 0;
  while (value >= 1024 && index < units.length - 1) {
    value /= 1024;
    index++;
  }
  return `${Number(value.toFixed(1))} ${units[index]}`;
}

export function portCounters(port?: PortReading): PortFact[] {
  const facts: PortFact[] = [];
  if (port?.rxBytes != null) facts.push({ label: t('累计接收', 'Received'), values: [byteCount(port.rxBytes)] });
  if (port?.txBytes != null) facts.push({ label: t('累计发送', 'Sent'), values: [byteCount(port.txBytes)] });
  return facts;
}

export function portAddresses(role: PortRole, port?: PortReading, legacyIpv4?: string | null): PortFact[] {
  if (role === "UNASSIGNED") return [];
  const lan = role === "LAN";
  const addresses = port?.addresses?.scope === (lan ? "lan" : "wan") ? port.addresses : undefined;
  const label = lan ? t('内网共享', 'Shared LAN') : t('外网', 'WAN');
  const ipv4 = addresses?.ipv4 ?? (!lan && legacyIpv4 ? [legacyIpv4] : []);
  const ipv6 = addresses?.ipv6 ?? [];
  const empty = addresses ? t('暂无地址', 'No address') : t('未读取', 'Unavailable');
  const facts: PortFact[] = [
    { label: label + " IPv4", values: ipv4.length ? ipv4 : [empty] },
    { label: label + " IPv6", values: ipv6.length ? ipv6 : [empty] },
  ];
  if (!lan) {
    const prefixes = addresses?.delegatedIpv6Prefixes;
    facts.push({ label: t('IPv6 委派前缀', 'IPv6 delegated prefix'), values: prefixes?.length ? prefixes : [addresses ? t('暂无前缀', 'No prefix') : t('未读取', 'Unavailable')] });
  }
  return facts;
}

// Keep readings tied to the applied role, even while a new role is being edited.
export function portOverview(hardware: NetworkPortInventory["ports"][number],
  readings: readonly PortReading[] = [], lines: readonly UplinkRuntimeLine[] = []) {
  const role = hardware.currentRole;
  const port = readings.find(item => item.id === hardware.kernelName);
  const line = role === "WAN" ? lines.find(item => item.stableHardwareId === hardware.hardwareId) : undefined;
  const addressPort = port?.role === role ? port : undefined;
  const scope = role === "LAN" ? "lan" : "wan";
  const addresses = addressPort?.addresses?.scope === scope ? addressPort.addresses : undefined;
  const facts: PortFact[] = [];
  if (role !== "UNASSIGNED") {
    const label = role === "LAN" ? t("共享内网接口", "Shared LAN interface") : t("外网接口", "WAN interface");
    const names = [addresses?.interfaceName ?? line?.interfaceName, addresses?.deviceName].filter(Boolean);
    facts.push({ label, values: [names.join(" · ") || t("未读取", "Unavailable")] });
    facts.push(...portAddresses(role, addressPort, line?.ipv4Address));
  }
  return { hardware, link: observedLink(port, line), speed: portNegotiation(port), facts, counters: portCounters(port) };
}

export function portName(label: string) {
  const number = /^端口\s*(\d+)$/.exec(label)?.[1];
  return number ? t(label, "Port " + number) : label;
}
