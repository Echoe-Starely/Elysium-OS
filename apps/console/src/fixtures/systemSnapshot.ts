import type { SystemSnapshot, SystemStatusSnapshot } from "@elysium/os-contracts";

const lanAddresses = {
  interfaceName: "lan", deviceName: "br-lan", scope: "lan" as const,
  ipv4: ["192.168.1.1/24"], ipv6: ["2001:db8:1200::1/64", "fd42:1200::1/64"], delegatedIpv6Prefixes: [],
};

export const systemSnapshotFixture: SystemSnapshot = {
  schemaVersion: 2,
  observedAt: "2026-09-03T20:18:24+08:00",
  source: "mock",
  device: {
    hostname: "elysium-gateway",
    model: "Intel N5105 Router Appliance",
    architecture: "x86_64",
    osVersion: "Elysium OS Developer Preview",
    firmwareVersion: "OpenWrt 25.12.5 baseline",
    kernelVersion: "6.12.79",
    uptimeSeconds: 1_846_920,
    timeZone: "Asia/Shanghai",
  },
  network: {
    internet: "online",
    ipv4: "online",
    ipv6: "online",
    dns: "healthy",
    latencyMs: 18,
    downloadMbps: 36.8,
    uploadMbps: 5.4,
  },
  resources: {
    cpuPercent: 18,
    cpuUsageWindowSeconds: 5,
    cpuTemperatureCelsius: 47,
    cpuTemperatureSource: "package",
    memoryUsedBytes: 4_938_842_112,
    memoryTotalBytes: 17_179_869_184,
    storageUsedBytes: 32_212_254_720,
    storageTotalBytes: 128_035_676_160,
    loadAverage: [0.31, 0.28, 0.24],
  },
  ports: [
    { id: "eth0", label: "端口 1", role: "WAN", link: "up", speedMbps: 2500, duplex: "full",
      addresses: { interfaceName: "wan", deviceName: "eth0", scope: "wan", ipv4: ["192.0.2.2/24"], ipv6: ["2001:db8:1::2/64"], delegatedIpv6Prefixes: ["2001:db8:1200::/56"] },
      rxBytes: 71932480, txBytes: 3290408 },
    { id: "eth1", label: "端口 2", role: "LAN", link: "up", speedMbps: 2500, duplex: "full", addresses: lanAddresses, rxBytes: 2388229, txBytes: 45127832 },
    { id: "eth2", label: "端口 3", role: "LAN", link: "up", speedMbps: 1000, duplex: "full", addresses: lanAddresses, rxBytes: 902179, txBytes: 26804648 },
    { id: "eth3", label: "端口 4", role: "LAN", link: "down", speedMbps: null, addresses: lanAddresses, rxBytes: 0, txBytes: 0 },
  ],
  devices: {
    online: 23,
    wired: 7,
    wireless: 16,
  },
  alerts: [
    {
      id: "preview-data",
      severity: "info",
      title: "当前为模拟系统状态",
      detail: "界面结构已连接类型化网关，尚未读取真实 OpenWrt 数据。",
    },
  ],
};

export const systemStatusFixture: SystemStatusSnapshot = {
  schemaVersion: 1,
  source: "mock",
  observedAtEpochSeconds: 1_788_888_743,
  condition: "healthy",
  summary: "系统运行正常，没有发现需要处理的问题。",
  uptimeSeconds: 1_846_920,
  checks: [
    { id: "memory", label: "运行内存", condition: "healthy", detail: "已使用 29%，余量充足" },
    { id: "storage", label: "可用空间", condition: "healthy", detail: "已使用 25%，余量充足" },
    { id: "load", label: "系统负载", condition: "healthy", detail: "当前负载处于正常范围" },
    { id: "network", label: "基础网络", condition: "healthy", detail: "外网地址已经就绪" },
    { id: "services", label: "核心服务", condition: "healthy", detail: "核心服务均在运行" },
  ],
  services: [
    { id: "network", label: "网络连接", state: "running", essential: true },
    { id: "dnsmasq", label: "设备地址与域名", state: "running", essential: true },
    { id: "firewall", label: "网络保护", state: "running", essential: true },
    { id: "odhcpd", label: "IPv6 地址服务", state: "running", essential: false },
    { id: "mwan3", label: "多线路调度", state: "running", essential: false },
    { id: "ddns", label: "动态域名", state: "stopped", essential: false },
    { id: "elysium-networkd", label: "网络设置", state: "running", essential: false },
  ],
  events: [
    {
      id: "event-0-network",
      severity: "warning",
      category: "network",
      title: "网络连接出现异常",
      detail: "系统曾记录线路或地址获取问题，可在网络页查看详情。",
      occurrences: 1,
    },
  ],
};
