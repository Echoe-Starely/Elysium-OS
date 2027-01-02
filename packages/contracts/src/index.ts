export * from "./packagePreflight.ts";
export * from "./packagePlanReview.ts";
export * from "./packageSubmission.ts";
export * from "./packageCapabilities.ts";
export * from "./nativeApplications.ts";
export * from "./nativeApplicationReview.ts";
export * from "./nativeApplicationRuntime.ts";
export * from "./packageRecovery.ts";
export * from "./packageTaskList.ts";
export * from "./packageOperationHistory.ts";
export * from "./packagePreview.ts";
export * from "./systemUpdate.ts";
export * from "./storagePool.ts";
export * from "./storageFiles.ts";
export * from "./containers.ts";
export * from "./chat.ts";
export * from "./chatSocial.ts";
export type HealthState = "online" | "degraded" | "offline" | "unknown";
export type DnsState = "healthy" | "degraded" | "offline" | "unknown";
export type LinkState = "up" | "down" | "unknown";
export type AlertSeverity = "info" | "warning" | "danger";
export type PortRole = "WAN" | "LAN" | "UNASSIGNED";
export type SessionCapability = "system.read" | "system.update.write" | "containers.write" | "network.read" | "network.write" | "package.write";

export interface PackageMetadata {
  buildOrigin: string | null;
  repositoryStatus: "unknown";
  depends: string[];
  preDepends: string[];
  provides: string[];
  dependencyStatus: "notEvaluated";
  services: { status: "known" | "unavailable"; initScripts: string[] };
  role: "native" | "compatibility" | "package";
  installation: "installed";
  compatibility: "unverified";
}

export interface InstalledPackage {
  name: string;
  version: string;
  architecture: string;
  metadata: PackageMetadata;
}

export interface PackageInventory {
  schemaVersion: 2;
  source: "mock" | "openwrt";
  observedAtEpochSeconds: number;
  readOnly: true;
  packageManager: "apk" | "opkg";
  packages: InstalledPackage[];
}

export function isPackageInventory(value: unknown): value is PackageInventory {
  if (!isRecord(value)
    || !hasOnlyKeys(value, ["schemaVersion", "source", "observedAtEpochSeconds", "readOnly", "packageManager", "packages"])
    || value.schemaVersion !== 2
    || (value.source !== "mock" && value.source !== "openwrt")
    || !Number.isSafeInteger(value.observedAtEpochSeconds) || (value.observedAtEpochSeconds as number) < 0
    || value.readOnly !== true
    || (value.packageManager !== "apk" && value.packageManager !== "opkg")
    || !Array.isArray(value.packages) || value.packages.length > 20_000) return false;
  const seen = new Set<string>();
  const manager = value.packageManager;
  return value.packages.every((entry) => {
    if (!isRecord(entry) || !hasOnlyKeys(entry, ["name", "version", "architecture", "metadata"])
      || typeof entry.name !== "string" || !/^[a-zA-Z0-9+._-]{1,256}$/.test(entry.name)
      || typeof entry.version !== "string" || !/^[a-zA-Z0-9+._~:-]{1,256}$/.test(entry.version)
      || typeof entry.architecture !== "string" || !/^[a-zA-Z0-9+._-]{1,256}$/.test(entry.architecture)
      || !isPackageMetadata(entry.metadata, entry.name, manager)) return false;
    const identity = `${entry.name}:${entry.architecture}`;
    if (seen.has(identity)) return false;
    seen.add(identity);
    return true;
  });
}

function isPackageMetadata(value: unknown, name: string, manager: "apk" | "opkg"): value is PackageMetadata {
  const identifier = (value: unknown): value is string => typeof value === "string"
    && /^[a-zA-Z0-9+._-]{1,128}$/.test(value) && value !== "." && value !== "..";
  const declarations = (value: unknown): value is string[] => Array.isArray(value) && value.length <= 512
    && value.every((item) => typeof item === "string" && item.trim() === item
      && /^[a-zA-Z0-9+._~:!=<>@()| *-]{1,512}$/.test(item)
      && (manager !== "apk" || !item.includes(" ")));
  if (!isRecord(value) || !hasOnlyKeys(value, ["buildOrigin", "repositoryStatus", "depends", "preDepends", "provides", "dependencyStatus", "services", "role", "installation", "compatibility"])
    || !(value.buildOrigin === null || (typeof value.buildOrigin === "string" && value.buildOrigin.length <= 512 && value.buildOrigin.split("/").every(identifier)))
    || value.repositoryStatus !== "unknown" || value.dependencyStatus !== "notEvaluated"
    || value.installation !== "installed" || value.compatibility !== "unverified"
    || value.role !== (name === "elysiumd" ? "native" : name.startsWith("luci-app-") ? "compatibility" : "package")
    || !declarations(value.depends) || !declarations(value.preDepends) || !declarations(value.provides)
    || (manager === "apk" && value.preDepends.length !== 0)
    || !isRecord(value.services) || !hasOnlyKeys(value.services, ["status", "initScripts"])
    || !["known", "unavailable"].includes(value.services.status as string)
    || !Array.isArray(value.services.initScripts) || value.services.initScripts.length > 64
    || !value.services.initScripts.every(identifier)
    || new Set(value.services.initScripts).size !== value.services.initScripts.length
    || (value.services.status === "unavailable" && value.services.initScripts.length !== 0)) return false;
  return true;
}

export interface NavigationSection {
  id: "home" | "network" | "ecosystem" | "world" | "storage" | "status" | "system";
  label: string;
  description: string;
}

const cpuTemperatureSources = ["package", "hottestCore", "die", "soc"] as const;
export type CpuTemperatureSource = typeof cpuTemperatureSources[number];

export interface LiveTraffic extends WanTrafficHistory {
  intervalMs: number | null;
}

export interface WanTrafficHistory {
  asOfUnixMs: number;
  points: Array<{
    timeUnixMs: number;
    downloadMbps: number | null;
    uploadMbps: number | null;
  }>;
}

export interface SystemSnapshot {
  schemaVersion: 2;
  observedAt: string;
  source: "mock" | "openwrt";
  device: {
    hostname: string;
    model: string;
    architecture: "x86_64";
    osVersion: string;
    firmwareVersion: string;
    kernelVersion: string;
    uptimeSeconds: number;
    timeZone?: string;
  };
  network: {
    internet: HealthState;
    ipv4: HealthState;
    ipv6: HealthState;
    dns: DnsState;
    latencyMs: number | null;
    downloadMbps: number | null;
    uploadMbps: number | null;
    trafficHistory?: WanTrafficHistory;
  };
  resources: {
    cpuPercent: number | null;
    cpuUsageWindowSeconds?: 5;
    cpuTemperatureCelsius: number | null;
    cpuTemperatureSource?: CpuTemperatureSource | null;
    memoryUsedBytes: number;
    memoryTotalBytes: number;
    storageUsedBytes: number;
    storageTotalBytes: number;
    loadAverage: [number, number, number];
  };
  ports: Array<{
    id: string;
    label: string;
    role: PortRole;
    link: LinkState;
    speedMbps: number | null;
    duplex?: "full" | "half";
    rxBytes?: number;
    txBytes?: number;
    addresses?: {
      interfaceName: string;
      deviceName?: string;
      scope: "wan" | "lan";
      ipv4: string[];
      ipv6: string[];
      delegatedIpv6Prefixes: string[];
    };
  }>;
  devices: {
    online: number | null;
    wired: number | null;
    wireless: number | null;
  };
  alerts: Array<{
    id: string;
    severity: AlertSeverity;
    title: string;
    detail: string;
  }>;
}

export type SystemCondition = "healthy" | "attention" | "unavailable" | "unknown";
export type ManagedServiceState = "running" | "stopped" | "notInstalled" | "unknown";

export interface SystemStatusSnapshot {
  schemaVersion: 1;
  source: "mock" | "openwrt";
  observedAtEpochSeconds: number;
  condition: SystemCondition;
  summary: string;
  uptimeSeconds: number;
  checks: Array<{
    id: string;
    label: string;
    condition: SystemCondition;
    detail: string;
  }>;
  services: Array<{
    id: string;
    label: string;
    state: ManagedServiceState;
    essential: boolean;
  }>;
  events: Array<{
    id: string;
    severity: AlertSeverity;
    category: string;
    title: string;
    detail: string;
    occurrences: number;
    recordedAt?: string | null;
    titleEn?: string;
  }>;
  eventsAvailable?: boolean;
  /** Bounded logread sample and in-memory replies. Omitted by older servers. */
  eventCoverage?: {
    logLines: number;
    parsedLines: number;
    logWindowFull: boolean;
    managementAvailable: boolean;
    managementTruncated: boolean;
    displayTruncated: boolean;
  };
}

export interface NetworkPortInventory {
  schemaVersion: 2;
  source: "mock" | "openwrt";
  readOnly: true;
  roleStateRevision: number | null;
  ports: Array<{
    hardwareId: string;
    kernelName: string;
    label: string;
    pciAddress: string;
    vendorId: string;
    deviceId: string;
    driver: string;
    defaultRole: PortRole;
    currentRole: PortRole;
    roleSource: "default" | "saved";
  }>;
}

export type NetworkChangeState = "stabilizing" | "saved" | "reverting" | "reverted";

export interface NetworkChangeSnapshot {
  schemaVersion: 1;
  source: "device" | "simulation";
  change: null | {
    transactionId: string;
    state: NetworkChangeState;
    secondsRemaining: number;
    canUndo: boolean;
    automaticSaveAt: number | null;
  };
}

export interface NetworkRoleAssignment {
  stableHardwareId: string;
  role: PortRole;
}

export interface AuthSession {
  schemaVersion: 1;
  enabled: boolean;
  authenticated: boolean;
  username: string | null;
  capabilities: SessionCapability[];
  csrfToken: string | null;
  expiresAt: number | null;
}

export type MultiUplinkPolicy = {
  mode: "failover";
  orderedStableHardwareIds: string[];
} | {
  mode: "loadBalance";
  uplinks: Array<{ stableHardwareId: string; weight: number }>;
};

export type UplinkConnection = {
  type: "existingInterface";
  interfaceName: string;
} | {
  type: "reusePppoe";
} | {
  type: "dhcp";
} | {
  type: "pppoe";
  username: string;
  password: string;
} | {
  type: "staticIpv4";
  address: string;
  netmask: string;
  gateway: string;
  dnsServers: string[];
};

export interface UplinkConnectionProfile {
  /** The physical ID for the first session, suffixed with #2 through #8 for extra PPPoE sessions. */
  stableHardwareId: string;
  connection: UplinkConnection;
}

export type UplinkRuntimeState = "online" | "connecting" | "degraded" | "offline" | "unknown";
export type UplinkFailureReason = "none" | "cableDisconnected" | "authenticationFailed"
  | "addressUnavailable" | "healthCheckFailed" | "interfaceUnavailable" | "unknown";
export type PhysicalLinkState = "connected" | "disconnected" | "unknown";
export type UplinkHealthState = "online" | "offline" | "disabled" | "unknown";
export type UplinkConnectionKind = "dhcp" | "pppoe" | "staticIpv4" | "other" | "unknown";
export type AutomaticReconnectState = "notNeeded" | "waitingForCable" | "scheduled" | "disabled";

export interface UplinkRuntimeLine {
  stableHardwareId: string;
  kernelName: string;
  interfaceName: string | null;
  connection: UplinkConnectionKind;
  state: UplinkRuntimeState;
  reason: UplinkFailureReason;
  physicalLink: PhysicalLinkState;
  health: UplinkHealthState;
  ipv4Address: string | null;
  uptimeSeconds: number | null;
  canReconnect: boolean;
  automaticReconnect: {
    enabled: boolean;
    state: AutomaticReconnectState;
    attempts: number;
    nextAttemptAt: number | null;
  };
}

export interface UplinkRuntimeSnapshot {
  schemaVersion: 1;
  source: "openwrt" | "simulation";
  observedAtEpochSeconds: number;
  uplinks: UplinkRuntimeLine[];
  policy?: MultiUplinkPolicy | null;
}

export interface UplinkProbeSpeed {
  downloadMbps: number;
  uploadMbps: number;
}

export interface UplinkProbe {
  id: number;
  stableHardwareId: string;
  phase: "idle" | "preparing" | "baseline" | "dialing" | "checking" | "combined" | "restoring" | "finished";
  speedTest: boolean;
  outcome: "pending" | "verified" | "rejected" | "displaced" | "cancelled" | "error";
  primaryIp: string | null;
  secondaryIp: string | null;
  primaryOnline: boolean;
  restored: boolean;
  permitSeconds?: number;
  single: UplinkProbeSpeed | null;
  dual: UplinkProbeSpeed | null;
  speedError: boolean;
}

export type HomeAddressAssignment = {
  mode: "automatic";
  start: string;
  end: string;
  leaseHours: number;
} | {
  mode: "manual";
};

export type HomeDnsSettings = {
  mode: "router";
} | {
  mode: "custom";
  servers: string[];
};

export interface HomeNetworkSettings {
  routerAddress: string;
  prefixLength: number;
  addressAssignment: HomeAddressAssignment;
  dns: HomeDnsSettings;
  ipv6: "automatic" | "disabled";
}

export interface HomeNetworkSnapshot {
  schemaVersion: 1;
  source: "openwrt" | "simulation";
  settings: HomeNetworkSettings;
}

export type SecretChange = { mode: "keep" } | { mode: "replace"; value: string };
export type ForwardProtocol = "tcp" | "udp" | "both";
export type DynamicDnsProvider = "cloudflare" | "duckDns" | "noIp" | "dynv6";
export type VpnRouteMode = "remoteNetwork" | "allTraffic";

export interface HomeRoute {
  id: string;
  label: string;
  enabled: boolean;
  destination: string;
  gateway: string;
}

export interface PortForward {
  id: string;
  label: string;
  enabled: boolean;
  protocol: ForwardProtocol;
  externalPort: number;
  internalAddress: string;
  internalPort: number;
}

export interface DynamicDnsProfile {
  id: string;
  label: string;
  enabled: boolean;
  provider: DynamicDnsProvider;
  hostname: string;
  zoneName?: string;
  username: string;
  secret: SecretChange;
}

export interface WireGuardClientProfile {
  id: string;
  label: string;
  enabled: boolean;
  mode: VpnRouteMode;
  address: string;
  privateKey: SecretChange;
  peerPublicKey: string;
  peerPresharedKey: SecretChange | null;
  endpointHost: string;
  endpointPort: number;
  allowedNetworks: string[];
  dnsServers: string[];
}

export interface NetworkAccessSettings {
  routes: HomeRoute[];
  portForwards: PortForward[];
  dynamicDns: DynamicDnsProfile[];
  vpn: WireGuardClientProfile[];
}

export interface NetworkAccessSnapshot {
  schemaVersion: 1;
  source: "openwrt" | "simulation";
  firewallProtection: "standard";
  routes: HomeRoute[];
  portForwards: PortForward[];
  dynamicDns: Array<Omit<DynamicDnsProfile, "secret"> & { secretConfigured: boolean }>;
  vpn: Array<Omit<WireGuardClientProfile, "privateKey" | "peerPresharedKey"> & {
    privateKeyConfigured: boolean;
    presharedKeyConfigured: boolean;
  }>;
}

const healthStates: ReadonlySet<HealthState> = new Set(["online", "degraded", "offline", "unknown"]);
const dnsStates: ReadonlySet<DnsState> = new Set(["healthy", "degraded", "offline", "unknown"]);
const linkStates: ReadonlySet<LinkState> = new Set(["up", "down", "unknown"]);
const alertSeverities: ReadonlySet<AlertSeverity> = new Set(["info", "warning", "danger"]);
const systemConditions: ReadonlySet<SystemCondition> = new Set(["healthy", "attention", "unavailable", "unknown"]);
const managedServiceStates: ReadonlySet<ManagedServiceState> = new Set(["running", "stopped", "notInstalled", "unknown"]);
const portRoles: ReadonlySet<PortRole> = new Set(["WAN", "LAN", "UNASSIGNED"]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function hasOnlyKeys(value: Record<string, unknown>, keys: readonly string[]): boolean {
  const allowed = new Set(keys);
  return Object.keys(value).every((key) => allowed.has(key));
}

function isFiniteNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value);
}

function isNonNegativeInteger(value: unknown): value is number {
  return isFiniteNumber(value) && Number.isInteger(value) && value >= 0;
}

function isNullableFiniteNumber(value: unknown): boolean {
  return value === null || isFiniteNumber(value);
}

function isNullableNonNegativeInteger(value: unknown): boolean {
  return value === null || isNonNegativeInteger(value);
}

function isWanTrafficHistory(value: unknown, limit = 61): value is WanTrafficHistory {
  if (!isRecord(value) || !isNonNegativeInteger(value.asOfUnixMs) || value.asOfUnixMs > 8.64e15
    || !Array.isArray(value.points) || value.points.length > limit) return false;
  const end = value.asOfUnixMs;
  let previous = -1;
  for (const point of value.points) {
    if (!isRecord(point) || !isNonNegativeInteger(point.timeUnixMs)
      || point.timeUnixMs <= previous || point.timeUnixMs > end || point.timeUnixMs < end - 307_000
      || !(point.downloadMbps === null || isFiniteNumber(point.downloadMbps) && point.downloadMbps >= 0)
      || !(point.uploadMbps === null || isFiniteNumber(point.uploadMbps) && point.uploadMbps >= 0)) return false;
    previous = point.timeUnixMs;
  }
  return true;
}

export function isLiveTraffic(value: unknown): value is LiveTraffic {
  if (!isRecord(value) || !isWanTrafficHistory(value, 301)) return false;
  const latest = value.points.at(-1);
  const measured = latest && latest.downloadMbps !== null && latest.uploadMbps !== null;
  return measured
    ? isNonNegativeInteger(value.intervalMs) && value.intervalMs >= 1000 && value.intervalMs <= 7000
    : value.intervalMs === null;
}

export function isSystemSnapshot(value: unknown): value is SystemSnapshot {
  if (!isRecord(value)
    || value.schemaVersion !== 2
    || typeof value.observedAt !== "string"
    || (value.source !== "mock" && value.source !== "openwrt")
    || !isRecord(value.device)
    || !isRecord(value.network)
    || !isRecord(value.resources)
    || !Array.isArray(value.ports)
    || !isRecord(value.devices)
    || !Array.isArray(value.alerts)) {
    return false;
  }

  const { device, network, resources, devices } = value;
  const loadAverage = resources.loadAverage;
  return typeof device.hostname === "string"
    && typeof device.model === "string"
    && device.architecture === "x86_64"
    && typeof device.osVersion === "string"
    && typeof device.firmwareVersion === "string"
    && typeof device.kernelVersion === "string"
    && isNonNegativeInteger(device.uptimeSeconds)
    && (device.timeZone === undefined || typeof device.timeZone === "string")
    && healthStates.has(network.internet as HealthState)
    && healthStates.has(network.ipv4 as HealthState)
    && healthStates.has(network.ipv6 as HealthState)
    && dnsStates.has(network.dns as DnsState)
    && isNullableFiniteNumber(network.latencyMs)
    && isNullableFiniteNumber(network.downloadMbps)
    && isNullableFiniteNumber(network.uploadMbps)
    && (network.trafficHistory === undefined || isWanTrafficHistory(network.trafficHistory))
    && (resources.cpuPercent === null || isFiniteNumber(resources.cpuPercent) && resources.cpuPercent >= 0 && resources.cpuPercent <= 100)
    && (resources.cpuUsageWindowSeconds === undefined || resources.cpuUsageWindowSeconds === 5)
    && isNullableFiniteNumber(resources.cpuTemperatureCelsius)
    && (resources.cpuTemperatureSource === undefined ||
      (resources.cpuTemperatureCelsius === null ? resources.cpuTemperatureSource === null :
        cpuTemperatureSources.some(source => source === resources.cpuTemperatureSource)))
    && isNonNegativeInteger(resources.memoryUsedBytes)
    && isNonNegativeInteger(resources.memoryTotalBytes)
    && isNonNegativeInteger(resources.storageUsedBytes)
    && isNonNegativeInteger(resources.storageTotalBytes)
    && Array.isArray(loadAverage)
    && loadAverage.length === 3
    && loadAverage.every(isFiniteNumber)
    && value.ports.every((port) => isRecord(port)
      && typeof port.id === "string"
      && typeof port.label === "string"
      && (port.role === "WAN" || port.role === "LAN" || port.role === "UNASSIGNED")
      && linkStates.has(port.link as LinkState)
      && (port.duplex === undefined || port.duplex === "full" || port.duplex === "half")
      && (port.rxBytes === undefined || isNonNegativeInteger(port.rxBytes))
      && (port.txBytes === undefined || isNonNegativeInteger(port.txBytes))
      && (port.addresses === undefined || (isRecord(port.addresses)
        && typeof port.addresses.interfaceName === "string"
        && (port.addresses.deviceName === undefined || typeof port.addresses.deviceName === "string")
        && (port.addresses.scope === "wan" || port.addresses.scope === "lan")
        && [port.addresses.ipv4, port.addresses.ipv6, port.addresses.delegatedIpv6Prefixes]
          .every(list => Array.isArray(list) && list.every(entry => typeof entry === "string"))))
      && (port.speedMbps === null || isNonNegativeInteger(port.speedMbps)))
    && isNullableNonNegativeInteger(devices.online)
    && isNullableNonNegativeInteger(devices.wired)
    && isNullableNonNegativeInteger(devices.wireless)
    && value.alerts.every((alert) => isRecord(alert)
      && typeof alert.id === "string"
      && alertSeverities.has(alert.severity as AlertSeverity)
      && typeof alert.title === "string"
      && typeof alert.detail === "string");
}

function isEventCoverage(value: unknown, logAvailable: unknown): boolean {
  return typeof logAvailable === "boolean"
    && isRecord(value)
    && hasOnlyKeys(value, ["logLines", "parsedLines", "logWindowFull", "managementAvailable", "managementTruncated", "displayTruncated"])
    && isNonNegativeInteger(value.logLines) && value.logLines <= 2_000
    && (logAvailable || value.logLines === 0)
    && isNonNegativeInteger(value.parsedLines) && value.parsedLines <= value.logLines
    && value.logWindowFull === (value.logLines === 2_000)
    && typeof value.managementAvailable === "boolean"
    && typeof value.managementTruncated === "boolean"
    && (value.managementAvailable || !value.managementTruncated)
    && typeof value.displayTruncated === "boolean";
}

export function isSystemStatusSnapshot(value: unknown): value is SystemStatusSnapshot {
  return isRecord(value)
    && hasOnlyKeys(value, ["schemaVersion", "source", "observedAtEpochSeconds", "condition", "summary", "uptimeSeconds", "checks", "services", "events", "eventsAvailable", "eventCoverage"])
    && value.schemaVersion === 1
    && (value.source === "mock" || value.source === "openwrt")
    && isNonNegativeInteger(value.observedAtEpochSeconds)
    && systemConditions.has(value.condition as SystemCondition)
    && typeof value.summary === "string"
    && isNonNegativeInteger(value.uptimeSeconds)
    && Array.isArray(value.checks)
    && value.checks.length >= 1
    && value.checks.length <= 16
    && value.checks.every((check) => isRecord(check)
      && hasOnlyKeys(check, ["id", "label", "condition", "detail"])
      && typeof check.id === "string"
      && typeof check.label === "string"
      && systemConditions.has(check.condition as SystemCondition)
      && typeof check.detail === "string")
    && Array.isArray(value.services)
    && value.services.length <= 32
    && value.services.every((service) => isRecord(service)
      && hasOnlyKeys(service, ["id", "label", "state", "essential"])
      && typeof service.id === "string"
      && typeof service.label === "string"
      && managedServiceStates.has(service.state as ManagedServiceState)
      && typeof service.essential === "boolean")
    && Array.isArray(value.events)
    && (value.eventsAvailable === undefined || typeof value.eventsAvailable === "boolean")
    && (value.eventCoverage === undefined || isEventCoverage(value.eventCoverage, value.eventsAvailable))
    && value.events.length <= 200
    && value.events.every((event) => isRecord(event)
      && hasOnlyKeys(event, ["id", "severity", "category", "title", "detail", "occurrences", "recordedAt", "titleEn"])
      && typeof event.id === "string"
      && (event.severity === "warning" || event.severity === "danger" || event.severity === "info")
      && (event.titleEn === undefined || typeof event.titleEn === "string")
      && (event.recordedAt == null || (typeof event.recordedAt === "string"
        && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(event.recordedAt)
        && Number.isFinite(Date.parse(event.recordedAt))))
      && typeof event.category === "string"
      && typeof event.title === "string"
      && typeof event.detail === "string"
      && isNonNegativeInteger(event.occurrences)
      && event.occurrences >= 1);
}

export function isNetworkPortInventory(value: unknown): value is NetworkPortInventory {
  if (!isRecord(value)
    || value.schemaVersion !== 2
    || (value.source !== "mock" && value.source !== "openwrt")
    || value.readOnly !== true
    || (value.roleStateRevision !== null
      && (!isNonNegativeInteger(value.roleStateRevision) || value.roleStateRevision < 1))
    || !Array.isArray(value.ports)
    || value.ports.length === 0) {
    return false;
  }

  const hardwareIds = new Set<string>();
  const kernelNames = new Set<string>();
  for (const port of value.ports) {
    if (!isRecord(port)
      || typeof port.hardwareId !== "string"
      || port.hardwareId.length === 0
      || typeof port.kernelName !== "string"
      || port.kernelName.length === 0
      || typeof port.label !== "string"
      || typeof port.pciAddress !== "string"
      || typeof port.vendorId !== "string"
      || typeof port.deviceId !== "string"
      || typeof port.driver !== "string"
      || !portRoles.has(port.defaultRole as PortRole)
      || !portRoles.has(port.currentRole as PortRole)
      || (port.roleSource !== "default" && port.roleSource !== "saved")
      || hardwareIds.has(port.hardwareId)
      || kernelNames.has(port.kernelName)) {
      return false;
    }
    hardwareIds.add(port.hardwareId);
    kernelNames.add(port.kernelName);
  }
  const hasDefaultWan = value.ports.some((port) => port.defaultRole === "WAN");
  const hasCurrentWan = value.ports.some((port) => port.currentRole === "WAN");
  const usesSavedRoles = value.ports.some((port) => port.roleSource === "saved");
  const sourcesAreConsistent = value.ports.every((port) => port.roleSource === (usesSavedRoles ? "saved" : "default"));
  return hasDefaultWan
    && hasCurrentWan
    && sourcesAreConsistent
    && (usesSavedRoles
      ? isNonNegativeInteger(value.roleStateRevision) && value.roleStateRevision >= 1
      : value.roleStateRevision === null);
}

export function isNetworkChangeSnapshot(value: unknown): value is NetworkChangeSnapshot {
  if (!isRecord(value)
    || value.schemaVersion !== 1
    || (value.source !== "device" && value.source !== "simulation")) {
    return false;
  }
  if (value.change === null) return true;
  if (!isRecord(value.change)) return false;
  return typeof value.change.transactionId === "string"
    && value.change.transactionId.length > 0
    && ["stabilizing", "saved", "reverting", "reverted"].includes(value.change.state as string)
    && isNonNegativeInteger(value.change.secondsRemaining)
    && typeof value.change.canUndo === "boolean"
    && (value.change.automaticSaveAt === null
      || isNonNegativeInteger(value.change.automaticSaveAt));
}

export function isAuthSession(value: unknown): value is AuthSession {
  if (!isRecord(value)
    || value.schemaVersion !== 1
    || typeof value.enabled !== "boolean"
    || typeof value.authenticated !== "boolean"
    || !Array.isArray(value.capabilities)
    || !value.capabilities.every((capability) => (
      capability === "system.read"
      || capability === "system.update.write"
      || capability === "containers.write"
      || capability === "network.read"
      || capability === "network.write"
      || capability === "package.write"
    ))) {
    return false;
  }
  if (!value.authenticated) {
    return value.username === null && value.csrfToken === null && value.expiresAt === null;
  }
  return value.enabled
    && typeof value.username === "string"
    && value.username.length > 0
    && value.username.length <= 64
    && typeof value.csrfToken === "string"
    && value.csrfToken.length > 0
    && value.csrfToken.length <= 128
    && (value.expiresAt === null || isNonNegativeInteger(value.expiresAt));
}

export function isMultiUplinkPolicy(value: unknown, ids: ReadonlySet<string>): value is MultiUplinkPolicy {
  if (!isRecord(value) || ids.size < 2 || ids.size > 250 || Object.keys(value).length !== 2) return false;
  const remaining = new Set(ids);
  const consume = (id: unknown) => typeof id === "string" && remaining.delete(id);
  if (value.mode === "failover") {
    return Array.isArray(value.orderedStableHardwareIds)
      && value.orderedStableHardwareIds.every(consume) && !remaining.size;
  }
  return value.mode === "loadBalance" && Array.isArray(value.uplinks)
    && value.uplinks.every(item => isRecord(item) && Object.keys(item).length === 2
      && consume(item.stableHardwareId) && isNonNegativeInteger(item.weight)
      && item.weight >= 1 && item.weight <= 100) && !remaining.size;
}

export function isUplinkProbe(value: unknown): value is UplinkProbe {
  const speed = (item: unknown) => item === null || (isRecord(item) && hasOnlyKeys(item, ["downloadMbps", "uploadMbps"])
    && isFiniteNumber(item.downloadMbps) && item.downloadMbps >= 0 && isFiniteNumber(item.uploadMbps) && item.uploadMbps >= 0);
  const address = (ip: unknown) => ip === null || (typeof ip === "string" && /^\d{1,3}(\.\d{1,3}){3}$/.test(ip)
    && ip.split(".").every(part => Number(part) <= 255));
  return isRecord(value) && hasOnlyKeys(value, [
    "id", "stableHardwareId", "phase", "speedTest", "outcome", "primaryIp", "secondaryIp",
    "primaryOnline", "restored", "single", "dual", "speedError", "permitSeconds",
  ]) && isNonNegativeInteger(value.id) && Number.isSafeInteger(value.id)
    && typeof value.stableHardwareId === "string"
    && (value.phase === "idle" ? value.id === 0 : value.id > 0 && value.stableHardwareId.length > 0)
    && ["idle", "preparing", "baseline", "dialing", "checking", "combined", "restoring", "finished"].includes(value.phase as string)
    && ["pending", "verified", "rejected", "displaced", "cancelled", "error"].includes(value.outcome as string)
    && address(value.primaryIp) && address(value.secondaryIp) && speed(value.single) && speed(value.dual)
    && typeof value.primaryOnline === "boolean" && typeof value.restored === "boolean"
    && (value.permitSeconds === undefined || (isNonNegativeInteger(value.permitSeconds) && value.permitSeconds <= 120))
    && typeof value.speedTest === "boolean" && typeof value.speedError === "boolean";
}

export function isUplinkRuntimeSnapshot(value: unknown): value is UplinkRuntimeSnapshot {
  if (!isRecord(value)
    || value.schemaVersion !== 1
    || (value.source !== "openwrt" && value.source !== "simulation")
    || !isNonNegativeInteger(value.observedAtEpochSeconds)
    || !Array.isArray(value.uplinks)
    || value.uplinks.length === 0) {
    return false;
  }
  const hardwareIds = new Set<string>();
  const valid = value.uplinks.every((uplink) => {
    if (!isRecord(uplink)
      || "password" in uplink
      || "username" in uplink
      || typeof uplink.stableHardwareId !== "string"
      || uplink.stableHardwareId.length === 0
      || hardwareIds.has(uplink.stableHardwareId)
      || typeof uplink.kernelName !== "string"
      || uplink.kernelName.length === 0
      || (uplink.interfaceName !== null && typeof uplink.interfaceName !== "string")
      || !["dhcp", "pppoe", "staticIpv4", "other", "unknown"].includes(uplink.connection as string)
      || !["online", "connecting", "degraded", "offline", "unknown"].includes(uplink.state as string)
      || !["none", "cableDisconnected", "authenticationFailed", "addressUnavailable", "healthCheckFailed", "interfaceUnavailable", "unknown"].includes(uplink.reason as string)
      || !["connected", "disconnected", "unknown"].includes(uplink.physicalLink as string)
      || !["online", "offline", "disabled", "unknown"].includes(uplink.health as string)
      || (uplink.ipv4Address !== null && typeof uplink.ipv4Address !== "string")
      || !isNullableNonNegativeInteger(uplink.uptimeSeconds)
      || typeof uplink.canReconnect !== "boolean"
      || !isRecord(uplink.automaticReconnect)
      || typeof uplink.automaticReconnect.enabled !== "boolean"
      || !["notNeeded", "waitingForCable", "scheduled", "disabled"].includes(
        uplink.automaticReconnect.state as string,
      )
      || !isNonNegativeInteger(uplink.automaticReconnect.attempts)
      || !isNullableNonNegativeInteger(uplink.automaticReconnect.nextAttemptAt)) {
      return false;
    }
    hardwareIds.add(uplink.stableHardwareId);
    return true;
  });
  return valid && (value.policy == null || isMultiUplinkPolicy(value.policy, hardwareIds));
}

export function isHomeNetworkSnapshot(value: unknown): value is HomeNetworkSnapshot {
  if (!isRecord(value)
    || value.schemaVersion !== 1
    || (value.source !== "openwrt" && value.source !== "simulation")
    || !isRecord(value.settings)) return false;
  const settings = value.settings;
  if (typeof settings.routerAddress !== "string"
    || !isNonNegativeInteger(settings.prefixLength)
    || settings.prefixLength < 16
    || settings.prefixLength > 30
    || !isRecord(settings.addressAssignment)
    || !isRecord(settings.dns)
    || (settings.ipv6 !== "automatic" && settings.ipv6 !== "disabled")) return false;
  const addressesValid = settings.addressAssignment.mode === "manual"
    || (settings.addressAssignment.mode === "automatic"
      && typeof settings.addressAssignment.start === "string"
      && typeof settings.addressAssignment.end === "string"
      && isNonNegativeInteger(settings.addressAssignment.leaseHours)
      && settings.addressAssignment.leaseHours >= 1
      && settings.addressAssignment.leaseHours <= 168);
  const dnsValid = settings.dns.mode === "router"
    || (settings.dns.mode === "custom"
      && Array.isArray(settings.dns.servers)
      && settings.dns.servers.length >= 1
      && settings.dns.servers.length <= 4
      && settings.dns.servers.every((server) => typeof server === "string" && server.length > 0));
  return addressesValid && dnsValid;
}

export function isNetworkAccessSnapshot(value: unknown): value is NetworkAccessSnapshot {
  if (!isRecord(value)
    || value.schemaVersion !== 1
    || (value.source !== "openwrt" && value.source !== "simulation")
    || value.firewallProtection !== "standard"
    || !Array.isArray(value.routes)
    || !Array.isArray(value.portForwards)
    || !Array.isArray(value.dynamicDns)
    || !Array.isArray(value.vpn)) return false;
  const identity = (entry: unknown): entry is Record<string, unknown> => isRecord(entry)
    && typeof entry.id === "string" && entry.id.length > 0
    && typeof entry.label === "string" && entry.label.length > 0
    && typeof entry.enabled === "boolean";
  return value.routes.every((entry) => identity(entry)
      && typeof entry.destination === "string" && typeof entry.gateway === "string")
    && value.portForwards.every((entry) => identity(entry)
      && ["tcp", "udp", "both"].includes(entry.protocol as string)
      && isNonNegativeInteger(entry.externalPort) && entry.externalPort > 0 && entry.externalPort <= 65535
      && typeof entry.internalAddress === "string"
      && isNonNegativeInteger(entry.internalPort) && entry.internalPort > 0 && entry.internalPort <= 65535)
    && value.dynamicDns.every((entry) => identity(entry)
      && ["cloudflare", "duckDns", "noIp", "dynv6"].includes(entry.provider as string)
      && typeof entry.hostname === "string" && typeof entry.username === "string"
      && (entry.zoneName === undefined || typeof entry.zoneName === "string")
      && typeof entry.secretConfigured === "boolean" && !("secret" in entry))
    && value.vpn.every((entry) => identity(entry)
      && ["remoteNetwork", "allTraffic"].includes(entry.mode as string)
      && typeof entry.address === "string" && typeof entry.peerPublicKey === "string"
      && typeof entry.endpointHost === "string"
      && isNonNegativeInteger(entry.endpointPort) && entry.endpointPort > 0 && entry.endpointPort <= 65535
      && Array.isArray(entry.allowedNetworks) && entry.allowedNetworks.every((item) => typeof item === "string")
      && Array.isArray(entry.dnsServers) && entry.dnsServers.every((item) => typeof item === "string")
      && typeof entry.privateKeyConfigured === "boolean"
      && typeof entry.presharedKeyConfigured === "boolean"
      && !("privateKey" in entry) && !("peerPresharedKey" in entry));
}

export * from "./systemBoot.ts";

export * from "./systemRestart.ts";

export * from "./configurationRestore.ts";

export * from "./bootDiagnostics.ts";

export * from "./containerRecovery.ts";

export * from "./storageRecycle.ts";
export * from "./storageFileLimits.ts";

export * from "./storagePage.ts";
export * from "./storageUsage.ts";
export * from "./storageUploadReserve.ts";
export * from "./storageDisks.ts";
export * from "./storageFilesystemPreview.ts";
export * from "./storageExternal.ts";
export * from "./world.ts";
export * from "./systemPower.ts";
export * from "./systemSsh.ts";
export * from "./systemLocale.ts";
export * from "./storageCapacity.ts";
export * from './worldLatency';
