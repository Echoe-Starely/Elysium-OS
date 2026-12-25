export type WorldProxyMode = "rule" | "global" | "direct";

export interface WorldStatus {
  schemaVersion: 1;
  enabled: boolean;
  active: boolean;
  safeMode: boolean;
  profile: string | null;
  source?: string | null;
  revision?: string | null;
  mode: WorldProxyMode;
  globalModeIssue?: string | null;
  error?: string | null;
  diagnostics?: WorldDiagnostics | null;
  diagnosticNodeLabels?: Record<string, string> | null;
}

export interface WorldDiagnostics {
  version: 1;
  instance: string;
  recentDials?: WorldRecentDial[];
  policyRejects?: WorldPolicyReject[];
  policyRejectDetails?: WorldPolicyRejectDetail[];
  recentPathEvents?: WorldPathEvent[];
  failures: { ingress: string; stage: string; errors: number; timeouts: number }[];
  preconnect: {
    enabled: boolean; available: boolean; started: number; ready: number; claimed: number;
    hit: number; miss: number; expired: number; stale: number; replaced?: number;
    prepareTimeout: number; prepareError: number;
  };
}

export type WorldIngress = "socks" | "transparentTcp" | "transparentUdp";
export interface WorldPolicyReject { ingress: WorldIngress; count: number }
export interface WorldPolicyRejectDetail extends WorldPolicyReject { reason: string }
export interface WorldPathEvent {
  id: string;
  connectionId?: string;
  ageMs: number;
  kind: "tcp-reset" | "udp-error";
  ingress: WorldIngress;
  phase: string;
  reason: string;
  path: { kind: "single" | "chain" | "direct" | "desktop-direct" | "reject" | "unselected"; front?: string; landing?: string };
}

export interface WorldRecentDial {
  connectionId: string;
  ageMs: number;
  totalUs: number;
  route: "trojan" | "hy2" | "vless" | "anytls";
  landing: boolean;
  standby: "off" | "hit" | "miss" | "claimed";
  standbyReason?: string | null;
  result: "ok" | "error" | "timeout";
  resetPhase?: "dial" | "client-reply" | "relay";
  resetAgeMs?: number;
}

export interface WorldProfile {
  name: string;
  revision: string;
  active: boolean;
  kind: "yaml" | "subscription";
  nodes: number;
  groups: number;
  status: "ready" | "error" | "pending";
  error?: string | null;
}

export interface WorldProfiles {
  schemaVersion: 1;
  profiles: WorldProfile[];
}

export type WorldConfigSource = {
  schemaVersion: 2;
  source: string;
  revision: string;
  content: string;
  remoteNodeLists?: number;
} & ({ kind?: "yaml" } | { kind: "subscription"; url: string; subscriptionInfo?: WorldSubscriptionInfo | null });

interface WorldSubscriptionInfo {
  upload?: number;
  download?: number;
  total?: number;
  expire?: number;
}

export interface WorldYamlDiagnostic {
  line?: number;
  column?: number;
}

export interface WorldYamlValidation extends WorldYamlDiagnostic {
  valid: boolean;
}

export interface WorldNativeTarget {
  supported?: boolean | null;
  unsupportedReason?: string | null;
  name: string;
  type: string;
  delay?: number | null;
  status?: string | null;
  provider?: string | null;
  udp?: boolean | null;
}

export interface WorldDelayResult {
  name: string;
  status: "ok" | "timeout" | "failed" | "unavailable";
  delay: number | null;
  reusedDelay?: number | null;
  hops?: string[] | null;
}

export interface WorldNativeGroup {
  name: string;
  type: string;
  now?: string | null;
  selectedHops?: string[];
  all: WorldNativeTarget[];
  id?: string;
  members?: WorldNativeTarget[];
  selected?: string | null;
}

export interface WorldNativeNode {
  name: string;
  type: string;
  server?: string | null;
  port?: number | null;
}

export interface WorldNativeRule {
  type: string;
  payload: string;
  proxy: string;
}

export interface WorldNativeProvider {
  name: string;
  type: string;
  behavior?: string | null;
  status?: string | null;
  nodeCount?: number | null;
  ruleCount?: number | null;
}

export interface WorldDashboard {
  schemaVersion: 1;
  profile?: string | null;
  revision?: string | null;
  active?: boolean;
  mode?: WorldProxyMode;
  groups: WorldNativeGroup[];
  nodes?: WorldNativeNode[];
  rules?: WorldNativeRule[];
  ruleProviders?: WorldNativeProvider[];
  proxyProviders?: WorldNativeProvider[];
  fetchedAt?: string;
}

export type WorldAction =
  | { action: "activate"; profile: string; revision?: string }
  | { action: "disable" }
  | { action: "mode"; mode: WorldProxyMode }
  | { action: "select"; group: string; target: string }
  | { action: "refresh"; profile: string }
  | { action: "delay"; target: string; group?: string; generation?: string }
  | { action: "delayGroup"; group: string; targets: string[] }
  | { action: "delete"; profile: string };

export interface WorldTask {
  id: string;
  action: string;
  profile: string | null;
  state: "receiving" | "accepted" | "running" | "succeeded" | "failed";
  error: string | null;
  receipt?: Record<string, unknown> | null;
  diagnostic?: WorldYamlDiagnostic | null;
}

export interface WorldSubscriptionRefresh {
  sourceChanged: boolean;
  subscriptionInfoChanged?: boolean;
  checkedAt?: number | null;
  sourceError?: string | null;
  providersChecked: number;
  providersFailed: string[];
  providersChanged?: boolean;
  providerErrors?: Record<string, string>;
  refreshError?: string | null;
}

export function isWorldSubscriptionRefresh(value: unknown): value is WorldSubscriptionRefresh {
  return object(value) && typeof value.sourceChanged === "boolean"
    && (value.subscriptionInfoChanged === undefined || typeof value.subscriptionInfoChanged === "boolean")
    && (value.checkedAt == null || nonNegative(value.checkedAt))
    && (value.sourceError == null || text(value.sourceError, 128))
    && nonNegative(value.providersChecked) && Array.isArray(value.providersFailed)
    && value.providersFailed.length <= value.providersChecked
    && (value.providersChanged === undefined || typeof value.providersChanged === "boolean")
    && (value.refreshError == null || text(value.refreshError, 48))
    && (value.providerErrors === undefined || (object(value.providerErrors)
      && Object.values(value.providerErrors).every(code => text(code, 48))))
    && value.providersFailed.every(item => typeof item === "string");
}

export interface WorldLogs {
  schemaVersion: 1;
  world: string[];
  core: string[];
  coreTimeouts?: WorldLogTimeout[];
  policyRejects?: (WorldPolicyReject & {firstSeen:string; lastSeen:string})[];
  kernel: string[] | null;
}

export interface WorldLogTimeout {
  index: number;
  source: string;
  port: number;
  protocol: "TCP" | "UDP";
  firstSeen: string;
  lastSeen: string;
  count: number;
  targets: { host: string; count: number }[];
}

function object(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function text(value: unknown, max = 512): value is string {
  return typeof value === "string" && value.length <= max;
}
function revision(value: unknown): value is string {
  return typeof value === "string" && /^[1-9][0-9]{0,19}$/.test(value);
}
function nonNegative(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}
function target(value: unknown): value is WorldNativeTarget {
  return object(value) && text(value.name) && (value.type === undefined || text(value.type, 64))
    && (value.supported == null || typeof value.supported === "boolean")
    && (value.unsupportedReason == null || text(value.unsupportedReason, 64))
    && (value.udp == null || typeof value.udp === "boolean")
    && (value.provider == null || text(value.provider))
    && (value.delay === undefined || value.delay === null || typeof value.delay === "number" && value.delay >= 0 && value.delay <= 120000)
    && (value.status === undefined || value.status === null || text(value.status, 64));
}
function provider(value: unknown): value is WorldNativeProvider {
  return object(value) && text(value.name) && text(value.type, 64)
    && (value.behavior === undefined || value.behavior === null || text(value.behavior, 64))
    && (value.status === undefined || value.status === null || text(value.status, 256))
    && (value.nodeCount === undefined || value.nodeCount === null || nonNegative(value.nodeCount))
    && (value.ruleCount === undefined || value.ruleCount === null || nonNegative(value.ruleCount));
}
export function isWorldStatus(value: unknown): value is WorldStatus {
  return object(value) && value.schemaVersion === 1 && typeof value.enabled === "boolean"
    && typeof value.active === "boolean" && typeof value.safeMode === "boolean"
    && (value.profile === null || text(value.profile, 128))
    && (value.source === undefined || value.source === null || text(value.source, 128))
    && (value.revision === undefined || value.revision === null || revision(value.revision))
    && ["rule", "global", "direct"].includes(String(value.mode))
    && (value.diagnostics == null || isWorldDiagnostics(value.diagnostics))
    && (value.diagnosticNodeLabels == null || (object(value.diagnosticNodeLabels)
      && Object.keys(value.diagnosticNodeLabels).length <= 128
      && Object.entries(value.diagnosticNodeLabels).every(([id,label]) => nodeId(id) && text(label,128)
        && /^[\p{L}\p{N}\p{Regional_Indicator} _|·-]+$/u.test(label))))
    && (value.globalModeIssue == null || typeof value.globalModeIssue === "string")
    && (value.error === undefined || value.error === null || text(value.error, 512));
}
function isWorldDiagnostics(value: unknown): value is WorldDiagnostics {
  if (!object(value) || value.version !== 1 || !text(value.instance, 128)) return false;
  const pool = value.preconnect;
  return object(pool) && typeof pool.enabled === "boolean" && typeof pool.available === "boolean"
    && (value.policyRejects === undefined || isPolicyRejects(value.policyRejects))
    && (value.policyRejectDetails === undefined || isPolicyRejectDetails(value.policyRejectDetails))
    && (value.recentPathEvents === undefined || (Array.isArray(value.recentPathEvents)
      && value.recentPathEvents.length <= 64 && value.recentPathEvents.every(isPathEvent)))
    && (value.recentDials === undefined || (Array.isArray(value.recentDials)
      && value.recentDials.length <= 64 && value.recentDials.every(isRecentDial)))
    && ["started", "ready", "claimed", "hit", "miss", "expired", "stale", "prepareTimeout", "prepareError"]
      .every(key => nonNegative(pool[key]))
    && (pool.replaced === undefined || nonNegative(pool.replaced))
    && Array.isArray(value.failures) && value.failures.length <= 256
    && value.failures.every(row => object(row) && text(row.ingress, 48) && text(row.stage, 64)
      && nonNegative(row.errors) && nonNegative(row.timeouts));
}

function ingress(value: unknown): value is WorldIngress {
  return value === "socks" || value === "transparentTcp" || value === "transparentUdp";
}
function isPolicyRejects(rows: unknown): rows is WorldPolicyReject[] {
  return Array.isArray(rows) && rows.length <= 3 && rows.every(row => object(row)
    && ingress(row.ingress) && nonNegative(row.count)) && new Set(rows.map(row => row.ingress)).size === rows.length;
}
function isPolicyRejectDetails(rows: unknown): rows is WorldPolicyRejectDetail[] {
  return Array.isArray(rows) && rows.length <= 24 && rows.every(row => object(row)
    && ingress(row.ingress) && typeof row.reason === "string" && /^[a-z][a-z-]{0,47}$/.test(row.reason)
    && nonNegative(row.count)
  ) && new Set(rows.map(row => row.ingress + "/" + row.reason)).size === rows.length;
}
function nodeId(id: unknown): id is string {
  return typeof id === "string" && /^n[a-f0-9]{16}$/.test(id);
}
function isPathEvent(row: unknown): row is WorldPathEvent {
  if (!object(row) || !object(row.path)) return false;
  const path = row.path;
  return typeof row.id === "string" && /^\d{1,20}$/.test(row.id)
    && (row.connectionId == null || (typeof row.connectionId === "string" && /^\d{1,20}$/.test(row.connectionId)))
    && ingress(row.ingress) && nonNegative(row.ageMs) && (row.kind === "tcp-reset" || row.kind === "udp-error")
    && text(row.phase,48) && text(row.reason,48)
    && typeof path.kind === "string" && ["single","chain","direct","desktop-direct","reject","unselected"].includes(path.kind)
    && (path.front == null || nodeId(path.front)) && (path.landing == null || nodeId(path.landing));
}

function isRecentDial(row: unknown): row is WorldRecentDial {
  if (!object(row)) return false;
  const member = (value: unknown, allowed: string[]) => typeof value === "string" && allowed.includes(value);
  return typeof row.connectionId === "string" && /^\d{1,20}$/.test(row.connectionId)
    && nonNegative(row.ageMs) && nonNegative(row.totalUs) && typeof row.landing === "boolean"
    && member(row.route, ["trojan", "hy2", "vless", "anytls"])
    && member(row.standby, ["off", "hit", "miss", "claimed"])
    && (row.standbyReason == null || text(row.standbyReason, 32))
    && member(row.result, ["ok", "error", "timeout"])
    && ((row.resetPhase === undefined && row.resetAgeMs === undefined)
      || (member(row.resetPhase, ["dial", "client-reply", "relay"]) && nonNegative(row.resetAgeMs)));
}
export function isWorldProfiles(value: unknown): value is WorldProfiles {
  return object(value) && value.schemaVersion === 1 && Array.isArray(value.profiles)
    && value.profiles.length <= 128 && value.profiles.every(item => object(item)
      && text(item.name, 128) && revision(item.revision) && typeof item.active === "boolean"
      && ["yaml", "subscription"].includes(String(item.kind))
      && nonNegative(item.nodes) && nonNegative(item.groups)
      && ["ready", "error", "pending"].includes(String(item.status))
      && (item.error === undefined || item.error === null || text(item.error, 512)));
}

export function isWorldConfigSource(value: unknown): value is WorldConfigSource {
  return object(value) && value.schemaVersion === 2 && text(value.source, 64)
    && (value.remoteNodeLists === undefined || nonNegative(value.remoteNodeLists))
    && revision(value.revision) && text(value.content, 8 * 1024 * 1024)
    && (value.kind === undefined || value.kind === "yaml"
      || value.kind === "subscription" && text(value.url, 8192)
        && (value.subscriptionInfo == null || (object(value.subscriptionInfo)
          && Object.values(value.subscriptionInfo).every(nonNegative))));
}

function isWorldYamlDiagnostic(value: unknown): value is WorldYamlDiagnostic {
  const position = (offset: unknown) => nonNegative(offset) && offset > 0;
  return object(value) && (value.line === undefined || position(value.line))
    && (value.column === undefined || position(value.column));
}

export function isWorldYamlValidation(value: unknown): value is WorldYamlValidation {
  return object(value) && typeof value.valid === "boolean" && isWorldYamlDiagnostic(value);
}
function groupMembers(value: Record<string, unknown>): unknown[] {
  return Array.isArray(value.all) ? value.all : Array.isArray(value.members) ? value.members : [];
}
export function isWorldDashboard(value: unknown): value is WorldDashboard {
  return object(value) && (value.schemaVersion === 1 || value.schemaVersion === 2)
    && (value.profile === undefined || value.profile === null || text(value.profile, 128))
    && (value.revision === undefined || value.revision === null || revision(value.revision))
    && (value.active === undefined || typeof value.active === "boolean")
    && (value.mode === undefined || ["rule", "global", "direct"].includes(String(value.mode)))
    && Array.isArray(value.groups) && value.groups.length <= 256
    && value.groups.every(item => object(item) && text(item.name, 256) && text(item.type, 64)
      && (item.now === undefined || item.now === null || text(item.now, 256))
      && (item.selected === undefined || item.selected === null || text(item.selected, 256))
      && (item.selectedHops === undefined || Array.isArray(item.selectedHops) && item.selectedHops.length <= 2048
        && item.selectedHops.every(hop => typeof hop === "string" && hop.length > 0 && Array.from(hop).length <= 512))
      && (Array.isArray(item.all) || Array.isArray(item.members))
      && groupMembers(item).length <= 2048 && groupMembers(item).every(target))
    && (value.nodes === undefined || Array.isArray(value.nodes) && value.nodes.length <= 20000
    && value.nodes.every(item => object(item) && text(item.name, 256) && text(item.type, 64)
      && (item.server === undefined || item.server === null || text(item.server, 256))
      && (item.port === undefined || item.port === null || nonNegative(item.port) && item.port <= 65535)))
    && (value.rules === undefined || Array.isArray(value.rules) && value.rules.length <= 20000
    && value.rules.every(item => object(item) && text(item.type, 64) && text(item.payload, 2048) && text(item.proxy, 256)))
    && (value.ruleProviders === undefined || Array.isArray(value.ruleProviders) && value.ruleProviders.length <= 256 && value.ruleProviders.every(provider))
    && (value.proxyProviders === undefined || Array.isArray(value.proxyProviders) && value.proxyProviders.length <= 256 && value.proxyProviders.every(provider));
}
export function isWorldTask(value: unknown): value is { schemaVersion: 1; task: WorldTask | null } {
  if (!object(value) || value.schemaVersion !== 1) return false;
  const item = value.task;
  return item === null || (object(item) && text(item.id, 128) && text(item.action, 64)
    && (item.profile === null || text(item.profile, 128))
    && ["receiving", "accepted", "running", "succeeded", "failed"].includes(String(item.state))
    && (item.error === null || text(item.error, 512))
    && (item.receipt === undefined || item.receipt === null || object(item.receipt))
    && (item.diagnostic == null || isWorldYamlDiagnostic(item.diagnostic)));
}
export function isWorldLogs(value: unknown): value is WorldLogs {
  const lines = (items: unknown): items is string[] =>
    Array.isArray(items) && items.length <= 200 && items.every(item => text(item, 2048));
  if (!object(value) || value.schemaVersion !== 1 || !lines(value.world) || !lines(value.core)
    || (value.kernel !== null && !lines(value.kernel))) return false;
  if (value.policyRejects !== undefined && !(isPolicyRejects(value.policyRejects)
    && value.policyRejects.every(row => object(row) && text(row.firstSeen,64) && text(row.lastSeen,64)))) return false;
  if (value.coreTimeouts === undefined) return true;
  const size = value.core.length;
  if (!Array.isArray(value.coreTimeouts) || value.coreTimeouts.length > size) return false;
  const indices = new Set<number>();
  return value.coreTimeouts.every(group => {
    if (!isWorldLogTimeout(group) || group.index >= size || indices.has(group.index)) return false;
    indices.add(group.index);
    return true;
  });
}

function isWorldLogTimeout(value: unknown): value is WorldLogTimeout {
  return object(value) && nonNegative(value.index) && text(value.source, 64) && !!value.source
    && (value.protocol === "TCP" || value.protocol === "UDP")
    && nonNegative(value.port) && value.port > 0 && value.port <= 65535
    && text(value.firstSeen, 64) && !!value.firstSeen && text(value.lastSeen, 64) && !!value.lastSeen
    && nonNegative(value.count) && value.count > 0 && Array.isArray(value.targets)
    && value.targets.length > 0 && value.targets.length <= 400
    && value.targets.every(target => object(target) && text(target.host, 254) && !!target.host
      && nonNegative(target.count) && target.count > 0)
    && value.targets.reduce((total, target) => total + target.count, 0) === value.count;
}
