import type {
  MultiUplinkPolicy, NetworkPortInventory, PortRole, UplinkConnection,
  UplinkConnectionKind, UplinkRuntimeLine, UplinkRuntimeSnapshot,
} from "@elysium/os-contracts";
import type { NetworkGateway } from "./networkGateway";
import { t } from "./language";
import { portName } from "./networkPortDisplay";

type Port = NetworkPortInventory["ports"][number];

interface LineDraft {
  id: string;
  kind: UplinkConnectionKind;
  saved?: Pick<UplinkRuntimeLine, "connection" | "interfaceName">;
  weight: string;
  credentials: { username: string; password: string };
  probeId?: number;
  fixed: { address: string; netmask: string; gateway: string; dnsServers: string };
}
export type PortDraft = LineDraft & { extra: LineDraft[] };
export type UplinkDraft = {
  ports: Record<string, PortDraft>;
  mode: MultiUplinkPolicy["mode"];
  order: string[];
  originalIds: string[];
  originalPolicy?: MultiUplinkPolicy | null;
  originalTopology: string | null;
};

export function physicalPortId(id: string) { return id.replace(/#[2-8]$/, ""); }
export function sessionNumber(id: string) { return physicalPortId(id) === id ? 1 : Number(id.slice(-1)); }
export function parseServers(value: string) { return value.split(/[,，\s]+/).map(text => text.trim()).filter(Boolean); }
export function isAddress(value: string) { return /^\d{1,3}(\.\d{1,3}){3}$/.test(value.trim()) && value.trim().split(".").every(part => Number(part) <= 255); }

function lineDraft(id: string, kind: UplinkConnectionKind, saved?: UplinkRuntimeLine, weight = 1): LineDraft {
  return {
    id, kind, weight: String(weight),
    saved: saved && { connection: saved.connection, interfaceName: saved.interfaceName },
    credentials: { username: "", password: "" },
    fixed: { address: "", netmask: "", gateway: "", dnsServers: "" },
  };
}

export function policyOrder(policy?: MultiUplinkPolicy | null): string[] {
  if (!policy) return [];
  return policy.mode === "failover" ? policy.orderedStableHardwareIds : policy.uplinks.map(entry => entry.stableHardwareId);
}

// Compare only persisted configuration. Runtime addresses, uptime and health can
// change during a failover without invalidating an unsaved form.
function topologyKey(ports: Port[], snapshot?: UplinkRuntimeSnapshot) {
  if (!snapshot?.uplinks.length || (snapshot.uplinks.length > 1 && !snapshot.policy)) return null;
  const physical = ports.filter(port => port.currentRole === "WAN").map(port => port.hardwareId);
  const { uplinks, policy } = snapshot;
  if (!physical.every(id => uplinks.some(line => id === line.stableHardwareId))
    || uplinks.some(line => !line.interfaceName || !physical.includes(physicalPortId(line.stableHardwareId)))) return null;
  const byId = (a: string[], b: string[]) => a[0].localeCompare(b[0]);
  return JSON.stringify([
    ports.map(port => [port.hardwareId, port.kernelName, port.currentRole]).sort(byId),
    uplinks.map(line => [line.stableHardwareId, line.interfaceName!, line.connection]).sort(byId),
    policy?.mode,
    policy?.mode === "loadBalance" ? policy.uplinks.map(item => [item.stableHardwareId, String(item.weight)]).sort(byId)
      : policy?.orderedStableHardwareIds,
  ]);
}

export type UplinkCheck = "ready" | "unavailable" | "stale";

export function checkTopology(draft: UplinkDraft, ports: Port[], snapshot?: UplinkRuntimeSnapshot): UplinkCheck {
  const current = topologyKey(ports, snapshot);
  if (!current || !draft.originalTopology) return "unavailable";
  return current === draft.originalTopology ? "ready" : "stale";
}

export async function recheckTopology(
  gateway: Pick<NetworkGateway, "readInventory" | "readUplinks">, draft: UplinkDraft,
  observe?: (snapshot: UplinkRuntimeSnapshot) => void,
): Promise<UplinkCheck> {
  try {
    const [inventory, snapshot] = await Promise.all([gateway.readInventory(), gateway.readUplinks()]);
    const result = checkTopology(draft, inventory.ports, snapshot);
    if (result === "ready") observe?.(snapshot);
    return result;
  } catch { return "unavailable"; }
}

export function createUplinkDraft(ports: Port[], snapshot?: UplinkRuntimeSnapshot): UplinkDraft {
  const policy = snapshot?.policy;
  const lines = snapshot?.uplinks ?? [];
  const saved = (id: string, fallback: UplinkConnectionKind) => {
    const source = lines.find(line => line.stableHardwareId === id);
    const weight = policy?.mode === "loadBalance" ? policy.uplinks.find(line => line.stableHardwareId === id)?.weight : 1;
    return lineDraft(id, source?.connection ?? fallback, source, weight);
  };
  const originalIds = ports.filter(port => port.currentRole === "WAN").map(port => port.hardwareId);
  const drafts: Record<string, PortDraft> = {};
  for (const { hardwareId: id, currentRole } of ports) {
    const extra = lines.filter(line => line.stableHardwareId !== id && physicalPortId(line.stableHardwareId) === id)
      .map(line => saved(line.stableHardwareId, "pppoe")).sort((a, b) => sessionNumber(a.id) - sessionNumber(b.id));
    originalIds.push(...extra.map(line => line.id));
    drafts[id] = { ...saved(id, currentRole === "WAN" ? "unknown" : "dhcp"), extra };
  }
  return {
    ports: drafts, mode: policy?.mode ?? "failover",
    order: policy ? policyOrder(policy) : originalIds, originalIds, originalPolicy: policy,
    originalTopology: topologyKey(ports, snapshot),
  };
}

export function addSession(port: PortDraft, probeId: number) {
  if (port.extra.length || port.saved?.interfaceName !== "wan" || port.saved.connection !== "pppoe"
    || edited(port) || !Number.isSafeInteger(probeId) || probeId <= 0) return;
  port.extra.push({ ...lineDraft(port.id + "#2", "pppoe"), probeId });
}

export function clearCredentials(draft: UplinkDraft) {
  for (const port of Object.values(draft.ports)) {
    for (const line of [port, ...port.extra]) line.credentials = { username: "", password: "" };
  }
}

function edited(line: LineDraft) {
  if (line.kind !== (line.saved?.connection ?? "unknown")) return true;
  if (line.kind === "pppoe") return !!(line.credentials.username || line.credentials.password);
  return line.kind === "staticIpv4" && Object.values(line.fixed).some(Boolean);
}

function connectionFor(line: LineDraft): UplinkConnection | undefined {
  if (line.kind === "other" || line.kind === "unknown") return;
  if (!edited(line) && line.saved?.interfaceName) return { type: "existingInterface", interfaceName: line.saved.interfaceName };
  if (line.kind === "dhcp") return { type: "dhcp" };
  if (line.kind === "pppoe") {
    if (sessionNumber(line.id) > 1) return { type: "reusePppoe" };
    const { username, password } = line.credentials;
    if (username.trim() && password) return { type: "pppoe", username, password };
  }
  if (line.kind === "staticIpv4") {
    const { address, netmask, gateway, dnsServers } = line.fixed;
    const servers = parseServers(dnsServers);
    if (servers.length && [address, netmask, gateway, ...servers].every(isAddress)) {
      return { type: "staticIpv4", address: address.trim(), netmask: netmask.trim(), gateway: gateway.trim(), dnsServers: servers };
    }
  }
}

export function setPriority(order: string[], id: string, index: number) {
  const next = order.filter(item => item !== id);
  next.splice(index, 0, id);
  return next;
}

export function uplinkPlan(ports: Port[], roles: Record<string, PortRole>, draft: UplinkDraft) {
  const assignments = ports.map(item => ({ stableHardwareId: item.hardwareId, role: roles[item.hardwareId] }));
  const wanPorts = ports.filter(port => roles[port.hardwareId] === "WAN");
  const rows = wanPorts.flatMap(port => {
    const base = draft.ports[port.hardwareId];
    const sessions = base.kind === "pppoe" ? [base, ...base.extra] : [base];
    return sessions.map(line => ({
      line, id: line.id, changed: edited(line), connection: connectionFor(line),
      name: portName(port.label) + (sessions.length === 1 ? "" : t(" · 拨号 ", " · Session ") + sessionNumber(line.id)),
    }));
  });
  const ids = rows.map(row => row.id);
  const savedSessions = draft.originalIds.some(id => sessionNumber(id) > 1);
  const extra = rows.filter(row => sessionNumber(row.id) > 1);
  const addition = extra.find(row => !row.line.saved)?.line;
  const removed = draft.originalIds.filter(id => !ids.includes(id));
  const order = [...draft.order.filter(id => ids.includes(id)), ...ids.filter(id => !draft.order.includes(id))];
  const multi = rows.length > 1;
  const policy: MultiUplinkPolicy | null = !multi ? null : draft.mode === "failover"
    ? { mode: "failover", orderedStableHardwareIds: order }
    : { mode: "loadBalance", uplinks: order.map(id => ({
      stableHardwareId: id, weight: Number(rows.find(row => row.id === id)!.line.weight),
    })) };
  const saved = draft.originalPolicy;
  const policyChanged = multi && saved && (saved.mode !== draft.mode
    || (saved.mode === "failover" && order.some((id, index) => id !== saved.orderedStableHardwareIds[index]))
    || (saved.mode === "loadBalance" && rows.some(row =>
      row.line.weight !== String(saved.uplinks.find(item => item.stableHardwareId === row.id)?.weight))));
  const rolesChanged = ports.filter(port => roles[port.hardwareId] !== port.currentRole);
  const changed = !!(rolesChanged.length || removed.length || rows.some(row => row.changed) || policyChanged);
  const incomplete = rows.find(row => !row.connection);
  const invalidWeight = rows.find(row => !/^([1-9]\d?|100)$/.test(row.line.weight));
  let issue = "";
  if (!rows.length) issue = t("请保留一个外网端口。", "Keep at least one WAN port.");
  else if (!assignments.some(port => port.role === "LAN")) issue = t("请保留一个内网端口用于管理。", "Keep a LAN port for management.");
  else if (rows.length > 250) issue = t("最多支持 250 条线路。", "Up to 250 connections are supported.");
  else if (savedSessions && changed && (extra.length || rolesChanged.length || rows.some(row => row.changed)))
    issue = t("请先移除所有副拨并应用更改，再调整线路。", "Remove all extra sessions and apply before editing connections.");
  else if (addition && (!addition.probeId || draft.originalIds.length !== 1 || rows.length !== 2 || rolesChanged.length
    || rows[0].changed || addition.id !== draft.originalIds[0] + "#2" || rows[0].line.saved?.interfaceName !== "wan"))
    issue = t("请只添加已通过检测的第二路拨号。", "Add only the verified second session.");
  else if (incomplete) issue = incomplete.name + (incomplete.line.kind === "pppoe"
    ? t(" 请填写拨号账号和密码。", " needs a PPPoE account and password.")
    : t(" 请检查连接方式和地址。", " needs valid connection settings."));
  else if (policy?.mode === "loadBalance" && invalidWeight) issue = invalidWeight.name + t(" 的权重应为 1 至 100 的整数。", " needs a whole weight from 1 to 100.");
  else if (draft.originalIds.length > 1 && !saved) issue = t("未读到当前线路策略，请刷新后重试。", "Cannot read the current policy. Refresh and retry.");
  return { assignments, wanPorts, rolesChanged, rows, order, removed, policy, multi, changed, issue, savedSessions, addition };
}

export async function applyUplinkPlan(gateway: NetworkGateway, plan: ReturnType<typeof uplinkPlan>) {
  if (plan.issue || !plan.changed) throw new Error(plan.issue || "No network changes");
  // A LAN-only reassignment must not rewrite an untouched single WAN.
  if (!plan.multi && !plan.removed.length && !plan.rows[0].changed) return gateway.applyRoles(plan.assignments);
  const profiles = plan.rows.map(({ id, connection }) => ({ stableHardwareId: id, connection: connection! }));
  if (plan.policy) return gateway.applyUplinks(plan.assignments, plan.policy, profiles);
  if (plan.rolesChanged.length || plan.removed.length) return gateway.applyRoles(plan.assignments, profiles[0]);
  return gateway.applyConnection(profiles[0]);
}

// Use the saved policy and current observations, never the policy draft, for the status labels.
export function activeUplinks(snapshot?: UplinkRuntimeSnapshot): Set<string> {
  const order = policyOrder(snapshot?.policy);
  const online = order.filter(id => snapshot?.uplinks.some(line => line.stableHardwareId === id
    && line.state === "online" && line.health === "online"));
  return new Set(snapshot?.policy?.mode === "failover" ? online.slice(0, 1) : online);
}
