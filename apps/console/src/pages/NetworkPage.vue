<script setup lang="ts">
import { t } from "../services/language";
import PageHeading from "../components/PageHeading.vue";
import EthernetPortIcon from "../components/EthernetPortIcon.vue";
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, watch } from "vue";
import type { HomeNetworkSettings, NetworkChangeSnapshot, NetworkPortInventory, PortRole, SystemSnapshot, UplinkRuntimeSnapshot, NetworkAccessSnapshot } from "@elysium/os-contracts";
import OsGlass from "../components/OsGlass.vue";
import OsSelect from "../components/OsSelect.vue";
import ActionButton from "../components/ActionButton.vue";
import NetworkDialSessions from "../components/NetworkDialSessions.vue";
import NetworkDialProbe from "../components/NetworkDialProbe.vue";
import NetworkUplinkPolicy from "../components/NetworkUplinkPolicy.vue";
import { remainingRail } from "../integrations/elysium-ui/rail";
import { networkGateway, uplinkProbeGateway } from "../services/networkGateway";
import { createProbeController, dialApplyError, permitMatches, probeEligibility } from "../services/uplinkProbe";
import { addSession, applyUplinkPlan, checkTopology, clearCredentials, createUplinkDraft, isAddress, parseServers, physicalPortId,
  recheckTopology, sessionNumber, uplinkPlan, type UplinkCheck } from "../services/networkUplinks";
import { createVisiblePoller } from "../services/visiblePoller";
import { portName, linkLabel, portOverview, observedLink, portAddresses, portCounters, portNegotiation, portRoleLabel as roleLabel, type PortFact } from "../services/networkPortDisplay";
const props = defineProps<{ snapshot?:SystemSnapshot; writable:boolean; visible?:boolean }>();
const inventory = ref<NetworkPortInventory>(), home = ref<HomeNetworkSettings>(), access = ref<NetworkAccessSnapshot>(), uplinks = ref<UplinkRuntimeSnapshot>();
const configuredAccess = computed(() => {
  const current = access.value;
  if (!current) return [];
  const service = (kind: string) => (item: {id:string;label:string;enabled:boolean}) => ({
    kind, id: kind + "-" + item.id, label: item.label, value: item.enabled ? t('已启用', 'Enabled') : t('已停用', 'Disabled'),
  });
  return [
    ...current.portForwards.map(service(t('端口转发', 'Port forwarding'))),
    ...current.routes.map(item => ({ kind:t('固定路由', 'Static routes'), id:"route-" + item.id, label:item.label, value:item.destination })),
    ...current.dynamicDns.map(service(t('动态域名', 'Dynamic DNS'))),
    ...current.vpn.map(service("VPN")),
  ];
});
const change = ref<NetworkChangeSnapshot>();
const roles = ref<Record<string,PortRole>>({});
const selected = ref("");
const address = ref("");
const showHomeOptions = ref(false);
const dhcp = ref("automatic");
const prefix = ref("24");
const rangeStart = ref(""), rangeEnd = ref(""), lease = ref("24");
const dns = ref("router"), dnsServers = ref("");
const ipv6 = ref("automatic");
const draft = ref(createUplinkDraft([]));
const editor = computed(() => draft.value.ports[selected.value]);
const reviewed = ref(false);
const busy = ref(true);
const loading = ref(false);
const reconnecting = ref(false);
const topology = ref<UplinkCheck>("unavailable");
const reloadButton = ref<HTMLButtonElement>();
const message = ref("");
const error = ref("");
const sessionAlert = ref<HTMLElement>();
const runtimeError = ref("");
const ports = computed(() => inventory.value?.ports ?? []);
const port = computed(() => ports.value.find(item => item.hardwareId === selected.value));
const role = computed(() => port.value ? roles.value[port.value.hardwareId] : undefined);
const line = computed(() => uplinks.value?.uplinks.find(item => item.stableHardwareId === selected.value));
const plan = computed(() => uplinkPlan(ports.value, roles.value, draft.value));
const lineName = computed(() => t('宽带 ', 'WAN ') + String(Math.max(1, plan.value.wanPorts.findIndex(item => item.hardwareId === selected.value) + 1)).padStart(2,"0"));
const addressSettings = computed<HomeNetworkSettings>(() => ({
  routerAddress:address.value.trim(), prefixLength:Number(prefix.value),
  addressAssignment:dhcp.value === "manual" ? { mode:"manual" } : { mode:"automatic", start:rangeStart.value.trim(), end:rangeEnd.value.trim(), leaseHours:Number(lease.value) },
  dns:dns.value === "custom" ? { mode:"custom", servers:parseServers(dnsServers.value) } : { mode:"router" },
  ipv6:ipv6.value === "disabled" ? "disabled" : "automatic",
}));
const houseChanged = computed(() => !!home.value && JSON.stringify(addressSettings.value) !== JSON.stringify(home.value));
const topologyChanged = computed(() => plan.value.changed);
const dirty = computed(() => topologyChanged.value || houseChanged.value);
const pending = computed(() => change.value?.change?.state === "stabilizing" || change.value?.change?.state === "reverting");
const probe = reactive(createProbeController(uplinkProbeGateway,
  () => props.writable && props.visible !== false && !document.hidden));
const probing = computed(() => probe.locked && (probe.operation === "start" || probe.task?.stableHardwareId === selected.value));
const probeReason = computed(() => probeEligibility(uplinks.value, selected.value, dirty.value));
const locked = computed(() => pending.value || busy.value || loading.value || reconnecting.value || probe.locked || !props.writable);
const houseLocked = computed(() => locked.value || topologyChanged.value);
const lineLocked = computed(() => locked.value || houseChanged.value || topology.value !== "ready");
const protectedLine = computed(() => plan.value.savedSessions || !!plan.value.addition);
const canTest = computed(() => !protectedLine.value && !plan.value.multi && props.writable);
const canAdd = computed(() => canTest.value && !probeReason.value && !!probe.permitId
  && permitMatches(probe.task, uplinks.value, selected.value));
const expired = computed(() => {
  const extra = plan.value.addition;
  return extra && (extra.probeId !== probe.permitId || !permitMatches(probe.task, uplinks.value, physicalPortId(extra.id)));
});
const lineIssue = computed(() => plan.value.issue || (expired.value
  ? t("检测结果已失效。请放弃更改，待主线稳定后重新检测。", "The test result is no longer valid. Discard changes and test again once the primary is stable.") : ""));
const addressValid = computed(() => isAddress(address.value) && (dhcp.value === "manual" || (isAddress(rangeStart.value) && isAddress(rangeEnd.value))) && (dns.value !== "custom" || parseServers(dnsServers.value).length > 0));
const valid = computed(() => (!houseChanged.value || addressValid.value) && (!topologyChanged.value || (topology.value === "ready" && !lineIssue.value)));
const roleOptions = computed(() => Object.entries(roleLabel).map(([value,label]) => ({value,label})));
const homeOptions = computed(() => ({
  dhcp: [{ value: "automatic", label: t("已开启", "On") }, { value: "manual", label: t("已关闭", "Off") }],
  prefix: [
    { value: "24", label: t("常用（最多 253 台）", "Standard (up to 253 devices)") },
    { value: "23", label: t("较大（最多 509 台）", "Large (up to 509 devices)") },
    { value: "22", label: t("大型（最多 1021 台）", "Larger (up to 1,021 devices)") },
    { value: "16", label: t("超大型", "Extended") },
  ],
  lease: [
    { value: "2", label: t("2 小时", "2 hours") }, { value: "12", label: t("12 小时", "12 hours") },
    { value: "24", label: t("1 天", "1 day") }, { value: "168", label: t("7 天", "7 days") },
  ],
  dns: [{ value: "router", label: t("自动", "Automatic") }, { value: "custom", label: t("自定义", "Custom") }],
  ipv6: [{ value: "automatic", label: t("自动", "Automatic") }, { value: "disabled", label: t("关闭", "Off") }],
}));
const lineOptions = computed(() => [{value:"dhcp",label:t('自动获取', 'Automatic (DHCP)')},{value:"pppoe",label:t('宽带拨号', 'PPPoE')},{value:"staticIpv4",label:t('固定地址', 'Static IP')}]);
const lineStatus = computed(() => line.value?.state === "online" ? t('已连接', 'Connected') : line.value?.state === "connecting" ? t('正在连接', 'Connecting') : line.value?.state === "degraded" ? t('连接受限', 'Limited') : line.value?.state === "offline" ? t('未连接', 'Disconnected') : t('待检测', 'Unknown'));
const statusPort = computed(() => port.value ?? ports.value.find(item => roles.value[item.hardwareId] === "WAN") ?? ports.value.find(item => item.currentRole === "WAN"));
const activeLine = computed(() => line.value ?? uplinks.value?.uplinks.find(item => item.stableHardwareId === statusPort.value?.hardwareId));
const selectedReading = computed(() => props.snapshot?.ports.find(item => item.id === statusPort.value?.kernelName));
const activeLineStatus = computed(() => {
  if (statusPort.value?.currentRole !== "WAN") return linkLabel[observedLink(selectedReading.value)];
  const state = activeLine.value?.state;
  return state === "online" ? t('已连接', 'Connected') : state === "connecting" ? t('正在连接', 'Connecting') : state === "degraded" ? t('连接受限', 'Limited') : state === "offline" ? t('未连接', 'Disconnected') : t('待检测', 'Unknown');
});
const connectionLabels = computed<Record<string,string>>(() => ({ dhcp:t('自动获取', 'Automatic (DHCP)'), pppoe:t('宽带拨号', 'PPPoE'), staticIpv4:t('固定地址', 'Static IP'), other:t('其他方式', 'Other'), unknown:t('待检测', 'Unknown') }));
function durationLabel(seconds: number | null | undefined) {
  if (seconds == null) return "—";
  const total = Math.max(0, Math.floor(seconds));
  const days = Math.floor(total / 86400), hours = Math.floor(total % 86400 / 3600), minutes = Math.floor(total % 3600 / 60), rest = total % 60;
  const parts = [days ? t(`${days} 天`, `${days}d`) : "", hours ? t(`${hours} 小时`, `${hours}h`) : "", minutes ? t(`${minutes} 分`, `${minutes}m`) : "", rest ? t(`${rest} 秒`, `${rest}s`) : ""].filter(Boolean);
  return parts.length ? parts.join(" ") : t('不到 1 分钟', 'Less than a minute');
}
const portDetails = computed<PortFact[]>(() => {
  const current = activeLine.value, selectedPort = statusPort.value;
  if (!selectedPort) return [];
  const metric = selectedReading.value;
  const fact = (label: string, value?: string | null): PortFact => ({ label, values: [value || "—"] });
  const addresses = metric?.role === selectedPort.currentRole ? metric.addresses : undefined;
  const facts = [
    fact(t('物理接口', 'Interface'), selectedPort.kernelName),
    fact(t('链路状态', 'Link'), linkLabel[observedLink(metric, current)]),
    fact(t('协商速率', 'Link speed'), portNegotiation(metric)),
    fact(t('驱动', 'Driver'), selectedPort.driver),
  ];
  if (selectedPort.currentRole === "WAN") {
    facts.push(fact(t('协议', 'Protocol'), connectionLabels.value[current?.connection ?? "unknown"]), fact(t('线路运行时间', 'Uptime'), durationLabel(current?.uptimeSeconds)));
  }
  if (selectedPort.currentRole !== "UNASSIGNED") {
    facts.push(fact(selectedPort.currentRole === "LAN" ? t('共享内网接口', 'Shared LAN interface') : t('外网接口', 'WAN interface'), addresses?.interfaceName ?? current?.interfaceName));
  }
  if (addresses?.deviceName) facts.push(fact(t('三层设备', 'Layer 3 device'), addresses.deviceName));
  return [...facts, ...portAddresses(selectedPort.currentRole, metric, current?.ipv4Address),
    ...portCounters(metric), fact(t('硬件标识', 'Hardware ID'), selectedPort.hardwareId)];
});
let timer: number | undefined;
let closed = false;
function observeLines(value: UplinkRuntimeSnapshot) {
  if (topology.value !== "stale") topology.value = checkTopology(draft.value, ports.value, value);
  uplinks.value = value;
  runtimeError.value = "";
}
const runtimePoll = createVisiblePoller({
  intervalMs: 5000,
  enabled: () => !closed && props.visible !== false && !document.hidden && !busy.value && !pending.value && !loading.value && !reconnecting.value,
  read: () => networkGateway.readUplinks(),
  accept: observeLines,
  failed: () => { if (topology.value !== "stale") topology.value = "unavailable"; },
});
function initHome(settings: HomeNetworkSettings) {
  address.value = settings.routerAddress; prefix.value = String(settings.prefixLength);
  dhcp.value = settings.addressAssignment.mode;
  rangeStart.value = settings.addressAssignment.mode === "automatic" ? settings.addressAssignment.start : "";
  rangeEnd.value = settings.addressAssignment.mode === "automatic" ? settings.addressAssignment.end : "";
  lease.value = settings.addressAssignment.mode === "automatic" ? String(settings.addressAssignment.leaseHours) : "24";
  dns.value = settings.dns.mode; dnsServers.value = settings.dns.mode === "custom" ? settings.dns.servers.join(", ") : "";
  ipv6.value = settings.ipv6;
  // Compare saved and edited settings in the form's field order, independent of API JSON key order.
  home.value = addressSettings.value;
}
function discard() {
  if (topologyChanged.value && topology.value === "ready") {
    roles.value = Object.fromEntries(ports.value.map(item => [item.hardwareId, item.currentRole]));
    draft.value = createUplinkDraft(ports.value, uplinks.value);
  }
  if (home.value) initHome(home.value);
  error.value = "";
}
function setRole(value: string) {
  if (!selected.value || !(value === "WAN" || value === "LAN" || value === "UNASSIGNED")) return;
  roles.value = { ...roles.value, [selected.value]:value };
}
function setKind(value: string) {
  if (value === "dhcp" || value === "pppoe" || value === "staticIpv4") editor.value.kind = value;
}
const portSummaries = computed(() => ports.value.map(item =>
  portOverview(item, props.snapshot?.ports, uplinks.value?.uplinks)));
const settingsHeading = ref<HTMLElement>();
async function openPort(id: string) {
  selected.value = id;
  await nextTick();
  const heading = settingsHeading.value;
  if (!heading || selected.value !== id) return;
  heading.focus({ preventScroll: true });
  const rect = heading.getBoundingClientRect();
  if (rect.top < 120 || rect.bottom + 120 > window.innerHeight) heading.scrollIntoView({ block: "center" });
}
async function reconnect() {
  const id = activeLine.value?.stableHardwareId;
  if (!id || locked.value || topology.value !== "ready" || !activeLine.value?.canReconnect) return;
  reconnecting.value = true; runtimeError.value = "";
  try { observeLines(await networkGateway.reconnectUplink(id)); }
  catch { runtimeError.value = t('当前线路暂时无法重新连接，请稍后再试。', 'Unable to reconnect. Try again later.'); }
  finally { reconnecting.value = false; }
}
function startProbe(speedTest: boolean) {
  if (lineLocked.value || probeReason.value || !canTest.value) return;
  void probe.start(selected.value, speedTest);
}
function addVerifiedSession() {
  if (!lineLocked.value && canAdd.value && probe.permitId) addSession(editor.value, probe.permitId);
}
const review = ref<HTMLElement>();
const movesLan = computed(() => plan.value.rolesChanged.some(item => item.currentRole === "LAN"));
const summary = computed(() => {
  if (houseChanged.value) return [address.value === home.value?.routerAddress ? t('家庭网络设置已修改', 'Home network settings changed') : t('路由器地址 ', 'Router address ') + home.value?.routerAddress + " → " + address.value];
  const { rolesChanged, rows, removed, policy } = plan.value;
  const updates = rolesChanged.map(item => portName(item.label) + " · " + roleLabel[item.currentRole] + " → " + roleLabel[roles.value[item.hardwareId]!]);
  for (const { changed, line, name, connection } of rows) {
    if (changed) updates.push(name + " · " + (connection?.type === "reusePppoe" ? t("沿用主线账号", "Use primary login") : connectionLabels.value[line.kind]));
  }
  for (const id of removed.filter(id => sessionNumber(id) > 1)) {
    const source = ports.value.find(item => item.hardwareId === physicalPortId(id))!;
    updates.push(portName(source.label) + t(" · 移除拨号 ", " · Remove session ") + sessionNumber(id));
  }
  const name = (id: string) => rows.find(row => row.id === id)!.name;
  if (policy?.mode === "failover") updates.push(t("主备切换 · ", "Failover · ") + policy.orderedStableHardwareIds.map(name).join(" → "));
  if (policy?.mode === "loadBalance") updates.push(t("负载均衡 · ", "Load balancing · ") + policy.uplinks.map(item => name(item.stableHardwareId) + " × " + item.weight).join(" / "));
  if (!policy && draft.value.originalIds.length > 1) updates.push(t("恢复单线路", "Return to one connection"));
  return updates;
});
async function load(linesOnly = false) {
  if (loading.value) return;
  loading.value = true;
  const [portsResult,homeResult,linksResult,accessResult] = await Promise.allSettled([
    networkGateway.readInventory(), linesOnly ? null : networkGateway.readHomeNetwork(),
    networkGateway.readUplinks(), linesOnly ? null : networkGateway.readNetworkAccess(),
  ]);
  loading.value = false;
  if (closed) return;
  if (homeResult.status === "fulfilled" && homeResult.value) initHome(homeResult.value.settings);
  if (accessResult.status === "fulfilled" && accessResult.value) access.value = accessResult.value;
  const devices = portsResult.status === "fulfilled" ? portsResult.value : undefined;
  const reading = linksResult.status === "fulfilled" ? linksResult.value : undefined;
  const next = createUplinkDraft(devices?.ports ?? [], reading);
  if (linesOnly && !next.originalTopology) {
    if (topology.value !== "stale") topology.value = "unavailable";
    error.value = t("重新读取失败，已保留原来的设置草稿。", "Refresh failed. Your edits have been kept.");
    return;
  }
  if (linesOnly) error.value = "";
  inventory.value = devices;
  uplinks.value = reading;
  roles.value = Object.fromEntries(ports.value.map(item => [item.hardwareId,item.currentRole]));
  draft.value = next;
  topology.value = next.originalTopology ? "ready" : "unavailable";
  selected.value = (ports.value.find(item => item.hardwareId === selected.value) ?? ports.value.find(item => item.currentRole === "WAN") ?? ports.value[0])?.hardwareId ?? "";
}
function followChange() {
  if (!closed && pending.value) timer = window.setTimeout(() => void readChange(), 1000);
}
async function readChange() {
  try {
    const previous = change.value?.change;
    const latest = await networkGateway.readChange();
    if (closed) return;
    change.value = latest;
    if (latest.change?.state === "stabilizing" && latest.change.secondsRemaining === 0 && props.writable) {
      change.value = await networkGateway.complete(latest.change.transactionId);
    }
    if (closed) return;
    if (change.value.change?.state === "saved" && previous?.state !== "saved") { error.value = ""; await load(); message.value = t('更改已应用并保存', 'Changes applied and saved'); }
    if (change.value.change?.state === "reverted" && previous?.state !== "reverted") { await load(); message.value = t('网络未通过验证，系统已恢复原设置。', 'Network check failed. Previous settings restored.'); }
  } catch { if (!closed && pending.value) error.value = t('管理连接暂时中断。若修改了路由器地址，请使用新地址重新连接；设置不会因页面失联自动撤回。', 'Connection lost. If you changed the router address, reconnect at the new address. These changes will not revert automatically.'); }
  finally { followChange(); }
}
async function apply() {
  if (!dirty.value || !valid.value || locked.value) return;
  if (!reviewed.value) {
    reviewed.value = true;
    await nextTick();
    review.value?.focus({ preventScroll: true });
    review.value?.scrollIntoView({ block: "nearest" });
    return;
  }
  reviewed.value = false; busy.value = true; error.value = ""; message.value = "";
  const changingSessions = topologyChanged.value && protectedLine.value;
  try {
    if (houseChanged.value) change.value = await networkGateway.applyHomeNetwork(addressSettings.value);
    else {
      const submitted = plan.value;
      // Topology deliberately ignores address changes. A second login must also
      // match the primary address and online state at final confirmation.
      topology.value = await recheckTopology(networkGateway, draft.value, submitted.addition ? observeLines : undefined);
      if (closed || !props.writable || submitted !== plan.value || loading.value || pending.value || probe.locked) return;
      if (topology.value !== "ready") {
        busy.value = false;
        await nextTick();
        reloadButton.value?.focus();
        return;
      }
      if (submitted.addition) {
        const current = await uplinkProbeGateway.readProbe();
        if (closed || !props.writable || submitted !== plan.value || probe.locked || topology.value !== "ready") return;
        if (expired.value || submitted.addition.probeId !== current.id
          || !permitMatches(current, uplinks.value, physicalPortId(submitted.addition.id))) {
          probe.clearPermit();
          return;
        }
        probe.invalidate();
        probe.clearPermit();
      }
      change.value = await applyUplinkPlan(networkGateway, submitted);
      clearCredentials(draft.value);
    }
    if (change.value.change?.state === "saved") { await load(); message.value = t('更改已应用并保存', 'Changes applied and saved'); }
    followChange();
  } catch (reason) {
    if (changingSessions) {
      probe.clearPermit();
      await load(true);
      error.value = dialApplyError(reason);
      await nextTick();
      sessionAlert.value?.focus();
    } else {
      error.value = t('网络设置未能应用，请核对参数和连接后重试。', 'Could not apply network settings. Check the values and connection, then retry.');
    }
  }
  finally { busy.value = false; }
}
watch([roles,address,dhcp,prefix,rangeStart,rangeEnd,lease,dns,dnsServers,ipv6,draft], () => { reviewed.value = false; if (!pending.value) message.value = ""; }, {deep:true,flush:"sync"});
watch(topology, state => { if (state !== "ready" && topologyChanged.value) reviewed.value = false; });
watch(expired, stale => { if (stale) reviewed.value = false; });
watch([busy, pending, loading, reconnecting, () => props.visible], () => runtimePoll.invalidate(), { flush: "sync" });
watch(() => props.visible, visible => {
  probe.invalidate();
  if (visible) { void runtimePoll.refresh(); void probe.refresh(); }
});
watch(() => probe.active, active => { if (!active) void runtimePoll.refresh(); });
onMounted(async () => {
  await load();
  if (!closed) await readChange();
  busy.value = false;
  if (!closed) { runtimePoll.start(); probe.mount(); }
});
onBeforeUnmount(() => { closed = true; probe.dispose(); runtimePoll.stop(); clearCredentials(draft.value); if (timer !== undefined) window.clearTimeout(timer); });
</script>

<template>
  <section class="network-page" aria-labelledby="network-title">
    <PageHeading class="page-heading"><div><h1 id="network-title">{{ t('网络', 'Network') }}</h1><p>{{ t('管理物理端口、外网线路与家庭网络。', 'Manage ports, internet connections and your home network.') }}</p></div></PageHeading>
    <p v-if="error" ref="sessionAlert" tabindex="-1" class="page-message" role="alert">{{ error }}</p>
    <p v-if="runtimeError" class="page-message" role="status">{{ runtimeError }}</p>
    <div class="page-grid">
      <OsGlass class="card wide port-strip">
        <div class="card-head"><div><h2>{{ t('端口与线路', 'Ports and connections') }}</h2><p>{{ t('连接状态实时更新；端口用途由你分配。', 'Live link status and port assignments.') }}</p></div><span class="badge">{{ ports.length }} {{ t('个物理端口', 'physical ports') }}</span></div>
        <div class="port-grid">
          <article v-for="{ hardware: item, link, speed, facts, counters } in portSummaries"
            :key="item.hardwareId" class="port" :data-selected="selected === item.hardwareId">
            <OsGlass v-if="selected === item.hardwareId" as="span" aria-hidden="true"
              class="port-selection range-rail range-rail--remaining" v-bind="remainingRail" />
            <div class="port-heading">
              <EthernetPortIcon />
              <div>
                <h3>{{ portName(item.label) }}</h3>
                <small>{{ roleLabel[item.currentRole] }} · {{ item.kernelName }}</small>
              </div>
              <button class="text-action" type="button" :aria-label="t('查看和设置 ', 'Configure ') + portName(item.label)"
                :aria-pressed="selected === item.hardwareId" aria-controls="port-settings"
                @click="openPort(item.hardwareId)">
                {{ t('查看和设置 ›', 'Configure ›') }}
              </button>
            </div>
            <small v-if="roles[item.hardwareId] && roles[item.hardwareId] !== item.currentRole" class="port-pending">
              {{ t('待应用', 'Pending') }} · {{ roleLabel[roles[item.hardwareId]!] }}
            </small>
            <p class="port-link"><span class="link-state" :data-link="link">{{ linkLabel[link] }}</span><span v-if="speed"> · {{ speed }}</span></p>
            <dl v-if="facts.length" class="port-facts">
              <div v-for="fact in facts" :key="fact.label">
                <dt>{{ fact.label }}</dt>
                <dd v-for="value in fact.values" :key="value">{{ value }}</dd>
              </div>
            </dl>
            <dl v-if="counters.length" class="port-counters">
              <div v-for="fact in counters" :key="fact.label"><dt>{{ fact.label }}</dt><dd>{{ fact.values[0] }}</dd></div>
            </dl>
          </article>
        </div>
      </OsGlass>
      <div v-if="topology !== 'ready' && !busy" class="wide topology-warning" role="alert">
        <p>{{ topology === 'stale'
          ? t("线路设置已在别处更改。请重新读取后再编辑，避免覆盖已保存的线路。", "The saved connections changed. Refresh before editing to avoid overwriting them.")
          : t("未能完整读取端口和线路设置，已暂停外网编辑。", "Could not read all ports and connections. WAN editing is paused.") }}</p>
        <button ref="reloadButton" class="pill" type="button" :disabled="loading || pending || reconnecting" @click="load(true)">
          {{ loading ? t("读取中…", "Refreshing…") : topologyChanged ? t("放弃线路更改并重新读取", "Discard WAN edits and refresh") : t("重新读取", "Refresh") }}
        </button>
      </div>
      <OsGlass id="port-settings" class="card network-detail">
        <div class="card-head"><div><h2 ref="settingsHeading" tabindex="-1">{{ role === 'WAN' ? lineName : (port ? portName(port.label) : undefined) ?? t('宽带', 'Internet') }}</h2><p>{{ port ? portName(port.label) + (role === 'WAN' ? t(' · 用于访问互联网', ' · Internet access') : t(' · 端口用途', ' · Port assignment')) : t('等待读取端口', 'Loading ports') }}</p></div><span v-if="role === 'WAN'" :class="['badge', line?.state === 'online' ? 'good' : '']">{{ lineStatus }}</span></div>
        <div v-if="port && editor" class="network-detail__form">
          <OsSelect v-if="role === 'WAN'" class="network-connection-field" :label="t('连接方式', 'Connection type')" :model-value="editor.kind" :options="lineOptions" :disabled="lineLocked || protectedLine" @update:model-value="setKind" />
          <OsSelect class="network-advanced" :label="t('端口用途', 'Port assignment')" :model-value="role ?? 'UNASSIGNED'" :options="roleOptions" :disabled="lineLocked || protectedLine" @update:model-value="setRole" />
          <NetworkDialSessions v-if="role === 'WAN' && editor.kind === 'pppoe'" :key="selected" :port="editor" :disabled="lineLocked" :probing="probing" :can-test="canTest" :protected-line="protectedLine">
            <NetworkDialProbe v-if="canTest || probing" :probe="probe" :port-id="selected" :can-add="canAdd"
              :writable="writable" :disabled="lineLocked" :reason="probeReason" @start="startProbe" @add="addVerifiedSession" />
          </NetworkDialSessions>
          <template v-if="role === 'WAN' && editor.kind === 'staticIpv4'">
            <div class="network-static-fields">
              <label class="field">{{ t('地址', 'Address') }}<input v-model="editor.fixed.address" :disabled="lineLocked || protectedLine"></label>
              <label class="field">{{ t('子网掩码', 'Subnet mask') }}<input v-model="editor.fixed.netmask" :disabled="lineLocked || protectedLine"></label>
              <label class="field">{{ t('网关', 'Gateway') }}<input v-model="editor.fixed.gateway" :disabled="lineLocked || protectedLine"></label>
              <label class="field">DNS<input v-model="editor.fixed.dnsServers" :disabled="lineLocked || protectedLine"></label>
            </div>
          </template>
        </div>
        <p v-if="role === 'WAN' && editor.kind === 'staticIpv4' && editor.saved?.connection === 'staticIpv4'" class="field-note">{{ t('全部留空保留原设置。修改地址时请填写所有字段。', 'Leave all fields blank to keep the saved settings. Fill in every field to change them.') }}</p>
        <p v-else-if="role === 'WAN' && editor.kind !== 'pppoe'" class="field-note">{{ t('线路中断时自动尝试恢复连接。', 'Automatically reconnect if the link drops.') }}</p>
      </OsGlass>
      <OsGlass class="card network-detail">
        <h2>{{ t('家庭网络', 'Home network') }}</h2>
        <div v-if="home" class="form-stack">
          <label class="field">{{ t('路由器地址', 'Router address') }}<input v-model="address" inputmode="decimal" :disabled="houseLocked"></label>
          <OsSelect :label="t('自动分配地址', 'DHCP server')" :model-value="dhcp" :options="homeOptions.dhcp" :disabled="houseLocked" @update:model-value="dhcp = $event" />
          <button type="button" class="text-action network-more" :aria-controls="showHomeOptions ? 'home-options' : undefined"
            :aria-expanded="showHomeOptions" @click="showHomeOptions = !showHomeOptions">
            {{ showHomeOptions ? t('收起地址范围、DNS 与 IPv6', 'Hide address range, DNS and IPv6') : t('地址范围、DNS 与 IPv6 ›', 'Address range, DNS and IPv6 ›') }}
          </button>
        </div>
        <p v-else>{{ t('家庭网络设置暂不可用。', 'Home network settings are unavailable.') }}</p>
      </OsGlass>
      <OsGlass v-if="home && showHomeOptions" id="home-options" class="card wide network-options" aria-labelledby="home-options-title">
        <h2 id="home-options-title">{{ t('地址范围、DNS 与 IPv6', 'Address range, DNS and IPv6') }}</h2>
        <div class="network-options-grid">
          <OsSelect :label="t('网络大小', 'Network size')" :model-value="prefix" :options="homeOptions.prefix" :disabled="houseLocked" @update:model-value="prefix = $event" />
          <template v-if="dhcp === 'automatic'">
            <label class="field">{{ t('起始地址', 'Start address') }}<input v-model="rangeStart" :disabled="houseLocked"></label>
            <label class="field">{{ t('结束地址', 'End address') }}<input v-model="rangeEnd" :disabled="houseLocked"></label>
            <OsSelect :label="t('保留时间', 'Lease time')" :model-value="lease" :options="homeOptions.lease" :disabled="houseLocked" @update:model-value="lease = $event" />
          </template>
          <OsSelect label="DNS" :model-value="dns" :options="homeOptions.dns" :disabled="houseLocked" @update:model-value="dns = $event" />
          <label v-if="dns === 'custom'" class="field">{{ t('DNS 地址', 'DNS servers') }}<input v-model="dnsServers" :disabled="houseLocked"></label>
          <OsSelect label="IPv6" :model-value="ipv6" :options="homeOptions.ipv6" :disabled="houseLocked" @update:model-value="ipv6 = $event" />
        </div>
      </OsGlass>
      <p v-if="plan.savedSessions && !plan.removed.length" class="wide field-note">
        {{ t("要调整主线或线路策略，请在相应端口展开「单线多拨」，移除所有副拨后应用更改。", "To change the primary or its policy, open Additional PPPoE sessions on each affected port, remove the extra sessions, then apply.") }}
      </p>
      <NetworkUplinkPolicy v-if="plan.multi && draft.originalTopology" :draft="draft" :plan="plan" :runtime="uplinks" :disabled="lineLocked || plan.savedSessions" />
      <OsGlass class="card wide network-feedback" aria-live="polite">
        <template v-if="pending"><strong>{{ t('正在保存网络设置', 'Saving network settings') }}</strong><span>{{ t('保存后立即生效。设置有误时，请重新连接并手动修改。', 'Changes take effect immediately. Reconnect to correct any errors.') }}</span></template>
        <template v-else-if="message"><strong>{{ message }}</strong></template>
        <template v-else><strong>{{ t('当前连接状态', 'Current connection') }}</strong><span>{{ statusPort ? portName(statusPort.label) + ' · ' + activeLineStatus : t('等待读取端口信息', 'Loading port details') }}</span></template>
      </OsGlass>
      <OsGlass class="card wide network-port-status">
        <div class="card-head"><div><h2>{{ t('连接详情', 'Connection details') }}</h2><p>{{ statusPort ? portName(statusPort.label) + ' · ' + roleLabel[statusPort.currentRole] : t('等待读取端口信息', 'Loading port details') }}</p></div><div class="network-port-status__actions"><span :class="['badge', activeLineStatus === linkLabel.up ? 'good' : '']">{{ activeLineStatus }}</span><button v-if="activeLine?.canReconnect" class="pill" type="button" :disabled="locked || topology !== 'ready'" @click="reconnect">{{ reconnecting ? t('连接中…', 'Connecting…') : t('重新连接', 'Reconnect') }}</button></div></div>
        <dl v-if="statusPort" class="network-port-details"><div v-for="detail in portDetails" :key="detail.label"><dt>{{ detail.label }}</dt><dd v-for="value in detail.values" :key="value">{{ value }}</dd></div></dl>
        <p v-else class="network-port-status__empty">{{ t('物理端口信息暂不可用。', 'Port information is unavailable.') }}</p>
      </OsGlass>
      <OsGlass v-if="configuredAccess.length" class="card wide network-services">
        <h2>{{ t('已配置的网络服务', 'Configured network services') }}</h2>
        <div v-for="item in configuredAccess" :key="item.id" class="service-line">
          <span>{{ item.kind }} · {{ item.label }}</span><strong>{{ item.value }}</strong>
        </div>
      </OsGlass>
    </div>
    <div v-if="reviewed" ref="review" class="network-review" tabindex="-1">
      <strong>{{ t('确认以下更改', 'Review changes') }}</strong>
      <p v-for="text in summary" :key="text">{{ text }}</p>
      <p v-if="plan.addition" class="port-pending">{{ t("运营商仍可能断开主线。第二路连接失败时，路由器会尝试恢复原设置。", "Your provider may still disconnect the primary. If the second session fails, the router will try to restore the previous settings.") }}</p>
      <p v-else-if="movesLan" class="port-pending">{{ t('改动的内网端口将立即断开，设置不会自动撤销。请先改用保留的内网端口管理路由器。', 'Reassigned LAN ports disconnect immediately. Changes do not revert automatically. Connect to a remaining LAN port first.') }}</p>
      <p v-else-if="topologyChanged">{{ t('设置立即生效，网络可能短暂中断。', 'Settings take effect immediately. Connections may briefly drop.') }}</p>
      <p v-if="houseChanged && address !== home?.routerAddress">{{ t('应用后请使用', 'After applying, reconnect at') }} {{ address }} {{ t('重新连接。', '.') }}</p>
    </div>
    <div class="network-action">
      <span v-if="topologyChanged && topology !== 'ready'">{{ t("请重新读取线路设置后再应用。", "Refresh the WAN settings before applying.") }}</span>
      <span v-else-if="busy && plan.addition" role="status">{{ t("正在验证第二路并检查主线，请稍候。", "Checking both sessions. Please wait.") }}</span>
      <span v-else-if="dirty && !reviewed" role="status">{{ valid ? t('有 ', 'You have ') + summary.length + t(' 项待应用的更改', ' pending changes') : lineIssue || t('请检查设置中的必填项。', 'Check the required fields.') }}</span>
      <span v-else-if="!dirty && change?.change?.state === 'saved'">{{ t('所有更改已保存', 'All changes saved') }}</span>
      <div class="network-buttons">
        <button v-if="dirty && !pending && (houseChanged || topology === 'ready')" class="text-action" type="button" :disabled="locked" @click="reviewed ? reviewed = false : discard()">
          {{ reviewed ? t('返回修改', 'Back to editing') : t('放弃更改', 'Discard changes') }}
        </button>
        <ActionButton class="primary" :action="apply" :disabled="locked || !dirty || !valid">{{ pending ? t('验证连接中', 'Checking connection') : reviewed ? t('应用更改', 'Apply changes') : change?.change?.state === 'saved' && !dirty ? t('已应用', 'Applied') : t('检查并应用', 'Review changes') }}</ActionButton>
      </div>
    </div>
  </section>
</template>

<style scoped>
.topology-warning { display: flex; flex-wrap: wrap; gap: 12px; align-items: center; justify-content: space-between; }
.network-more { justify-self: start; text-align: start; min-height: 32px; }
.network-review { display: grid; gap: 8px; margin-top: 24px; overflow-wrap: anywhere; }
.network-action, .network-buttons { display: flex; align-items: center; flex-wrap: wrap; gap: 12px; }
.network-action { padding-block: 12px; }
.network-buttons { margin-inline-start: auto; }
.network-options-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 16px 20px; margin-top: 20px; }
@media (width > 720px) {
  .network-advanced { grid-row: 1; }
  .network-advanced:only-child { grid-column: 1 / -1; }
}
@media (max-width: 950px) {
  .network-options-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
@media (max-width: 720px) {
  .network-options-grid { grid-template-columns: minmax(0, 1fr); }
  .network-detail { min-height: 0; }
}
.port-strip { container-type: inline-size; }
.port-grid { gap: 16px; margin-top: 16px; grid-template-columns: repeat(4, minmax(0, 1fr)); }
.port { position: relative; container-type: inline-size; display: flex; flex-direction: column; min-width: 0; padding: 16px; gap: 12px; border: 1px solid var(--os-divider); border-radius: 16px; }
.port[data-selected=true] { border-color: var(--os-text); }
.port-selection { display: none; }
@media (forced-colors: none) {
  @supports (mask-composite: exclude) {
    .port[data-selected=true] { border-color: color-mix(in srgb,var(--os-text) 40%,transparent); }
    .port-selection {
      position: absolute; inset: 0; display: block; padding: 3px;
      border-radius: inherit; pointer-events: none;
      mask: linear-gradient(black 0 0) content-box, linear-gradient(black 0 0);
      mask-composite: exclude;
    }
  }
}
@media (forced-colors: active) {
  .port[data-selected=true] { outline: 2px solid Highlight; outline-offset: -2px; }
}
.port-heading { gap: 8px; flex-wrap: wrap; }
.port-heading small { font-size: 12px; }
.port-heading button { --focus-gap: 1px; margin-inline: auto -8px; min-height: 40px; padding: 4px 8px; border-radius: 24px; }
.port-heading button[aria-pressed=true] { color: var(--os-text); }
.port-pending { color: var(--warn); }
.port-link { color: var(--os-muted); font-size: 12px; }
.port-facts, .port-counters { display: grid; gap: 8px; }
.port-counters { margin-top: auto; grid-template-columns: repeat(2, minmax(0, 1fr)); border-top: 1px solid var(--os-divider); padding-top: 12px; }
.port dt { font-size: 12px; color: var(--os-muted); }
.port dd { font-size: 13px; overflow-wrap: anywhere; user-select: text; font-variant-numeric: tabular-nums; }
@container (min-width: 400px) {
  .port-facts > div { display: grid; grid-template-columns: 34% minmax(0, 1fr); column-gap: 8px; align-items: baseline; }
  .port-facts dd { grid-column: 2; }
}
@container (max-width: 991px) {
  .port-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
@container (max-width: 487px) {
  .port-grid { grid-template-columns: minmax(0, 1fr); }
}
</style>
