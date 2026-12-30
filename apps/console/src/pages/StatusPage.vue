<script setup lang="ts">
import { computed, nextTick, onActivated, onBeforeUnmount, onDeactivated, onMounted, ref, watch } from "vue";
import type { AuthSession, SystemSnapshot, SystemStatusSnapshot } from "@elysium/os-contracts";
import PageHeading from "../components/PageHeading.vue";
import OsGlass from "../components/OsGlass.vue";
import StatusEvents from "../components/StatusEvents.vue";
import { diagnoseNetwork, diagnosticHint, outcomeText, type NetworkDiagnosis } from "../services/networkDiagnostics";
import { recentWarnings } from "../services/statusEvents";
import { GatewayHttpError } from "../services/authGateway";
import TrendPlot from "../components/TrendPlot.vue";
import type { TrendSample } from "../services/trendHistory";
import { t, formatDateTime } from "../services/locale";
import { cpuTemperatureLabel } from "../services/processorMetrics";
import { createChatGateway } from "../services/chatGateway";
import { worldGateway } from "../services/worldGateway";
import { createVisiblePoller } from "../services/visiblePoller";
import {
  checkRows, eventCategory, eventTitle, readChat, readWorld, serviceRows, stateLabel,
  type ChatReading, type WorldReading,
} from "../services/statusReadings";

const props = defineProps<{
  session?: AuthSession; snapshot?: SystemSnapshot; status?: SystemStatusSnapshot; samples: TrendSample[]; error: string; visible?: boolean;
}>();
const emit = defineEmits<{ refresh: []; "session-expired": [] }>();
const world = ref<WorldReading>(), chat = ref<ChatReading>();
const refreshing = ref(false);
let active = false;
const enabled = () => active && props.visible !== false && !document.hidden;
const chatGateway = createChatGateway({ csrfTokenProvider: () => null });
const polls = [
  createVisiblePoller({
    intervalMs: 20_000, enabled, read: async () => readWorld(await worldGateway.status()),
    accept: value => { world.value = value; }, failed: () => { world.value = undefined; },
  }),
  createVisiblePoller({
    intervalMs: 20_000, enabled, read: async () => readChat(await chatGateway.readState()),
    accept: value => { chat.value = value; }, failed: () => { chat.value = undefined; },
  }),
];
async function refresh() {
  if (!enabled() || refreshing.value) return;
  refreshing.value = true;
  emit("refresh");
  try { await Promise.all(polls.map(poll => poll.refresh())); }
  finally { refreshing.value = false; }
}

function visibilityChanged() {
  if (enabled()) {
    for (const poll of polls) void poll.refresh();
  } else {
    cancelTest();
    for (const poll of polls) poll.invalidate();
    world.value = undefined;
    chat.value = undefined;
  }
}
function activate() {
  if (active) return;
  active = true;
  for (const poll of polls) poll.start();
  visibilityChanged();
}
onMounted(() => {
  document.addEventListener("visibilitychange", visibilityChanged);
  activate();
});
onActivated(activate);
watch(() => props.visible, visibilityChanged);
onDeactivated(() => { active = false; visibilityChanged(); });
onBeforeUnmount(() => {
  cancelTest();
  for (const poll of polls) poll.stop();
  document.removeEventListener("visibilitychange", visibilityChanged);
});

const allServices = ref(false);
const serviceListElement = ref<HTMLElement>();
async function toggleServices() {
  allServices.value = !allServices.value;
  await nextTick();
  const list = serviceListElement.value;
  if (!list) return;
  const firstExtra = list.querySelector<HTMLElement>("[data-extra=true]");
  // Reveal the newly added rows even when the scroll bar is hidden by the OS.
  list.scrollTop = firstExtra ? firstExtra.offsetTop - list.offsetTop : 0;
}
const resources = computed(() => props.snapshot?.resources);
const minutes = ref<1 | 5>(5);
const readings = computed(() => checkRows(props.status, props.snapshot));
const checks = computed(() => readings.value.filter(row => row.id !== "internet" && row.id !== "dns"));
const simulated = computed(() => props.status?.source === "mock" || props.snapshot?.source === "mock");
const token = computed(() => props.session?.capabilities.includes("network.read") ? props.session.csrfToken : null);
const canTest = computed(() => !!token.value && props.status?.source === "openwrt" && !simulated.value);
const testing = ref(false);
const diagnosis = ref<NetworkDiagnosis>();
const testError = ref("");
const alerts = computed(() => recentWarnings(props.status));
const timeline = ref<InstanceType<typeof StatusEvents>>();
const alertCount = computed(() => alerts.value.reduce((sum, row) => sum + row.occurrences, 0));
const stale = computed(() => !!diagnosis.value && (!props.status || !!testError.value ||
  Math.abs(props.status.observedAtEpochSeconds - diagnosis.value.observedAtEpochSeconds) > 300));
let request: AbortController | undefined;

function cancelTest() {
  request?.abort();
  request = undefined;
  testing.value = false;
}
watch([token, simulated], () => {
  cancelTest();
  diagnosis.value = undefined;
  testError.value = "";
});

async function runTest() {
  if (!enabled() || testing.value || !canTest.value || !token.value) return;
  const controller = new AbortController();
  request = controller;
  testing.value = true;
  testError.value = "";
  const timer = window.setTimeout(() => controller.abort(), 8500);
  try {
    const result = await diagnoseNetwork(token.value, controller.signal);
    if (request === controller && enabled()) diagnosis.value = result;
  } catch (error) {
    if (request !== controller) return;
    const code = error instanceof GatewayHttpError ? error.status : 0;
    if (code === 401) emit("session-expired");
    testError.value = code === 429 ? t("请稍候再试，两次检测至少间隔 5 秒。", "Allow at least 5 seconds between checks.")
      : code === 403 ? t("当前会话没有网络检测权限。", "Network checks are not permitted in this session.")
      : [404, 405, 503].includes(code) ? t("当前设备暂不支持网络检测。", "Network checks are unavailable on this device.")
      : controller.signal.aborted ? t("等待设备响应超时，请重试。", "The device took too long to respond. Try again.")
      : t("未取得检测结果，请重试。", "Could not get a result. Try again.");
  } finally {
    window.clearTimeout(timer);
    if (request === controller) { request = undefined; testing.value = false; }
  }
}
function networkValue(key: "internet" | "dns") {
  if (testing.value) return t("检测中…", "Testing…");
  if (simulated.value) return readings.value.find(row => row.id === key)?.value ?? t("未检测", "Not tested");
  return outcomeText(diagnosis.value?.[key], key === "dns");
}
const latency = computed(() => simulated.value ? props.snapshot?.network.latencyMs : diagnosis.value?.latencyMs);
async function showAlerts() {
  await nextTick();
  timeline.value?.showRecent();
}
const warnings = computed(() => checks.value.filter(row => row.condition === "attention").length);
const missing = computed(() => checks.value.filter(row => ["unavailable", "unknown"].includes(row.condition)).length);
const serviceList = computed(() => serviceRows(props.status, world.value, chat.value));
const conditionLabel = computed(() => ({
  healthy: t("正常", "Normal"), attention: t("需留意", "Attention"),
  unknown: t("未知", "Unknown"), unavailable: t("不可用", "Unavailable"),
}));
const tempLabel = computed(() => cpuTemperatureLabel(resources.value?.cpuTemperatureSource));

function exportDiagnostics() {
  if (!props.status) return;
  const link = document.createElement("a");
  const data = { ...props.status, networkDiagnostics: diagnosis.value, applicationReadings: { world: world.value, chat: chat.value } };
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
  link.href = url;
  link.download = "elysium-diagnostics.json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
</script>

<template>
  <PageHeading class="status-heading">
    <div>
      <h1>{{ t("状态", "Status") }}</h1>
      <p v-if="status">
        <span v-if="status.source === 'mock'">{{ t("模拟数据", "Simulated data") }} · </span>
        {{ t("本机更新于", "Local readings updated") }} {{ formatDateTime(status.observedAtEpochSeconds * 1000) }}
      </p>
      <p v-else-if="!error" role="status">{{ t("正在读取系统状态…", "Reading system status…") }}</p>
    </div>
    <div class="status-actions">
      <button class="text-action" type="button" :disabled="refreshing" @click="refresh">
        {{ refreshing ? t("检查中…", "Checking…") : t("刷新本机", "Refresh device") }}
      </button>
      <button class="pill" type="button" :disabled="!status" @click="exportDiagnostics">{{ t("导出诊断", "Export diagnostics") }}</button>
    </div>
  </PageHeading>
  <p v-if="error" class="page-message" role="status">{{ t("部分读数未能更新，请重新检查。", "Some readings could not be updated. Check again.") }}</p>
  <div class="page-grid status-layout">
    <OsGlass class="card wide status-check">
      <div class="card-head">
        <div class="status-summary">
          <h2>{{ t("系统检查", "System checks") }}</h2>
          <span v-if="status" class="badge" :class="{ warn: warnings, good: !warnings && !missing && !error }">
            <template v-if="warnings">{{ t("本机 " + warnings + " 项需留意", warnings + " local issues") }}</template>
            <template v-else-if="missing || error">{{ t("部分读数不可用", "Partial readings") }}</template>
            <template v-else>{{ t("本机 " + checks.length + " 项正常", checks.length + " local checks passed") }}</template>
          </span>
        </div>
        <button v-if="alerts.length" type="button" class="text-action status-alert" @click="showAlerts">
          {{ t("近 5 分钟", "Last 5 min") }} · {{ eventCategory(alerts[0].category) }} {{ eventTitle(alerts[0]) }}
          {{ t("（已记录 " + alertCount + " 条告警）", "(" + alertCount + " alerts recorded)") }} ›
        </button>
      </div>
      <dl v-if="checks.length" class="status-readings">
        <div v-for="row in checks" :key="row.id">
          <dt>{{ row.label }}</dt>
          <dd><strong>{{ row.value }}</strong><small :data-condition="row.condition">{{ conditionLabel[row.condition] }}</small></dd>
        </div>
      </dl>
      <p v-else>{{ error ? t("未能取得检查结果", "Check results unavailable") : t("正在读取检查结果…", "Reading checks…") }}</p>
      <div class="diagnostic-strip">
        <dl class="network-readings" aria-live="polite">
          <div v-for="key in (['internet', 'dns'] as const)" :key="key">
            <dt>{{ key === 'internet' ? t('互联网', 'Internet') : t('域名解析', 'DNS lookup') }}</dt>
            <dd :data-state="!stale && !testing && diagnosis?.[key]"><strong>{{ networkValue(key) }}</strong></dd>
          </div>
          <div><dt>{{ t('TCP 连接耗时', 'TCP connect time') }}</dt>
            <dd><strong>{{ testing || latency == null ? '—' : latency + ' ms' }}</strong></dd>
          </div>
        </dl>
        <button v-if="canTest" type="button" class="pill network-test" :disabled="testing" @click="runTest">
          {{ testing ? t('检测中…', 'Testing…') : diagnosis ? t('重新检测网络', 'Retest network') : t('检测网络', 'Test network') }}
        </button>
      </div>
      <p v-if="testError" role="alert" class="test-error">{{ testError }}</p>
      <p class="status-note" role="status">
        <template v-if="simulated">{{ t("模拟读数，未发起网络检测。", "Simulated readings. No test was run.") }}</template>
        <template v-else-if="testing">{{ t("正在从路由器检查 HTTPS 连接和域名解析…", "Checking HTTPS and DNS from the router…") }}</template>
        <template v-else-if="diagnosis">
          {{ stale ? t("上次结果", "Previous result") : t("检测于", "Tested") }}
          {{ formatDateTime(diagnosis.observedAtEpochSeconds * 1000) }} · {{ diagnosis.endpoint ?? "HTTPS" }} · DNS example.com
          {{ stale ? t("请重新检测以确认当前状态。", "Retest to check the current state.") : diagnosticHint(diagnosis) }}
        </template>
        <template v-else-if="canTest">{{ t("路由器将通过 HTTPS 连接阿里 DNS，失败时尝试 Cloudflare，同时用本机 DNS 解析 example.com。", "The router will test HTTPS to AliDNS with Cloudflare as a fallback, and resolve example.com using local DNS.") }}</template>
        <template v-else-if="status">{{ t("当前会话无法检测外网，仅显示本机读数。", "This session can only show local readings.") }}</template>
      </p>
    </OsGlass>
    <OsGlass class="card status-performance">
      <div class="card-head">
        <h2>{{ t("实时性能", "Performance") }}</h2>
        <div class="traffic-period">
          <eu-segmented :aria-label="t('性能图时间范围', 'Performance time range')" :value="String(minutes)"
            @eu-change="minutes = $event.detail.value === '1' ? 1 : 5">
            <button type="button" value="1">{{ t('1 分钟', '1 min') }}</button>
            <button type="button" value="5">{{ t('5 分钟', '5 min') }}</button>
          </eu-segmented>
        </div>
      </div>
      <div class="three-columns">
        <div><strong>{{ resources?.cpuPercent == null ? '—' : resources.cpuPercent + '%' }}</strong>
          <small>{{ resources?.cpuUsageWindowSeconds === 5 ? t("CPU · 5 秒平均", "CPU · 5 s average") : t("CPU 使用率", "CPU usage") }}</small>
        </div>
        <div><strong>{{ resources?.memoryTotalBytes ? Math.round(resources.memoryUsedBytes * 100 / resources.memoryTotalBytes) + '%' : '—' }}</strong><small>{{ t("内存", "Memory") }}</small></div>
        <div><strong>{{ resources?.cpuTemperatureCelsius == null ? '—' : resources.cpuTemperatureCelsius + '°C' }}</strong><small>{{ tempLabel }}</small></div>
      </div>
      <TrendPlot :samples="samples" :minutes="minutes" kind="cpu" />
    </OsGlass>
    <OsGlass class="card status-services">
      <div class="card-head">
        <h2>{{ t("服务状态", "Services") }}</h2>
        <button v-if="serviceList.some(row => !row.primary)" type="button" class="text-action" :aria-expanded="allServices" aria-controls="service-list" @click="toggleServices">
          {{ allServices ? t("收起", "Show less") : t("查看全部 " + serviceList.length + " 项", "Show all " + serviceList.length) }}
        </button>
      </div>
      <div id="service-list" ref="serviceListElement" class="service-list" tabindex="0"
        role="region" :aria-label="t('服务列表', 'Service list')">
        <div v-for="row in serviceList.filter(item => allServices || item.primary)" :key="row.id"
          class="service-line" :data-extra="!row.primary">
          <span>{{ row.label }}<small v-if="row.detail">{{ row.detail }}</small></span>
          <span :data-running="row.state === 'running'">{{ stateLabel(row.state) }}</span>
        </div>
      </div>
    </OsGlass>
    <StatusEvents ref="timeline" :status="status" :error="error" />
  </div>
</template>

<style scoped>
.status-heading, .status-layout { width: 100%; max-width: 1480px; margin-inline: auto; }
.status-heading, .status-layout .card-head { align-items: center; flex-wrap: wrap; }
.status-heading { padding-block: 8px 22px; min-height: 96px; }
.status-actions, .status-summary { display: flex; align-items: center; gap: 14px; flex-wrap: wrap; }
.status-actions .text-action { min-height: 40px; }
.status-layout { align-items: start; }
.status-summary .badge { font-size: 12px; }
.status-alert, .test-error { color: var(--warn); }
.status-check .status-alert { min-height: 32px; text-align: start; }
.status-readings, .network-readings { display: grid; margin: 0; gap: 16px 20px; grid-template-columns: repeat(6, minmax(0, 1fr)); }
.status-readings dd, .network-readings dd { display: flex; align-items: baseline; margin: 5px 0 0; flex-wrap: wrap; gap: 3px 8px; font-variant-numeric: tabular-nums; }
.status-readings dt, .network-readings dt, .status-note { color: var(--os-muted); font-size: 13px; }
.status-readings small[data-condition="attention"], .network-readings dd:is([data-state=failed],[data-state=tlsError],[data-state=timeout]) { color: var(--warn); }
.network-readings dd[data-state=ok] { color: var(--good); }
.diagnostic-strip { display: flex; align-items: center; gap: 16px; margin-top: 20px; padding-top: 18px; border-top: 1px solid var(--os-divider); }
.network-readings { flex: 1; grid-template-columns: repeat(3, minmax(0, 1fr)); }
.diagnostic-strip .pill { min-width: 112px; }
.status-note, .test-error { margin-top: 12px; overflow-wrap: anywhere; }
.status-layout .status-performance .three-columns { gap: 12px; }
.status-layout .status-performance .three-columns strong { font-size: clamp(19px, 2.2vw, 28px); font-variant-numeric: tabular-nums; }
.status-performance .traffic-period { margin: 0; }
.service-line { padding-block: 8px; overflow-wrap: anywhere; }
.service-line small { display: block; margin-top: 3px; }
@media (max-width: 950px) {
  .status-layout { grid-template-columns: minmax(0, 1fr); }
}
@media (min-width: 951px) {
  .status-services { align-self: stretch; display: flex; flex-direction: column; }
  .status-services .card-head { margin-bottom: 6px; }
  .service-list { height: 0; flex: 1 1 0; overflow: auto; padding-inline-end: 6px; }
  .service-line { min-height: 46px; }
}
.status-services .text-action { min-height: 32px; }
@media (max-width: 1250px) {
  .status-readings { grid-template-columns: repeat(3, minmax(0, 1fr)); }
}
@media (max-width: 700px) {
  .status-readings { grid-template-columns: repeat(2,minmax(0,1fr)); gap: 18px 12px; }
  .diagnostic-strip { display: grid; }
  .network-readings { gap: 8px; }
  .network-readings dd { font-size: 13px; }
  .status-heading { padding-bottom: 14px; }

}
</style>
