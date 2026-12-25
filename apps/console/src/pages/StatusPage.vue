<script setup lang="ts">
import { computed, onActivated, onBeforeUnmount, onDeactivated, onMounted, ref, watch } from "vue";
import type { SystemSnapshot, SystemStatusSnapshot } from "@elysium/os-contracts";
import PageHeading from "../components/PageHeading.vue";
import OsGlass from "../components/OsGlass.vue";
import OsSelect from "../components/OsSelect.vue";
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
  snapshot?: SystemSnapshot; status?: SystemStatusSnapshot; samples: TrendSample[]; error: string; visible?: boolean;
}>();
const emit = defineEmits<{ refresh: [] }>();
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
  for (const poll of polls) poll.stop();
  document.removeEventListener("visibilitychange", visibilityChanged);
});

const allServices = ref(false);
const resources = computed(() => props.snapshot?.resources);
const checks = computed(() => checkRows(props.status, props.snapshot));
const warnings = computed(() => checks.value.filter(row => row.condition === "attention").length);
const missing = computed(() => checks.value.filter(row => ["unavailable", "unknown"].includes(row.condition)).length);
const serviceList = computed(() => serviceRows(props.status, world.value, chat.value));
const conditionLabel = computed(() => ({
  healthy: t("正常", "Normal"), attention: t("需留意", "Attention"),
  unknown: t("未知", "Unknown"), unavailable: t("不可用", "Unavailable"),
}));
const tempLabel = computed(() => cpuTemperatureLabel(resources.value?.cpuTemperatureSource));

const filter = ref("all");
const limit = ref(10);
const events = computed(() => props.status?.events ?? []);
const filters = computed(() => [
  { value: "all", label: t("全部记录", "All entries") },
  { value: "alerts", label: t("仅警告与错误", "Warnings and errors") },
  ...Array.from(new Set(events.value.map(row => row.category)), value => ({ value, label: eventCategory(value) })),
]);
watch(filters, items => { if (!items.some(item => item.value === filter.value)) filter.value = "all"; });
watch(filter, () => { limit.value = 10; });
const filtered = computed(() => events.value.filter(row =>
  filter.value === "all" || (filter.value === "alerts" ? row.severity !== "info" : row.category === filter.value)));
const severity = computed(() => ({ danger: t("错误", "Error"), warning: t("警告", "Warning"), info: t("信息", "Info") }));

function exportDiagnostics() {
  if (!props.status) return;
  const link = document.createElement("a");
  const data = { ...props.status, applicationReadings: { world: world.value, chat: chat.value } };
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
        {{ t("上次检查", "Last checked") }} {{ formatDateTime(status.observedAtEpochSeconds * 1000) }}
      </p>
      <p v-else-if="!error" role="status">{{ t("正在读取系统状态…", "Reading system status…") }}</p>
    </div>
    <div class="status-actions">
      <button class="text-action" type="button" :disabled="refreshing" @click="refresh">
        {{ refreshing ? t("检查中…", "Checking…") : t("重新检查", "Check again") }}
      </button>
      <button class="pill" type="button" :disabled="!status" @click="exportDiagnostics">{{ t("导出诊断", "Export diagnostics") }}</button>
    </div>
  </PageHeading>
  <p v-if="error" class="page-message" role="status">{{ t("部分读数未能更新，请重新检查。", "Some readings could not be updated. Check again.") }}</p>
  <div class="page-grid status-layout">
    <OsGlass class="card wide status-check">
      <div class="card-head">
        <h2>{{ t("系统检查", "System checks") }}</h2>
        <span v-if="status" class="badge" :class="{ warn: warnings, good: !warnings && !missing && !error }">
          <template v-if="warnings">{{ t(warnings + " 项需留意", warnings + " need attention") }}</template>
          <template v-else-if="missing || error">{{ t("部分读数不可用", "Partial readings") }}</template>
          <template v-else>{{ t("已检查 " + checks.length + " 项", checks.length + " checks completed") }}</template>
        </span>
      </div>
      <dl v-if="checks.length" class="status-readings">
        <div v-for="row in checks" :key="row.id">
          <dt>{{ row.label }}</dt>
          <dd><strong>{{ row.value }}</strong><small :data-condition="row.condition">{{ conditionLabel[row.condition] }}</small></dd>
        </div>
      </dl>
      <p v-else>{{ error ? t("未能取得检查结果", "Check results unavailable") : t("正在读取检查结果…", "Reading checks…") }}</p>
      <p v-if="snapshot && (snapshot.network.internet === 'unknown' || snapshot.network.dns === 'unknown')" class="status-note">
        {{ t("地址和进程状态来自本机，不能证明网站可访问或域名可解析。", "Local address and process checks do not verify Internet access or DNS resolution.") }}
      </p>
    </OsGlass>
    <OsGlass class="card status-performance">
      <div class="card-head"><h2>{{ t("实时性能", "Performance") }}</h2><small>{{ t("最近 5 分钟", "Last 5 minutes") }}</small></div>
      <div class="three-columns">
        <div><strong>{{ resources?.cpuPercent == null ? '—' : resources.cpuPercent + '%' }}</strong>
          <small>{{ resources?.cpuUsageWindowSeconds === 5 ? t("CPU · 5 秒平均", "CPU · 5 s average") : t("CPU 使用率", "CPU usage") }}</small>
        </div>
        <div><strong>{{ resources?.memoryTotalBytes ? Math.round(resources.memoryUsedBytes * 100 / resources.memoryTotalBytes) + '%' : '—' }}</strong><small>{{ t("内存", "Memory") }}</small></div>
        <div><strong>{{ resources?.cpuTemperatureCelsius == null ? '—' : resources.cpuTemperatureCelsius + '°C' }}</strong><small>{{ tempLabel }}</small></div>
      </div>
      <TrendPlot :samples="samples" kind="cpu" />
    </OsGlass>
    <OsGlass class="card status-services">
      <div class="card-head">
        <h2>{{ t("服务状态", "Services") }}</h2>
        <button v-if="serviceList.some(row => !row.primary)" type="button" class="text-action" :aria-expanded="allServices" @click="allServices = !allServices">
          {{ allServices ? t("收起", "Show less") : t("查看全部", "Show all") }}
        </button>
      </div>
      <div v-for="row in serviceList.filter(item => allServices || item.primary)" :key="row.id" class="service-line">
        <span>{{ row.label }}<small v-if="row.detail">{{ row.detail }}</small></span>
        <span :data-running="row.state === 'running'">{{ stateLabel(row.state) }}</span>
      </div>
    </OsGlass>
    <OsGlass class="card wide status-events">
      <div class="card-head">
        <div>
          <h2>{{ t("事件与诊断", "Events and diagnostics") }}</h2>
          <p v-if="status?.eventsAvailable === undefined && status">{{ t("此版本仅提供分类汇总，未记录单次动作与时间。", "This version reports grouped counts without individual actions or times.") }}</p>
          <p v-else-if="status">{{ t("从新到旧，最多 200 条。仅显示系统日志和本次管理服务启动后的部分操作。", "Newest first, up to 200 entries from system logs and selected actions since the management service started.") }}</p>
        </div>
        <OsSelect v-if="events.length" v-model="filter" class="status-filter" :label="t('筛选事件', 'Filter events')" :options="filters" />
      </div>
      <p v-if="status?.eventsAvailable === false" class="status-note">{{ t("系统日志暂时无法读取。", "System log unavailable.") }}</p>
      <ol v-if="filtered.length" class="status-timeline">
        <li v-for="row in filtered.slice(0,limit)" :key="row.id">
          <time v-if="row.recordedAt" :datetime="row.recordedAt">{{ formatDateTime(row.recordedAt) }}</time>
          <span v-else class="status-time">{{ t("时间未知", "Time unavailable") }}</span>
          <span class="status-origin">{{ eventCategory(row.category) }}<small v-if="row.titleEn && row.detail && row.detail !== eventCategory(row.category)">{{ row.detail }}</small></span>
          <strong>{{ eventTitle(row) }}<template v-if="row.occurrences > 1"> · {{ t(row.occurrences + " 次", row.occurrences + " occurrences") }}</template></strong>
          <span class="badge" :class="{ warn: row.severity !== 'info' }">{{ severity[row.severity] }}</span>
        </li>
      </ol>
      <p v-else-if="filter !== 'all'">{{ t("没有符合条件的事件。", "No matching events.") }}</p>
      <p v-else-if="status && status.eventsAvailable !== false">{{ t("当前未收到事件记录。", "No events reported.") }}</p>
      <p v-else-if="!status">{{ error ? t("事件列表不可用。", "Events unavailable.") : t("正在读取事件…", "Reading events…") }}</p>
      <div v-if="filtered.length > 10" class="status-more">
        <span>{{ Math.min(filtered.length,limit) }} / {{ filtered.length }}</span>
        <button v-if="limit < filtered.length" class="text-action" type="button" @click="limit += 20">{{ t("查看更多", "Show more") }}</button>
        <button v-else class="text-action" type="button" @click="limit = 10">{{ t("收起", "Show less") }}</button>
      </div>
    </OsGlass>
  </div>
</template>

<style scoped>
.status-heading, .status-layout .card-head { flex-wrap: wrap; }
.status-heading { padding-bottom: 20px; }
.status-actions, .status-more { display: flex; align-items: center; gap: 18px; flex-wrap: wrap; }
.status-actions .text-action, .status-more .text-action { min-height: 40px; }
.status-readings { display: grid; gap: 22px 28px; grid-template-columns: repeat(auto-fit, minmax(min(100%, 156px), 1fr)); margin: 22px 0 0; }
.status-readings dd { display: flex; align-items: baseline; margin: 6px 0 0; flex-wrap: wrap; gap: 4px 10px; }
.status-readings dt, .status-note, .status-more, .status-time, .status-timeline time { color: var(--os-muted); font-size: 13px; }
.status-readings small[data-condition="attention"] { color: var(--warn); }
.status-note { margin-top: 16px; }
.status-layout .status-performance .three-columns strong { font-size: clamp(18px, 2.2vw, 28px); font-variant-numeric: tabular-nums; }
.service-line { padding-block: 8px; overflow-wrap: anywhere; }
.service-line small, .status-origin small { display: block; margin-top: 3px; }
.status-events .card-head > div:first-child { flex: 1 1 285px; }
.status-filter { flex: 0 1 212px; width: 100%; }
.status-timeline { padding: 0; margin: 0; list-style: none; }
.status-timeline li { display: grid; grid-template-columns: minmax(160px, 1fr) minmax(112px, .7fr) minmax(0, 2.3fr) auto; gap: 16px; align-items: center; padding: 13px 0; border-top: 1px solid var(--os-divider); font-size: 14px; overflow-wrap: anywhere; }
.status-timeline strong { font-weight: 550; }
.status-timeline time, .status-more { font-variant-numeric: tabular-nums; }
.status-more { justify-content: flex-end; padding-top: 12px; }
@media (max-width: 760px) {
  .status-timeline li { grid-template-columns: minmax(0, 1fr) auto; gap: 6px 12px; }
  .status-timeline li > strong { grid-column: 1 / -1; grid-row: 2; }
  .status-timeline time, .status-time { grid-column: 1 / -1; grid-row: 3; }
  .status-origin small { display: inline; margin-inline-start: 8px; }
  .status-filter { flex-basis: 100%; }
  .status-readings { grid-template-columns: repeat(2,minmax(0,1fr)); gap: 18px 12px; }
  .status-readings dd { display: grid; }
  .status-actions { justify-content: space-between; width: 100%; }
}
</style>
