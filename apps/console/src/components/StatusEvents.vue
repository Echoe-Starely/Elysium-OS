<script setup lang="ts">
import { computed, nextTick, ref, watch } from "vue";
import type { SystemStatusSnapshot } from "@elysium/os-contracts";
import { formatDateTime, t } from "../services/locale";
import { groupEvents, recentWarnings } from "../services/statusEvents";
import { eventCategory, eventTitle } from "../services/statusReadings";
import OsSelect from "./OsSelect.vue";
import OsGlass from "./OsGlass.vue";

const props = defineProps<{ status?: SystemStatusSnapshot; error: string }>();
const heading = ref<HTMLElement>();
const filter = ref("all");
const limit = ref(10);
const coverage = computed(() => props.status?.eventCoverage);
const events = computed(() => props.status?.events ?? []);
const totals = computed(() => {
  const counts = new Map<string, number>();
  for (const row of events.value) counts.set(row.category, (counts.get(row.category) ?? 0) + row.occurrences);
  return counts;
});
const categories = ["system", "network", "services", "management", "world", "chat", "security", "resources", "storage"];
const filters = computed(() => [
  { value: "all", label: t("全部记录", "All entries") },
  { value: "alerts", label: t("仅警告与错误", "Warnings and errors") },
  { value: "recent", label: t("近 5 分钟告警", "Alerts in last 5 min") },
  ...Array.from(new Set([...categories, ...totals.value.keys()]), value => ({
    value, label: eventCategory(value) + " · " + (totals.value.get(value) ?? 0),
  })),
]);
watch(filter, () => { limit.value = 10; });
const filtered = computed(() => filter.value === "recent" ? recentWarnings(props.status)
  : events.value.filter(row => filter.value === "all" ||
    (filter.value === "alerts" ? row.severity !== "info" : row.category === filter.value)));
const groups = computed(() => groupEvents(filtered.value));
const hasWorldTimeout = computed(() => filtered.value.some(row => row.category === "world" && row.title.includes("超时")));
const severity = computed(() => ({ danger: t("错误", "Error"), warning: t("警告", "Warning"), info: t("信息", "Info") }));
const occurrence = (count: number) => t(count + " 次", count + (count === 1 ? " occurrence" : " occurrences"));
async function showRecent() {
  filter.value = "recent";
  await nextTick();
  heading.value?.focus({ preventScroll: true });
  heading.value?.scrollIntoView({ block: "start" });
}
defineExpose({ showRecent });
</script>

<template>
  <OsGlass class="card wide status-events">
    <div class="card-head">
      <div>
        <h2 ref="heading" tabindex="-1">{{ t("事件与诊断", "Events and diagnostics") }}</h2>
        <p v-if="status && status.eventsAvailable === undefined">{{ t("此版本仅提供分类汇总，未记录单次动作与时间。", "Only grouped counts are available on this version.") }}</p>
        <p v-else-if="status && totals.size">
          <template v-if="totals.size === 1">{{ t("当前只看到", "This sample only contains") }} {{ eventCategory(events[0].category) }}{{ t(" 的记录。", " entries.") }}</template>
          <template v-else>{{ Array.from(totals, ([key, count]) => eventCategory(key) + ' ' + count).join('　·　') }}</template>
        </p>
        <p v-if="status?.eventsAvailable === false" class="unavailable">{{ t("系统日志暂时无法读取。", "The system log could not be read.") }}</p>
        <p v-if="coverage && !coverage.managementAvailable" class="unavailable">{{ t("管理操作记录暂时无法读取。", "Management history is unavailable.") }}</p>
      </div>
      <OsSelect v-if="status" v-model="filter" class="status-filter" :label="t('筛选事件', 'Filter events')" :options="filters" />
    </div>
    <details v-if="status?.eventsAvailable !== undefined" class="scope">
      <summary>{{ t("采集范围", "Collection details") }}<template v-if="coverage?.logWindowFull || coverage?.displayTruncated || coverage?.managementTruncated">{{ t(" · 已达记录上限", " · Sample limit reached") }}</template></summary>
      <span v-if="coverage && status.eventsAvailable">
        {{ t("系统日志读取 " + coverage.logLines + " 行，识别 " + coverage.parsedLines + " 行。", "Read " + coverage.logLines + " system log lines, recognized " + coverage.parsedLines + ".") }}
        <template v-if="coverage.logWindowFull">{{ t("已达读取上限。", "Log window full.") }}</template>
      </span>
      <span v-if="coverage?.managementAvailable">{{ coverage.managementTruncated
        ? t("仅保留最近 48 条管理请求。", "Only the latest 48 management requests are kept.")
        : t("包含管理服务本次启动后的部分操作。", "Includes selected actions since the management service started.") }}</span>
      <span v-if="!coverage">{{ t("设备未报告完整采集范围。", "This device does not report collection coverage.") }}</span>
      <span v-if="coverage?.displayTruncated">{{ t("已按来源选取 200 组记录。", "Limited to 200 entries across sources.") }}</span>
      <span>{{ t("未写入系统日志的应用活动不会出现在这里。较早的日志可能已被覆盖。", "Private app logs are not included. Older system logs may have rotated.") }}</span>
    </details>
    <p v-if="hasWorldTimeout" class="route-hint">{{ t("World 有连接超时记录。可先检测外网和 DNS，再到 World 检查线路。", "World reported a timeout. Test HTTPS and DNS, then check the route in World.") }}</p>
    <ol v-if="groups.length" :key="filter" class="status-timeline">
      <li v-for="{ key, latest, count, entries } in groups.slice(0, limit)" :key="key">
        <time v-if="latest.recordedAt" :datetime="latest.recordedAt">{{ formatDateTime(latest.recordedAt) }}</time>
        <span v-else class="status-time">{{ t("时间未知", "Time unavailable") }}</span>
        <span class="status-origin">{{ eventCategory(latest.category) }}<small v-if="latest.titleEn && latest.detail && latest.detail !== eventCategory(latest.category)">{{ latest.detail }}</small></span>
        <div class="message">
          <strong>{{ eventTitle(latest) }}</strong>
          <details v-if="count > 1">
            <summary>{{ occurrence(count) }}</summary>
            <ul :aria-label="t('发生时间', 'Occurrences')" tabindex="0">
              <li v-for="row in entries" :key="row.id">
                {{ row.recordedAt ? formatDateTime(row.recordedAt) : t("时间未知", "Time unavailable") }} · {{ occurrence(row.occurrences) }}
              </li>
            </ul>
          </details>
        </div>
        <span class="badge" :class="{ warn: latest.severity !== 'info' }">{{ severity[latest.severity] }}</span>
      </li>
    </ol>
    <p v-else-if="!status">{{ error ? t("事件列表不可用。", "Events unavailable.") : t("正在读取事件…", "Reading events…") }}</p>
    <p v-else-if="filter !== 'all'">{{ t("当前记录中没有符合条件的事件。", "No matches in the current sample.") }}</p>
    <p v-else-if="status.eventsAvailable !== false">{{ t("本次未收到事件记录。", "No events in this sample.") }}</p>
    <div v-if="groups.length > 10" class="status-more">
      <span>{{ Math.min(groups.length,limit) }} / {{ groups.length }}</span>
      <button v-if="limit < groups.length" class="text-action" type="button" @click="limit += 20">{{ t("查看更多", "Show more") }}</button>
      <button v-else class="text-action" type="button" @click="limit = 10">{{ t("收起", "Show less") }}</button>
    </div>
  </OsGlass>
</template>

<style scoped>
h2 { scroll-margin-top: 120px; }
.card-head { flex-wrap: wrap; margin-bottom: 12px; }
.card-head > div:first-child { flex: 1 1 285px; }
.status-filter { flex: 0 1 212px; width: 100%; }
.route-hint { font-size: 13px; margin-bottom: 12px; }
.scope { color: var(--os-muted); font-size: 13px; margin-bottom: 16px; line-height: 1.65; }
.scope span + span { margin-inline-start: .5em; }
.status-events .unavailable { color: var(--warn); }
.status-timeline { padding: 0; margin: 0; list-style: none; }
.status-timeline > li { display: grid; grid-template-columns: minmax(160px, 210px) minmax(104px, 155px) minmax(0, 1fr) auto; gap: 16px; align-items: start; padding: 14px 0; line-height: 1.7; border-top: 1px solid var(--os-divider); font-size: 14px; overflow-wrap: anywhere; }
.status-timeline strong { font-weight: 550; }
.status-timeline time, .status-more, .status-time, .status-timeline ul { font-size: 13px; color: var(--os-muted); font-variant-numeric: tabular-nums; }
.status-more { display: flex; justify-content: flex-end; align-items: center; gap: 18px; }
.status-more .text-action { min-height: 40px; }
.status-timeline small { display: block; font-size: 12px; margin-top: 3px; }
.message { display: flex; gap: 3px 14px; flex-wrap: wrap; align-items: baseline; }
.message details[open] { flex-basis: 100%; }
summary { cursor: pointer; font-size: 13px; }
details ul { list-style: none; padding: 0; margin-top: 6px; max-height: 176px; overflow: auto; }
@media (max-width: 770px) {
  .status-timeline > li { grid-template-columns: minmax(0, 1fr) auto; gap: 6px 12px; }
  .message { grid-column: 1 / -1; grid-row: 2; }
  .status-timeline time, .status-time { grid-column: 1 / -1; grid-row: 3; }
  .status-filter { flex-basis: 100%; }
}
</style>
