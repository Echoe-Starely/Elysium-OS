<script setup lang="ts">
import { language, t, timeZone } from "../services/locale";
import { computed, ref, watch } from "vue";
import { trafficRate } from "../services/trafficRate";
import { plotSeries, plotWindow } from "../services/trendPlot";
import type { WanTrafficHistory } from "@elysium/os-contracts";
import { sampleIntervalMs, trendWindowMs, type TrendSample } from "../services/trendHistory";
const props = defineProps<{ samples: TrendSample[]; kind: "traffic" | "cpu"; minutes?: 1 | 5; trafficHistory?: WanTrafficHistory }>();
const native = computed(() => props.kind === "traffic" ? props.trafficHistory : undefined);
// Advance only when the device reports a new observation.
const end = computed(() => native.value
  ? native.value.points.at(-1)?.timeUnixMs ?? 0
  : props.samples.at(-1)?.time ?? 0);
const spanMs = computed(() => props.minutes === 1 ? 60_000 : trendWindowMs);
const timeFormat = computed(() => {
  const options: Intl.DateTimeFormatOptions = {
    hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23",
  };
  try {
    return new Intl.DateTimeFormat(language.value, { ...options, timeZone: timeZone.value || "UTC" });
  } catch {
    return new Intl.DateTimeFormat(language.value, { ...options, timeZone: "UTC" });
  }
});
const times = computed(() => [0, 20, 40, 50, 60, 80, 100].map(left => {
  const time = end.value - (100 - left) * spanMs.value / 100;
  return { left, time, label: timeFormat.value.format(time) };
}));

const rows = computed(() => native.value
  ? native.value.points.map(p => ({ time: p.timeUnixMs, downloadMbps: p.downloadMbps, uploadMbps: p.uploadMbps, cpuPercent: null }))
  : props.samples);
const visible = computed(() => plotWindow(rows.value, end.value, spanMs.value));
const lines = computed(() => {
  const fields = props.kind === "traffic" ? ["downloadMbps", "uploadMbps"] as const : ["cpuPercent"] as const;
  const gap = native.value ? 7000 : 3 * sampleIntervalMs;
  return fields.map(field => plotSeries(visible.value, field, end.value, spanMs.value, gap));
});
const ready = computed(() => lines.value.some(line => line.connected));

// Pin the selected measurement to its timestamp as the window slides.
const choices = computed(() => props.kind === "cpu" && !visible.value.some(row => row.cpuPercent != null)
  ? [] : visible.value);
const picked = ref<number>();
watch(spanMs, () => { picked.value = undefined; });
const index = computed(() => choices.value.findIndex(p => p.time === picked.value));
const selection = computed(() => choices.value[index.value]);
const percent = (time: number) => 100 - (end.value - time) / spanMs.value * 100;
function inspect(event: PointerEvent) {
  if (!choices.value.length) return;
  const rect = (event.currentTarget as HTMLElement).getBoundingClientRect();
  const time = end.value - (1 - (event.clientX - rect.left) / rect.width) * spanMs.value;
  const closest = choices.value.reduce((a, b) => Math.abs(a.time - time) < Math.abs(b.time - time) ? a : b);
  picked.value = closest.time;
}
function move(event: KeyboardEvent) {
  const last = choices.value.length - 1;
  const current = index.value === -1 ? last : index.value;
  const steps: Record<string, number> = { Home: 0, End: last, ArrowLeft: current - 1, ArrowDown: current - 1, ArrowUp: current + 1, ArrowRight: current + 1 };
  if (event.key === "Escape") { picked.value = undefined; return; }
  const next = steps[event.key];
  if (next === undefined) return;
  event.preventDefault();
  picked.value = choices.value[Math.max(0, Math.min(last, next))]?.time;
}
function label(value: number | null) {
  const rate = trafficRate(value);
  return rate.unit ? rate.value + " " + rate.unit : rate.value;
}
const inspected = computed(() => {
  const p = selection.value ?? choices.value.at(-1);
  if (!p) return;
  const time = timeFormat.value.format(p.time);
  if (props.kind === "cpu") {
    const cpu = p.cpuPercent == null ? t("暂无读数", "No reading") : p.cpuPercent + "%";
    return { time, cpu, description: time + " CPU " + cpu };
  }
  const down = label(p.downloadMbps), up = label(p.uploadMbps);
  return { time, down, up, description: time + " " + t("下行", "Download") + " " + down + " " + t("上行", "Upload") + " " + up };
});
const title = computed(() => {
  if (props.kind === "cpu") return props.minutes === 1
    ? t("最近一分钟处理器用量", "CPU usage over the last minute")
    : t("最近五分钟处理器用量", "CPU usage over the last five minutes");
  return props.minutes === 1 ? t("最近一分钟上下行速率", "Traffic over the last minute")
    : t("最近五分钟上下行速率", "Traffic over the last five minutes");
});
</script>

<template>
  <figure class="trend" :class="kind === 'traffic' ? 'traffic-trend' : 'cpu-trend'" :aria-label="title">
    <div class="trend-plot">
      <div v-for="line in lines" :key="line.field" class="plot-lane" :class="{ 'plot-lane--up': line.field === 'uploadMbps' }" aria-hidden="true">
        <svg viewBox="0 0 640 112" preserveAspectRatio="none">
          <path class="plot-grid" d="M0 6H640M0 40H640M0 74H640M0 108H640" />
          <path class="plot-series" :class="{ 'plot-series--second': line.field === 'uploadMbps' }" :d="line.path" />
        </svg>
        <i v-if="line.latest !== undefined" class="plot-tip" :style="{ top: line.latest + '%' }"></i>
        <i v-if="selection && line.top(selection) !== undefined" class="plot-tip plot-tip--picked"
          :style="{ left: percent(selection.time) + '%', top: line.top(selection) + '%' }"></i>
        <div class="plot-scale">
          <span v-if="line.scale.unit" class="plot-unit">
            {{ line.field === 'cpuPercent' ? 'CPU' : line.field === 'uploadMbps' ? t('上行', 'Up') : t('下行', 'Down') }} {{ line.scale.unit }}
          </span>
          <span v-for="(tick, i) in line.scale.ticks" :key="i">{{ tick }}</span>
        </div>
      </div>
      <span v-if="!ready" class="trend-empty">{{ t('等待更多采样', 'Waiting for more samples') }}</span>
      <div v-if="inspected" class="plot-probe" role="slider" tabindex="0"
        :aria-label="kind === 'cpu' ? t('查看处理器采样', 'Inspect CPU samples') : t('查看上下行采样', 'Inspect traffic samples')" :aria-valuemin="0" :aria-valuemax="choices.length - 1"
        :aria-valuenow="index < 0 ? choices.length - 1 : index"
        :aria-valuetext="inspected.description"
        @pointermove="inspect" @pointerdown="inspect" @pointerleave="e => { if (e.pointerType !== 'touch') picked = undefined }"
        @pointercancel="picked = undefined" @focus="picked ??= choices.at(-1)?.time" @blur="picked = undefined" @keydown="move">
        <i v-if="selection" :style="{left: percent(selection.time) + '%'}"></i>
      </div>
    </div>
    <figcaption class="trend-clock">
      <span v-if="selection && inspected" class="plot-reading">
        <time :datetime="new Date(selection.time).toISOString()">{{ inspected.time }}</time>
        <span v-if="kind === 'cpu'" class="cpu-reading">CPU {{ inspected.cpu }}</span>
        <template v-else>
          <span class="traffic-download">{{ t('下行', 'Down') }} {{ inspected.down }}</span>
          <span class="traffic-upload">{{ t('上行', 'Up') }} {{ inspected.up }}</span>
        </template>
      </span>
      <template v-else-if="end">
        <time v-for="mark in times" :key="mark.left" :class="{ middle: mark.left === 50 }" :datetime="new Date(mark.time).toISOString()"
          :style="{ left: mark.left + '%' }">{{ mark.label }}</time>
      </template>
    </figcaption>
  </figure>
</template>

<style scoped>
.plot-series { stroke-linecap: round; stroke-linejoin: round; }
.plot-lane { position: relative; height: 100%; }
.cpu-trend { --scale-width: 44px; }
.cpu-trend .trend-plot { height: 132px; }
.cpu-reading { color: var(--os-text); }
.traffic-trend { --scale-width: 56px; }
.trend { container-type: inline-size; padding-right: var(--scale-width); margin-top: 28px; }
.traffic-trend .trend-plot { display: grid; height: auto; row-gap: 26px; }
.traffic-trend .plot-lane { height: 76px; }
.trend .plot-scale { right: calc(-1 * var(--scale-width)); top: -3px; bottom: -4px; text-align: right; font-variant-numeric: tabular-nums; }
.plot-unit { position: absolute; right: 0; bottom: calc(100% + 2px); white-space: nowrap; color: var(--os-text); font-size: 11px; }
.plot-tip { position: absolute; right: 0; width: 6px; height: 6px; border-radius: 50%; transform: translate(50%, -50%); background: var(--os-blue); }
.plot-lane--up .plot-tip { background: var(--os-muted); }
.plot-tip--picked { right: auto; transform: translate(-50%, -50%); width: 8px; height: 8px; }
.plot-probe { position: absolute; inset: 0; cursor: crosshair; touch-action: pan-y; }
.plot-probe i { position: absolute; top: 6px; bottom: 4px; border-left: 1px dashed var(--os-muted); }
.plot-reading { display: flex; align-items: baseline; justify-content: space-between; margin-right: calc(-1 * var(--scale-width)); flex: 1; gap: 6px; font-size: 11px; }
.plot-reading > * { white-space: nowrap; }
@container (max-width: 315px) {
  .plot-reading { font-size: 10px; }
  .plot-reading span::before { display: none; }
}
.trend-clock { position: relative; min-height: 1.45em; font-variant-numeric: tabular-nums; }
.trend-clock > time { position: absolute; transform: translateX(-50%); }
.trend-clock > time:first-child { transform: none; }
.trend-clock > time:last-child { transform: translateX(-100%); }
.trend-clock > time.middle { display: none; }
@container (max-width: 380px) {
  .trend-clock > time:not(:first-child):not(:last-child) { display: none; }
  .trend-clock > time.middle:not(:first-child):not(:last-child) { display: block; }
}
@container (max-width: 205px) {
  .trend-clock > time.middle:not(:first-child):not(:last-child) { display: none; }
  .plot-reading { gap: 3px; }
}
</style>
