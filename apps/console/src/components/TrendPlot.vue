<script setup lang="ts">
import { language, t, timeZone } from "../services/locale";
import { computed, ref, watch } from "vue";
import { trafficRate, trafficScale } from "../services/trafficRate";
import type { WanTrafficHistory } from "@elysium/os-contracts";
import { sampleIntervalMs, trendWindowMs, type TrendSample } from "../services/trendHistory";
const props = defineProps<{ samples: TrendSample[]; kind: "traffic" | "cpu"; minutes?: 1 | 5; trafficHistory?: WanTrafficHistory }>();
const native = computed(() => props.kind === "traffic" ? props.trafficHistory : undefined);
// Advance only when the device reports a new observation.
const end = computed(() => native.value
  ? native.value.points.at(-1)?.timeUnixMs ?? 0
  : props.samples.at(-1)?.time ?? 0);
const spanMs = computed(() => props.kind === "traffic" && props.minutes === 1 ? 60_000 : trendWindowMs);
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
const lines = computed(() => {
  const fields = props.kind === "traffic" ? ["downloadMbps", "uploadMbps"] as const : ["cpuPercent"] as const;
  const startTime = end.value - spanMs.value;
  const gap = native.value ? 7000 : 3 * sampleIntervalMs;
  const within = rows.value.findIndex(row => row.time >= startTime);
  const visible = within < 0 ? [] : rows.value.slice(Math.max(0, within - 1));
  const scale = props.kind === "cpu"
    ? { ceiling: 100, ticks: ["100", "67", "33", "0"], unit: "" }
    : trafficScale(Math.max(0, ...visible.flatMap(row => [row.downloadMbps ?? 0, row.uploadMbps ?? 0])));
  let ready = false;
  const series = fields.map(field => {
    let start = true;
    let previousTime = 0;
    const path: string[] = [];
    for (const row of visible) {
      if (row.time - previousTime > gap) start = true;
      previousTime = row.time;
      const value = row[field];
      if (value === null) { start = true; continue; }
      if (!start && row.time >= startTime) ready = true;
      const x = 640 * (row.time - startTime) / spanMs.value;
      path.push((start ? "M" : "L") + x.toFixed(2) + " " + (108 - value / scale.ceiling * 102).toFixed(2) + (start ? "h0.01" : ""));
      start = false;
    }
    return path.join(" ");
  });
  const last = visible.at(-1);
  const ends = props.kind === "traffic" && last ? [last.downloadMbps, last.uploadMbps].map(
    v => v == null ? undefined : 108 - 102 * v / scale.ceiling) : [];
  return { series, scale, ready, ends };
});

// Pin the selected measurement to its timestamp as the window slides.
const choices = computed(() => props.kind === "traffic"
  ? rows.value.filter(row => row.time >= end.value - spanMs.value && row.time <= end.value) : []);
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
  return p && { time: timeFormat.value.format(p.time), down: label(p.downloadMbps), up: label(p.uploadMbps) };
});
</script>

<template>
  <figure class="trend" :class="{ 'traffic-trend': kind === 'traffic' }" :aria-label="kind === 'traffic' ? (minutes === 1 ? t('最近一分钟上下行速率', 'Traffic over the last minute') : t('最近五分钟上下行速率', 'Traffic over the last five minutes')) : t('最近五分钟处理器用量', 'CPU usage over the last five minutes')">
    <div class="trend-plot">
      <svg viewBox="0 0 640 112" preserveAspectRatio="none" aria-hidden="true">
        <path class="plot-grid" d="M0 6H640M0 40H640M0 74H640M0 108H640" />
        <path v-for="(path, i) in lines.series" :key="i" :class="['plot-series', i === 1 ? 'plot-series--second' : '']" :d="path" />
      </svg>
      <template v-for="(y, i) in lines.ends" :key="i">
        <i v-if="y !== undefined" class="plot-tip" :class="{ 'plot-tip--up': i === 1 }" :style="{top: y + 'px'}" aria-hidden="true"></i>
      </template>
      <span v-if="!lines.ready" class="trend-empty">{{ t('等待更多采样', 'Waiting for more samples') }}</span>
      <div class="plot-scale" aria-hidden="true">
        <span v-if="lines.scale.unit" class="plot-unit">{{ lines.scale.unit }}</span>
        <span v-for="(tick, i) in lines.scale.ticks" :key="i">{{ tick }}</span>
      </div>
      <div v-if="inspected" class="plot-probe" role="slider" tabindex="0"
        :aria-label="t('查看上下行采样', 'Inspect traffic samples')" :aria-valuemin="0" :aria-valuemax="choices.length - 1"
        :aria-valuenow="index < 0 ? choices.length - 1 : index"
        :aria-valuetext="inspected.time + ' ' + t('下行', 'Download') + ' ' + inspected.down + ' ' + t('上行', 'Upload') + ' ' + inspected.up"
        @pointermove="inspect" @pointerdown="inspect" @pointerleave="e => { if (e.pointerType !== 'touch') picked = undefined }"
        @pointercancel="picked = undefined" @focus="picked ??= choices.at(-1)?.time" @blur="picked = undefined" @keydown="move">
        <i v-if="selection" :style="{left: percent(selection.time) + '%'}"></i>
      </div>
    </div>
    <figcaption v-if="kind === 'traffic'" class="trend-clock">
      <span v-if="selection && inspected" class="plot-reading">
        <time :datetime="new Date(selection.time).toISOString()">{{ inspected.time }}</time>
        <span class="traffic-download">{{ t('下行', 'Down') }} {{ inspected.down }}</span>
        <span class="traffic-upload">{{ t('上行', 'Up') }} {{ inspected.up }}</span>
      </span>
      <template v-else-if="end">
        <time v-for="mark in times" :key="mark.left" :class="{ middle: mark.left === 50 }" :datetime="new Date(mark.time).toISOString()"
          :style="{ left: mark.left + '%' }">{{ mark.label }}</time>
      </template>
    </figcaption>
    <figcaption v-else><span>{{ t('5 分钟前', '5 min ago') }}</span><span>{{ t('现在', 'Now') }}</span></figcaption>
  </figure>
</template>

<style scoped>
.plot-series { stroke-linecap: round; stroke-linejoin: round; }
.traffic-trend { padding-right: 38px; }
.traffic-trend .plot-scale { right: -38px; text-align: right; font-variant-numeric: tabular-nums; }
.plot-unit { position: absolute; right: 0; bottom: calc(100% + 3px); }
.plot-tip { position: absolute; right: 0; width: 6px; height: 6px; border-radius: 50%; transform: translate(50%, -50%); background: var(--os-blue); }
.plot-tip--up { background: var(--os-muted); width: 4px; height: 4px; }
.plot-probe { position: absolute; inset: 0; cursor: crosshair; touch-action: pan-y; }
.plot-probe:focus-visible { outline: 2px solid var(--os-blue); outline-offset: 2px; }
.plot-probe i { position: absolute; top: 6px; bottom: 4px; border-left: 1px dashed var(--os-muted); }
.plot-reading { display: flex; align-items: baseline; justify-content: space-between; width: 100%; gap: 6px; font-size: 11px; }
.plot-reading > * { white-space: nowrap; }
@container (max-width: 315px) {
  .plot-reading { font-size: 10px; }
  .plot-reading span::before { display: none; }
}
.trend { container-type: inline-size; }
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
  .plot-reading time { display: none; }
}
</style>
