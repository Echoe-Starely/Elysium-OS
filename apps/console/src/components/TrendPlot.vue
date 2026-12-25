<script setup lang="ts">
import { language, t, timeZone } from "../services/locale";
import { computed, onActivated, onBeforeUnmount, onDeactivated, onMounted, ref, watch } from "vue";
import type { WanTrafficHistory } from "@elysium/os-contracts";
import { sampleIntervalMs, trendWindowMs, type TrendSample } from "../services/trendHistory";
const props = defineProps<{ samples: TrendSample[]; kind: "traffic" | "cpu"; trafficHistory?: WanTrafficHistory }>();
const native = computed(() => props.kind === "traffic" ? props.trafficHistory : undefined);
const anchor = computed(() => native.value?.asOfUnixMs ?? props.samples.at(-1)?.time);
const tick = ref(performance.now());
let received = tick.value;
watch(anchor, () => { received = performance.now(); tick.value = received; }, { flush: "sync" });
const end = computed(() => {
  const elapsed = Math.floor((tick.value - received) / 1000) * 1000;
  return anchor.value === undefined ? Date.now() : anchor.value + elapsed;
});
let timer: number | undefined;
function startClock() {
  if (props.kind !== "traffic" || timer !== undefined) return;
  tick.value = performance.now();
  timer = window.setInterval(() => { tick.value = performance.now(); }, 1000);
}
function stopClock() { window.clearInterval(timer); timer = undefined; }
onMounted(startClock);
onActivated(startClock);
onDeactivated(stopClock);
onBeforeUnmount(stopClock);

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
const times = computed(() => [0, 1, 2, 3, 4, 5].map(index => {
  const time = end.value - (5 - index) * 60_000;
  return { time, label: timeFormat.value.format(time) };
}));
const lines = computed(() => {
  const fields = props.kind === "traffic" ? ["downloadMbps", "uploadMbps"] as const : ["cpuPercent"] as const;
  const rows = native.value
    ? native.value.points.map(p => ({ time: p.timeUnixMs, downloadMbps: p.downloadMbps, uploadMbps: p.uploadMbps, cpuPercent: null }))
    : props.samples;
  const startTime = end.value - trendWindowMs;
  const visible = rows.filter(row => row.time >= startTime - 3 * sampleIntervalMs && row.time <= end.value);
  const scale = props.kind === "cpu" ? 100 : Math.max(10, Math.ceil(Math.max(0, ...visible.flatMap(row => [row.downloadMbps ?? 0, row.uploadMbps ?? 0])) / 10) * 10);
  let ready = false;
  const series = fields.map(field => {
    let start = true;
    let previousTime = 0;
    const path: string[] = [];
    for (const row of visible) {
      if (row.time - previousTime > 3 * sampleIntervalMs) start = true;
      previousTime = row.time;
      const value = row[field];
      if (value === null) { start = true; continue; }
      if (!start && row.time >= startTime) ready = true;
      const x = 640 * (row.time - startTime) / trendWindowMs;
      path.push((start ? "M" : "L") + x.toFixed(2) + " " + (108 - value / scale * 102).toFixed(2) + (start ? "h0.01" : ""));
      start = false;
    }
    return path.join(" ");
  });
  return { series, scale, ready };
});
</script>

<template>
  <figure class="trend" :aria-label="kind === 'traffic' ? t('最近五分钟上下行速率', 'Upload and download speeds over the last five minutes') : t('最近五分钟处理器用量', 'CPU usage over the last five minutes')">
    <div class="trend-plot">
      <svg viewBox="0 0 640 112" preserveAspectRatio="none" aria-hidden="true">
        <path class="plot-grid" d="M0 6H640M0 40H640M0 74H640M0 108H640" />
        <path v-for="(path, i) in lines.series" :key="i" :class="['plot-series', i === 1 ? 'plot-series--second' : '']" :d="path" />
      </svg>
      <span v-if="!lines.ready" class="trend-empty">{{ t('等待更多采样', 'Waiting for more samples') }}</span>
      <div class="plot-scale" aria-hidden="true"><span v-for="i in [3,2,1,0]" :key="i">{{ Math.round(i * lines.scale / 3) }}</span></div>
    </div>
    <figcaption v-if="kind === 'traffic'" class="trend-clock">
      <time v-for="(mark, index) in times" :key="index" :datetime="new Date(mark.time).toISOString()"
        :style="{ left: (index * 20) + '%' }">{{ mark.label }}</time>
    </figcaption>
    <figcaption v-else><span>{{ t('5 分钟前', '5 min ago') }}</span><span>{{ t('现在', 'Now') }}</span></figcaption>
  </figure>
</template>

<style scoped>
.plot-series { stroke-linecap: round; }
.trend { container-type: inline-size; }
.trend-clock { position: relative; min-height: 1.45em; font-variant-numeric: tabular-nums; }
.trend-clock time { position: absolute; transform: translateX(-50%); }
.trend-clock time:first-child { transform: none; }
.trend-clock time:last-child { transform: translateX(-100%); }
@container (max-width: 380px) {
  .trend-clock time:nth-child(2), .trend-clock time:nth-child(5) { display: none; }
}
@container (max-width: 250px) {
  .trend-clock time:not(:first-child):not(:last-child) { display: none; }
}
</style>
