<script setup lang="ts">
import { t } from "../services/locale";
import { computed, onBeforeUnmount, onMounted, ref, shallowRef } from "vue";
import type { AuthSession } from "@elysium/os-contracts";
import { writeSessionObservation } from "../services/sessionObservations";
import type { MeasuredStorageUsage } from "../services/storageObservations";
import { GatewayHttpError } from "../services/authGateway";
import { HttpStorageGateway } from "../services/storageGateway";
import { formatBytes } from "../services/storageFormat";
import ActionButton from "./ActionButton.vue";
import OsGlass from "./OsGlass.vue";

const props = defineProps<{ systemUsedBytes?: number; session?: AuthSession; initialObservation?: MeasuredStorageUsage }>();
const emit = defineEmits<{ sessionExpired: []; refreshSystem: [] }>();
const gateway = new HttpStorageGateway();
const categories = computed(() => [
  { key: "userFiles", label: t("用户文件", "User files"), scope: t("个人文件和最近删除的项目", "Personal files and recently deleted items") },
  { key: "applications", label: t("应用数据", "App data"), scope: t("应用运行库、账号资料与持久数据", "App libraries, profiles and saved data") },
  { key: "cache", label: t("Chat 组件", "Chat components"), scope: t("QQ 和浏览器安装包，以及浏览器运行所需的辅助程序", "QQ and browser installers plus the browser helper used at runtime") },
  { key: "logs", label: t("日志", "Logs"), scope: t("写入数据卷的启动诊断记录", "Startup diagnostics on the data volume") },
  { key: "containers", label: t("容器数据", "Containers"), scope: t("容器镜像与运行数据", "Container images and runtime data") },
  { key: "updates", label: t("升级暂存", "Updates"), scope: t("系统升级包和待安装镜像", "System updates and images awaiting installation") },
] as const);

const lastObservation = shallowRef(props.initialObservation);
const loading = ref(false);
type ScanState = "running" | "failed" | "unavailable";
const scanState = ref<ScanState>();
const message = computed(() => {
  const previous = lastObservation.value;
  if (loading.value) return previous
    ? t("正在刷新，当前显示上次统计。", "Refreshing. Showing the last scan.")
    : t("正在统计数据占用…", "Measuring storage usage…");
  if (scanState.value) {
    const reason = {
      running: t("设备仍在统计，请稍后刷新。", "Scan still in progress. Refresh later."),
      failed: t("统计未完成，请重新刷新。", "Scan incomplete. Refresh to retry."),
      unavailable: t("暂时无法读取明细，请稍后重试。", "Usage unavailable. Try again later."),
    }[scanState.value];
    return reason + (previous ? t("当前显示上次统计。", " Showing the last scan.") : "");
  }
  return previous?.state === "limited"
    ? t("部分目录未统计完，已标出目前的用量。", "Some folders are still uncounted. Partial results are marked.") : "";
});
const pollDelays = [300, 600, 1000, 1500, 2000, 2500, 3000, 3000];
const scanBudgetMs = 8000;
let cacheSeconds = 5;
let freshAfter = 0;
let legacyDevice = false;
let request: AbortController | undefined;
let timer: ReturnType<typeof setTimeout> | undefined;

type UsageRow = { key: string; label: string; scope: string; bytes?: number; partial?: boolean; unavailable?: string };
const rows = computed(() => {
  const report = lastObservation.value?.report;
  const current = report && "categories" in report ? report : undefined;
  const legacy = report && "userFiles" in report ? report : undefined;
  const values: UsageRow[] = [{
    key: "system", label: t("系统文件", "System"), bytes: props.systemUsedBytes,
    scope: t("系统分区和文件系统元数据", "System partition including filesystem metadata"),
  }];
  const legacyBytes = legacy ? legacy.userFiles.allocatedBytes + legacy.recycle.allocatedBytes : 0;
  for (const item of categories.value) {
    const entry = current?.categories[item.key];
    if (entry) values.push({ ...item, bytes: entry.allocatedBytes, partial: !entry.complete });
    else if (legacy && item.key === "userFiles") values.push({ ...item, bytes: legacyBytes, partial: !legacy.complete });
    else if (!legacy) values.push(item);
  }
  const rest = legacy ? legacy.pool.usedBytes - legacyBytes : current?.unattributedBytes;
  const partial = current && categories.value.some(({ key }) => !current.categories[key].complete);
  values.push({
    key: "other",
    label: legacy ? t("其他数据", "Other data") : partial ? t("其他与未统计", "Other & uncounted") : t("其他占用", "Other"),
    bytes: rest != null && rest >= 0 ? rest : undefined,
    unavailable: rest === null || (rest !== undefined && rest < 0) ? t("无法核对", "Unavailable") : undefined,
    scope: legacy
      ? t("设备未单列应用数据、Chat 组件、日志和容器占用", "This device does not report app data, Chat components, logs and containers separately")
      : t("共享数据卷中尚未归入以上类别的用量", "Space on the shared data volume outside the listed categories"),
  });
  // A partial scan is a lower bound. The longest bar is the largest observed value, not disk capacity.
  const comparable = (row: UsageRow) => row.partial && !row.bytes ? undefined : row.bytes;
  values.sort((a, b) => (comparable(b) ?? -1) - (comparable(a) ?? -1));
  const largest = comparable(values[0]) || 1;
  return values.map(row => {
    const bytes = comparable(row);
    const amount = bytes === undefined ? row.unavailable ?? t("未确认", "Unknown")
      : row.partial ? t(`已统计 ${formatBytes(bytes)}`, `At least ${formatBytes(bytes)}`) : formatBytes(bytes);
    return { ...row, amount, width: bytes === undefined ? undefined : `${bytes / largest * 100}%` };
  });
});

function cancel() {
  clearTimeout(timer);
  request?.abort();
}

async function observe(signal: AbortSignal) {
  if (!legacyDevice) {
    try {
      return await gateway.readUsageCategories(signal);
    } catch (error) {
      if (signal.aborted || !(error instanceof GatewayHttpError && error.status === 404)) throw error;
      legacyDevice = true;
    }
  }
  return gateway.readUsage(signal);
}

async function read(signal: AbortSignal, poll: number) {
  try {
    const observation = await observe(signal);
    if (signal.aborted) return;
    cacheSeconds = observation.cacheSeconds;
    if (observation.state === "running") {
      const delay = pollDelays[poll];
      if (delay !== undefined) {
        timer = setTimeout(() => void read(signal, poll + 1), delay);
        return;
      }
      scanState.value = "running";
    } else if (observation.report) {
      lastObservation.value = observation;
      rememberObservation();
      scanState.value = undefined;
      loading.value = false;
      return;
    } else {
      scanState.value = "failed";
    }
  } catch (error) {
    if (signal.aborted) return;
    scanState.value = "unavailable";
    if (error instanceof GatewayHttpError && [401, 403].includes(error.status)) {
      lastObservation.value = undefined;
      emit("sessionExpired");
    }
  }
  loading.value = false;
}

function refresh() {
  cancel();
  request = new AbortController();
  const signal = request.signal;
  loading.value = true;
  const wait = freshAfter - Date.now();
  if (wait > 0) {
    timer = setTimeout(() => void read(signal, 0), wait);
  } else {
    return read(signal, 0);
  }
}

function refreshAfterChange() {
  // Other clients can already be scanning. The device caches the result after that scan finishes.
  freshAfter = Date.now() + scanBudgetMs + cacheSeconds * 1000;
  refresh();
}

function rememberObservation() {
  if (lastObservation.value) writeSessionObservation("storage", props.session, lastObservation.value);
}

onMounted(refresh);
onBeforeUnmount(cancel);
defineExpose({ refresh, refreshAfterChange, rememberObservation });
</script>

<template>
  <OsGlass class="card storage-usage" aria-labelledby="storage-usage-title">
    <div class="card-head">
      <h2 id="storage-usage-title">{{ t("占用明细", "Storage usage") }}</h2>
      <ActionButton :action="() => { emit('refreshSystem'); return refresh(); }" :disabled="loading">{{ t("刷新明细", "Refresh usage") }}</ActionButton>
    </div>
    <p v-if="message" class="usage-status" role="status">{{ message }}</p>
    <dl class="usage-list">
      <div v-for="row in rows" :key="row.key" class="usage-row">
        <dt>{{ row.label }}</dt>
        <dd class="usage-scope">{{ row.scope }}</dd>
        <dd aria-hidden="true" class="usage-track" :class="{ 'usage-unknown': row.width === undefined }">
          <span :style="{ width: row.width }"></span>
        </dd>
        <dd class="usage-amount">{{ row.amount }}</dd>
      </div>
    </dl>
  </OsGlass>
</template>

<style scoped>
.storage-usage { container-type:inline-size; min-width:0; align-self:start; }
.storage-usage .card-head { align-items:center; flex-wrap:wrap; margin-bottom:10px; }
.usage-status,.usage-scope { color:var(--os-muted); font-size:13px; line-height:1.5; }
.usage-status { margin:0 0 8px; }
.usage-row + .usage-row { border-top:1px solid var(--os-divider); }
.usage-row {
  display:grid; grid-template-columns:minmax(7.5em,1fr) minmax(0,1.6fr) minmax(7em,.9fr);
  align-items:center; gap:4px 12px; padding-block:12px;
  font-size:14px; overflow-wrap:anywhere;
}
.usage-row dt,.usage-amount { font-weight:550; }
.usage-scope { grid-column:1/-1; grid-row:2; }
.usage-amount { font-variant-numeric:tabular-nums; text-align:end; }
.usage-track { height:6px; border-radius:4px; background:var(--os-divider); overflow:hidden; }
.usage-track span { display:block; height:100%; border-radius:inherit; background:color-mix(in srgb, var(--os-text) 45%, #7ec8ff); }
.usage-unknown { visibility:hidden; }
@media (width > 1000px) {
  .storage-usage { align-self:stretch; display:flex; flex-direction:column; }
  .usage-list { flex:1; display:grid; }
  .usage-row { padding-block:6px; align-content:center; }
  .usage-row:first-child { padding-top:4px; }
  .usage-row:last-child { padding-bottom:3px; }
}
@container (max-width: 360px) {
  .usage-row { grid-template-columns:1fr 1fr; }
  .usage-amount { grid-column:2; grid-row:1; }
  .usage-track { grid-column:1/-1; height:4px; margin-top:4px; }
}
</style>
