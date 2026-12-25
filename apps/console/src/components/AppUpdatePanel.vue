<script setup lang="ts">
import { computed, onBeforeUnmount, onDeactivated, ref, watch } from "vue";
import { downloadProgress, repositories, type AppId, type AppUpdateAction } from "../services/appUpdateGateway";
import { failureMessage } from "../services/appUpdateFeedback";
import type { UpdateCard } from "../services/useAppUpdates";
import { t } from "../services/locale";

const props = defineProps<{ app: AppId; preview: boolean; ready: boolean; card: UpdateCard }>();
const emit = defineEmits<{ run: [action: AppUpdateAction]; cancel: [] }>();
const label = props.app === "world" ? "World" : "Chat";
const busy = computed(() => props.card.busy);
const error = computed(() => props.card.error);
const update = computed(() => props.card.update);
const download = computed(() => downloadProgress(props.card.job));
function size(bytes: number) {
  if (bytes < 1024) return bytes + " B";
  return bytes >= 1048576 ? (bytes / 1048576).toFixed(1) + " MiB" : Math.ceil(bytes / 1024) + " KiB";
}
const progressText = computed(() => {
  const data = download.value;
  return data ? `${data.percent}% · ${size(data.received)} / ${size(data.total)}` : "";
});
const actionButton = ref<HTMLButtonElement>();
const cancelButton = ref<HTMLButtonElement>();
const currentNotice = ref(false);
let currentNoticeTimer: ReturnType<typeof setTimeout> | undefined;
function clearCurrentNotice() {
  if (currentNoticeTimer !== undefined) clearTimeout(currentNoticeTimer);
  currentNoticeTimer = undefined;
  currentNotice.value = false;
}
const cancellablePhases = new Set(["queued", "checking", "downloading", "verifying", "waiting"]);
const cancellable = computed(() => props.ready && props.card.busy === "install" && !!props.card.job
  && !props.card.cancelling && cancellablePhases.has(props.card.job.phase));
const cancelling = computed(() => props.card.busy === "install"
  && (props.card.cancelling || props.card.job?.phase === "cancelling"));
const offer = computed(() => !busy.value && !error.value && update.value?.offer);
const reload = computed(() => !update.value ||
  ["install_interrupted", "rollback_failed", "service_restore_failed"].includes(error.value?.code ?? ""));
const message = computed(() => {
  if (error.value) {
    const text = failureMessage(error.value, label);
    if (error.value.action === "check" && update.value?.state === "current"
      && !["unsupported", "permission", "incompatible_os"].includes(error.value.code)) {
      return text + t("上次检查时已是最新版本。", " The app was up to date at the last successful check.");
    }
    return text;
  }
  if (busy.value === "install") {
    switch (props.card.job?.phase) {
      case "queued": return t("正在排队下载。", "Queued for download.");
      case "checking": return t("正在核对版本。", "Confirming version.");
      case "downloading": return download.value
        ? t("正在下载", "Downloading")
        : t("正在下载更新包。", "Downloading the update.");
      case "verifying": return t("正在校验更新包。", "Verifying the update.");
      case "waiting": return t("校验通过，等待安装。", "Verified. Waiting to install.");
      case "installing": return t("正在安装，请勿断电。", "Installing. Keep the router powered on.");
      case "cancelling": return t("正在取消更新…", "Cancelling update…");
      default: return props.card.job
        ? t("正在提交更新。", "Submitting update.")
        : t("正在下载、校验并安装，请勿断电。", "Downloading, verifying and installing. Keep the router powered on.");
    }
  }
  if (busy.value) return "";
  if (props.card.job?.phase === "cancelled") return t("已取消更新，可以继续重新安装。", "Update cancelled. You can install again.");
  if (update.value?.pendingRestart) return t("上次更新尚未生效。请重启路由器完成该次更新。", "A previous update is still pending. Restart the router to finish it.");
  if (props.card.installed && update.value) return t(`${label} 已更新至 ${update.value?.version}。`, `${label} was updated to ${update.value?.version}.`);
  if (update.value?.state === "unpublished") return t("GitHub 暂无可用的发布包。", "No release package is available on GitHub.");
  if (update.value?.state === "current") return currentNotice.value ? t("已是最新版本。", "Up to date.") : "";
  if (offer.value) {
    const effect = update.value?.legacy
      ? t("旧版系统需要重启路由器才能启用更新。", "This older OS requires a router restart to activate updates.")
      : t(`仅重启运行中的 ${label} 服务。`, `Only active ${label} services restart.`);
    return t("新版本 ", "New version ") + offer.value.version + " · " + size(offer.value.bytes) + t("。", ". ") + effect;
  }
  return "";
});

let restoreFocus = false;
function run(action: AppUpdateAction, event: Event) {
  restoreFocus = event.currentTarget === document.activeElement;
  emit("run", action);
}
function cancel(event: Event) {
  restoreFocus = event.currentTarget === document.activeElement;
  emit("cancel");
}
watch(busy, (next, previous) => {
  if (next === "check") clearCurrentNotice();
  if (previous === "check" && !next && !error.value && update.value?.state === "current") {
    clearCurrentNotice();
    currentNotice.value = true;
    currentNoticeTimer = setTimeout(clearCurrentNotice, 3_000);
  }
}, { flush: "post" });
watch(busy, (next, previous) => {
  if (next || !previous || !restoreFocus) return;
  if (document.activeElement === document.body) actionButton.value?.focus();
  restoreFocus = false;
}, { flush: "post" });
onDeactivated(clearCurrentNotice);
onBeforeUnmount(clearCurrentNotice);
</script>

<template>
  <footer class="app-footer">
    <div class="app-version">
      <span v-if="update">{{ update.version }}<template v-if="update.builtin"> · {{ t("内置", "Built in") }}</template></span>
      <span v-else-if="busy === 'install'">{{ t("版本待确认", "Version pending") }}</span>
      <a class="text-action" :href="'https://github.com/' + repositories[app]"
        target="_blank" rel="noopener noreferrer" :aria-label="label + ' · GitHub'">GitHub
        <svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" aria-hidden="true">
          <path d="M6 3H3v10h10v-3M8 2.5h5.5V8M7 9l6.5-6.5" stroke-width="1.5" stroke-linejoin="round" />
        </svg>
      </a>
    </div>
    <div class="app-actions" role="group" :aria-label="label">
      <template v-if="!preview && !update?.pendingRestart && error?.code !== 'unsupported' && error?.code !== 'permission'">
        <button v-if="busy === 'install'" ref="cancelButton" class="pill" type="button" :disabled="!cancellable"
          @click="cancel($event)">
          {{ cancelling ? t("正在取消…", "Cancelling…") : cancellable ? t("取消更新", "Cancel update")
            : !card.job || card.job.phase === "installing" ? t("正在安装", "Installing") : t("正在更新", "Updating") }}
        </button>
        <button v-else-if="offer" ref="actionButton" class="text-action" type="button" :disabled="!ready" @click="run('read', $event)">{{ t("暂不更新", "Not now") }}</button>
        <button v-else ref="actionButton" class="pill" type="button" :disabled="!ready || !!busy"
          @click="run(reload ? 'read' : 'check', $event)">
          {{ !ready || busy === "read" ? t("读取中", "Loading") : busy === "check" ? t("检查中", "Checking") : reload ? t("重新读取", "Reload")
            : error?.action === "check" ? t("重新检查", "Check again") : t("检查更新", "Check for updates") }}
        </button>
      </template>
      <slot />
    </div>
    <div v-if="message" class="update-detail" :class="{ downloading: download }">
      <p :role="error ? 'alert' : 'status'">{{ message }}</p>
      <template v-if="download">
        <span class="download-size" aria-hidden="true">{{ progressText }}</span>
        <progress :max="download.total" :value="download.received" :aria-valuetext="progressText"
          :aria-label="t(label + ' 更新包下载进度', label + ' update download progress')" />
      </template>
      <button v-if="offer" class="pill primary" type="button" :disabled="!ready" @click="run('install', $event)">
        {{ t("安装更新", "Install update") }}
      </button>
    </div>
  </footer>
</template>

<style scoped>
.app-footer {
  display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between;
  gap:0.625rem 1rem; padding-top:1rem; border-top:1px solid var(--os-divider);
}
.app-actions,.app-version { display:flex; align-items:center; flex-wrap:wrap; gap:0.5rem; }
.app-actions .pill { white-space: nowrap; }
@media (max-width: 680px) {
  .app-actions { flex-basis: 100%; }
}
.app-version { color:var(--os-muted); font-size:0.8125rem; gap:1rem; }
.app-version a { gap:0.25rem; }
.app-version span, .app-footer p { overflow-wrap:anywhere; }
.update-detail { flex-basis:100%; display:flex; flex-wrap:wrap; gap:0.75rem; align-items:center; }
.update-detail p { margin:0; font-size:0.875rem; flex:1 1 14rem; }
.downloading { gap:0.5rem; }
.downloading p { flex-basis:auto; }
.download-size { font-variant-numeric:tabular-nums; font-size:0.875rem; }
.downloading progress { flex-basis:100%; margin:0; }
</style>
