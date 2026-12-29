<script setup lang="ts">
import { t } from "../services/language";
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { bindSelectionIndicator, type ElysiumChangeDetail, type ElysiumSegmentedElement } from "@elysium/ui";
import type { AuthSession, AvailableSystemUpdate, SystemDownloadRoute, SystemReleaseSnapshot, SystemUpdateAction, SystemUpdateSnapshot, SystemUpdateTask } from "@elysium/os-contracts";
import ActionButton from "../components/ActionButton.vue";
import OsGlass from "../components/OsGlass.vue";
import { timing } from "../integrations/elysium-ui/appearance";
import { filledRail } from "../integrations/elysium-ui/rail";
import { pickLocalUpload } from "../services/localUploadPicker";
import { applicationPlatform } from "../services/applicationPlatform";
import { type DownloadControl, downloadEta, installSubmissionError, systemTaskError, canManageSystemUpdate, systemUpdateDownloadProgress, systemUpdateErrorMessage, systemUpdateGateway as gateway } from "../services/systemUpdateGateway";
const props = defineProps<{ session?:AuthSession }>();
const state = ref<SystemUpdateSnapshot>(), release = ref<SystemReleaseSnapshot>(), staged = ref<AvailableSystemUpdate | null>(), task = ref<SystemUpdateTask | null>();
const filePicker = ref<HTMLInputElement>();
const packageRow = ref<HTMLElement>();
const submitting = ref<SystemUpdateAction>();
const installError = ref("");
const source = ref<{ digest: string; online: boolean }>();
const uploadBusy = ref(false);
const message = ref("");
const onlineMessage = ref("");
const checking = ref(false);
const selectedRoute = ref<SystemDownloadRoute>("world");
const switchingTo = ref<SystemDownloadRoute>();
const displayedRoute = computed(() => switchingTo.value ?? selectedRoute.value);
const routePicker = ref<ElysiumSegmentedElement>();
const routeIndicator = ref<HTMLElement>();
const indicatorConfig = () => ({
  target: routePicker.value?.querySelector<HTMLButtonElement>(`button[value="${displayedRoute.value}"]`) ?? null,
  timing: timing(240),
  reducedMotion: "system" as const,
});
let selection: ReturnType<typeof bindSelectionIndicator> | undefined;
onMounted(() => {
  selection = bindSelectionIndicator({ root: routePicker.value!, indicator: routeIndicator.value! }, indicatorConfig());
});
watch(displayedRoute, () => selection?.update(indicatorConfig()), { flush: "post" });
onBeforeUnmount(() => selection?.dispose());

const pendingBundles = ref<string[]>([]);
let latestTimer: number | undefined;
async function readBundles() {
  try {
    const pending = await applicationPlatform.pendingBundles();
    if (!closed) pendingBundles.value = pending;
  } catch { /* The OS update controls also work on older application APIs. */ }
}
// A matching release alone does not establish where a local file came from.
const packageSource = computed(() => staged.value && source.value?.digest === staged.value.manifestSha256
  ? source.value : undefined);
const installedPackage = computed(() => !!staged.value && !staged.value.canPrepare
  && staged.value.releaseCounter === state.value?.current?.releaseCounter);
function viewPackage() {
  packageRow.value?.focus({ preventScroll: true });
  packageRow.value?.scrollIntoView({ block: "center" });
}
const download = computed(() => systemUpdateDownloadProgress(task.value));
const transfer = computed(() => task.value?.transfer);
const controlling = ref(false);
const controllable = computed(() => ["connecting", "downloading", "paused"].includes(transfer.value?.phase ?? ""));
function showTask(job: SystemUpdateTask | null) {
  task.value = job;
  // A running download belongs to the router, including after a page reload.
  if (job?.transfer) selectedRoute.value = job.transfer.route;
}
const transferMessage = computed(() => {
  if (switchingTo.value) return t('正在切换下载线路…', 'Switching download route…');
  switch (transfer.value?.phase) {
    case "connecting": return t('正在连接更新源…', 'Connecting to the update server…');
    case "downloading": return t('关闭页面后，路由器会继续下载。', 'The router keeps downloading if you close this page.');
    case "paused": return transfer.value.interrupted
      ? t('连接中断。可重试或切换线路后继续下载。', 'Connection lost. Resume the download or switch routes first.')
      : t('下载已暂停。取消下载后可上传本地镜像。', 'Paused. Cancel the download to upload a local image.');
    case "cancelling": return t('正在取消下载并清理临时文件…', 'Cancelling and removing the partial download…');
    case "verifying": return t('正在校验更新包签名和内容…', 'Verifying the signature and package contents…');
    default: return "";
  }
});
function downloadSize(bytes: number) {
  if (bytes < 1024) return bytes + " B";
  return bytes >= 1048576 ? (bytes / 1048576).toFixed(1) + " MiB" : Math.ceil(bytes / 1024) + " KiB";
}
const downloadText = computed(() => download.value
  ? `${download.value.percent}% · ${downloadSize(download.value.received)} / ${downloadSize(download.value.total)}`
  : "");
const currentPhase = computed(() => state.value?.phase);
const writable = computed(() => canManageSystemUpdate(props.session, state.value));
const pendingManifest = ref<string>();
const busy = computed(() => !!submitting.value || !!pendingManifest.value || uploadBusy.value || !!state.value?.busy || task.value?.state === "running" || task.value?.state === "accepted");
const routeLocked = computed(() => checking.value || controlling.value || !!switchingTo.value || (transfer.value
  ? !controllable.value || !writable.value
  : busy.value));
const canChangeUpload = computed(() => writable.value && !busy.value && ["idle", "confirmed"].includes(currentPhase.value ?? ""));
const showStaging = computed(() => !pendingManifest.value && ["idle", "confirmed"].includes(currentPhase.value ?? ""));
const phaseLabel = computed(() => ({unsupported:t('当前设备环境不支持系统升级', 'Updates are unavailable on this device'),idle:t('可检查更新或上传系统镜像', 'Check for updates or upload a system image'),preparing:t('正在安装新系统', 'Installing the new system'),interrupted:t('上次安装中断', 'Installation interrupted'),prepared:t('新系统已准备，等待重启', 'Ready to restart'),awaitingBoot:t('等待重启', 'Waiting for restart'),trial:t('正在检查新版本', 'Checking the new version'),confirmed:t('系统已启动并确认', 'System boot confirmed'),inconsistent:t('升级状态需要检查', 'Check update status')}));
let timer: number | undefined;
let closed = false;
let pendingId: string | undefined;
let pendingUntil = 0;
let refreshing = false;
let stagingRevision = 0;
let taskRevision = 0;
function isRestartPending(job: SystemUpdateTask) {
  if (job.action !== "install" && job.action !== "restart") return false;
  if (job.state === "accepted" || job.state === "running") return true;
  // A successful reboot request can precede boot confirmation by several minutes.
  return job.state === "succeeded" && job.manifestSha256 === state.value?.operation?.manifestSha256
    && ["prepared", "awaitingBoot", "trial"].includes(currentPhase.value ?? "");
}
function followRestart(job: SystemUpdateTask) {
  installError.value = "";
  pendingId = job.id;
  pendingManifest.value = job.manifestSha256;
  pendingUntil = Date.now() + 10 * 60_000;
  onlineMessage.value = "";
  message.value = t('正在升级，设备会自动重启。请等待网络恢复。', 'Updating. The router will restart automatically. Wait for it to reconnect.');
}
async function refresh() {
  if (refreshing || controlling.value || submitting.value) return;
  const request = taskRevision;
  refreshing = true;
  const revision = stagingRevision;
  // Installation holds the spool lock. Do not race it by probing the file.
  const [current, file, execution] = await Promise.allSettled([
    gateway.readStatus(), pendingManifest.value ? undefined : gateway.readStagedUpload(), gateway.readTask(),
  ]);
  refreshing = false;
  if (closed || request !== taskRevision) return;
  if (current.status === "fulfilled") {
    const previous = state.value?.current?.releaseCounter;
    state.value = current.value;
    if (!previous || previous !== current.value.current?.releaseCounter || !busy.value) void readBundles();
    if (previous && previous !== current.value.current?.releaseCounter) {
      release.value = undefined;
      source.value = undefined;
      staged.value = null;
      installError.value = "";
      onlineMessage.value = "";
    }
  }
  else if (!state.value) message.value = t('暂时无法读取系统版本。', 'Could not read the system version.');
  if (file.status === "fulfilled" && file.value !== undefined && revision === stagingRevision) {
    staged.value = file.value;
    if (source.value?.digest !== staged.value?.manifestSha256) source.value = undefined;
  }
  if (execution.status === "fulfilled") {
    const job = execution.value;
    if (job && pendingId && job.id !== pendingId && !pendingManifest.value) {
      pendingId = undefined;
      onlineMessage.value = "";
    }
    if (job && !pendingId && job.id !== task.value?.id && isRestartPending(job)) followRestart(job);
    if (job && !pendingId && job.id !== task.value?.id && job.action === "install" && job.state === "failed"
      && (staged.value?.manifestSha256 === job.manifestSha256 || state.value?.operation?.manifestSha256 === job.manifestSha256)) {
      pendingId = job.id;
    }
    if (job?.action === "download" && job.state === "succeeded" && job.id !== task.value?.id
      && staged.value?.manifestSha256 === job.manifestSha256 && !source.value) {
      source.value = { digest: job.manifestSha256, online: true };
    }
    if (job && !pendingId && job.id !== task.value?.id && job.action === "download"
      && ["accepted", "running", "failed"].includes(job.state)) pendingId = job.id;
    showTask(job);
  }
  if (pendingManifest.value && current.status === "fulfilled"
    && current.value.phase === "confirmed" && current.value.operation?.manifestSha256 === pendingManifest.value) {
    message.value = t('系统升级完成。', 'System update complete.');
    pendingId = undefined;
    pendingManifest.value = undefined;
    // The router can retain the installed package. Read it again now that
    // it is safe to access the spool, so reopening the page looks the same.
    void refresh();
  } else if (task.value?.id === pendingId && task.value?.state === "cancelled") {
    pendingId = undefined;
    onlineMessage.value = t('下载已取消，可以上传本地镜像或重新下载。', 'Download cancelled. Upload a local image or download again.');
  } else if (task.value?.id === pendingId && task.value?.state === "failed") {
    if (task.value.action === "download") onlineMessage.value = systemTaskError(task.value);
    else if (task.value.action === "install") {
      message.value = "";
      installError.value = t('安装失败。', 'Installation failed. ') + systemTaskError(task.value);
    }
    else message.value = systemTaskError(task.value);
    pendingId = undefined;
    pendingManifest.value = undefined;
  } else if (task.value?.id === pendingId && task.value?.state === "succeeded" && !pendingManifest.value) {
    if (task.value.action === "download") {
      // The concurrent upload read may have run just before the download committed.
      if (staged.value?.manifestSha256 !== task.value.manifestSha256) {
        try {
          const ready = await gateway.readStagedUpload();
          if (closed || request !== taskRevision || revision !== stagingRevision) return;
          staged.value = ready;
        } catch { return; }
      }
      if (staged.value?.manifestSha256 === task.value.manifestSha256) {
        source.value = { digest: task.value.manifestSha256, online: true };
      }
      onlineMessage.value = "";
    } else message.value = t('操作已完成。', 'Done.');
    pendingId = undefined;
  } else if (pendingManifest.value && Date.now() >= pendingUntil) {
    message.value = "";
    installError.value = t('尚未确认新版本。请重新连接设备后检查当前版本。', 'New version unconfirmed. Reconnect and check the current version.');
    pendingId = undefined;
    pendingManifest.value = undefined;
  }
}
async function controlDownload(action: DownloadControl) {
  const job = task.value;
  const token = props.session?.csrfToken;
  if (!job || !token || !writable.value || !controllable.value || controlling.value) return;
  controlling.value = true;
  onlineMessage.value = "";
  taskRevision++;
  try {
    const updated = await gateway.controlDownload(action, job, token);
    if (closed) return;
    showTask(updated);
    pendingId = updated.id;
  } catch (error) {
    if (!closed) onlineMessage.value = systemUpdateErrorMessage(error);
  } finally {
    controlling.value = false;
    if (!closed) await refresh();
  }
}
async function selectRoute(event: CustomEvent<ElysiumChangeDetail>) {
  const next = event.detail.value;
  const picker = event.currentTarget as ElysiumSegmentedElement;
  if (routeLocked.value || (next !== "world" && next !== "direct")) {
    picker.select(displayedRoute.value, { emit: false });
    return;
  }
  if (next === selectedRoute.value) return;
  if (!transfer.value) {
    selectedRoute.value = next;
    onlineMessage.value = "";
    if (release.value?.state === "unavailable") release.value = undefined;
    return;
  }
  switchingTo.value = next;
  try {
    await controlDownload(next === "world" ? "switchToWorld" : "switchToDirect");
  } finally {
    // The confirmed route wins if the router refused the change.
    switchingTo.value = undefined;
    await nextTick();
    if (!closed && event.detail.source === "keyboard" && document.activeElement === document.body) {
      picker.querySelector<HTMLButtonElement>('button[aria-checked="true"]')?.focus({ preventScroll: true });
    }
  }
}
async function checkRelease() {
  if (checking.value || busy.value) return;
  checking.value = true;
  onlineMessage.value = "";
  window.clearTimeout(latestTimer);
  release.value = undefined;
  const status = refresh();
  try {
    const latest = await gateway.readRelease(selectedRoute.value);
    if (!closed) {
      release.value = latest;
      if (latest.state === "upToDate") {
        latestTimer = window.setTimeout(() => { release.value = undefined; }, 3000);
      }
    }
  } catch {
    if (!closed) release.value = { schemaVersion: 1, state: "unavailable", release: null, error: "remote_release_unavailable" };
  } finally {
    checking.value = false;
  }
  await status;
}
async function chooseUpdate() {
  const input = filePicker.value;
  if (!input || !canChangeUpload.value) return;
  try {
    const file = await pickLocalUpload("systemUpdate", input);
    if (file) await uploadFile(file);
  } catch {
    if (!closed) message.value = t('系统镜像暂时无法读取，请重新选择文件。', 'Unable to read the system image. Choose the file again.');
  }
}
function upload(event: Event) {
  const input = event.target as HTMLInputElement;
  const file = input.files?.[0];
  input.value = "";
  if (file) void uploadFile(file);
}
async function uploadFile(file: File) {
  const token = props.session?.csrfToken;
  if (closed || !token || !canChangeUpload.value) return;
  onlineMessage.value = "";
  installError.value = "";
  uploadBusy.value = true; message.value = t('正在上传并校验系统镜像…', 'Uploading and verifying the image…');
  try {
    const result = await gateway.upload(file, token);
    stagingRevision += 1;
    staged.value = { ...result, canPrepare: true };
    source.value = { digest: result.manifestSha256, online: false };
    message.value = "";
    await refresh();
  }
  catch (error) { message.value = systemUpdateErrorMessage(error); await refresh(); }
  finally { uploadBusy.value = false; }
}
async function discardUpload() {
  onlineMessage.value = "";
  const token = props.session?.csrfToken;
  if (!token || !staged.value || !canChangeUpload.value) return;
  uploadBusy.value = true;
  installError.value = "";
  message.value = "";
  try {
    await gateway.discardUpload(token);
    stagingRevision += 1;
    staged.value = null;
    source.value = undefined;
    message.value = t('已移除更新包。', 'Update package removed.');
    await refresh();
  }
  catch (error) { message.value = systemUpdateErrorMessage(error); }
  finally { uploadBusy.value = false; }
}
async function submit(action: SystemUpdateAction, digest?: string) {
  const token = props.session?.csrfToken;
  if (busy.value) return;
  if (!digest || !token || !writable.value) {
    if (action === "install") installError.value = t('无法提交安装。请刷新页面，检查登录状态和更新包。', 'Cannot submit installation. Reload and check the session and package.');
    return;
  }
  submitting.value = action;
  taskRevision++;
  installError.value = "";
  message.value = "";
  onlineMessage.value = "";
  try {
    const accepted = await gateway.submitAction(action, digest, token, selectedRoute.value);
    if (closed) return;
    showTask(accepted);
    if (isRestartPending(accepted)) followRestart(accepted);
    else pendingId = accepted.id;
  }
  catch (error) {
    if (action === "download") onlineMessage.value = t('无法开始下载，请检查设备状态后重试。', 'Check the router and retry the download.');
    else if (action === "install") installError.value = installSubmissionError(error);
    else message.value = systemUpdateErrorMessage(error);
  } finally {
    submitting.value = undefined;
  }
  if (!closed) await refresh();
}
onMounted(() => { void refresh(); timer = window.setInterval(() => { if (busy.value || pendingId) void refresh(); }, 1000); });
onBeforeUnmount(() => { closed = true; window.clearTimeout(latestTimer); if (timer !== undefined) window.clearInterval(timer); });
</script>

<template>
  <div class="system-maintenance update-settings">
  <OsGlass class="card local-update">
    <div class="card-head">
      <div>
        <h2>{{ t('系统升级', 'System update') }}</h2>
        <p v-if="pendingManifest && (!currentPhase || currentPhase === 'idle' || currentPhase === 'confirmed')">{{ phaseLabel.preparing }}</p>
        <p v-else>{{ currentPhase ? phaseLabel[currentPhase] : t('等待读取系统版本', 'Reading system version') }}</p>
      </div>
      <ActionButton :action="refresh" :disabled="busy">{{ t('刷新状态', 'Refresh status') }}</ActionButton>
    </div>
    <div v-if="state?.current" class="service-line"><span>{{ t('当前版本', 'Current version') }}</span><strong>r{{ state.current.releaseCounter }}</strong></div>
    <p v-if="pendingBundles.length" role="status">{{ pendingBundles.join('、') }} {{ t('尚未就绪。请在「生态」检查应用状态和可用空间，再重启设备重试。', 'not ready. Check app status and free space in Ecosystem, then restart to retry.') }}</p>
    <p v-if="currentPhase === 'interrupted'" role="status">{{ t('请先取消中断的升级，再重试或移除更新包。', 'Cancel the interrupted update before retrying or removing the package.') }}</p>
    <div v-if="staged && showStaging" ref="packageRow" tabindex="-1" class="service-line staged-update">
      <div>
        <strong v-if="staged.canPrepare">{{ t('待安装版本 r', 'Ready to install r') }}{{ staged.releaseCounter }}</strong>
        <strong v-else-if="installedPackage">{{ t(`r${staged.releaseCounter} 已安装`, `r${staged.releaseCounter} installed`) }}</strong>
        <strong v-else>{{ t('已暂存 r', 'Staged r') }}{{ staged.releaseCounter }}{{ t('，版本已过期', ' is outdated') }}</strong>
        <p v-if="!staged.canPrepare">{{ t(`移除更新包可释放 ${downloadSize(staged.bytes)}，不影响当前系统。`, `Remove the package to free ${downloadSize(staged.bytes)} without affecting the running system.`) }}</p>
        <p v-else-if="!installError">
          <template v-if="packageSource">{{ packageSource.online ? t('GitHub 在线下载', 'GitHub download') : t('本地上传', 'Local upload') }} · </template>
          {{ t('签名已校验', 'Signature verified') }}
        </p>
      </div>
      <div class="maintenance-actions">
        <ActionButton v-if="staged.canPrepare" class="primary" :action="() => submit('install',staged?.manifestSha256)" :disabled="!writable || busy">{{ submitting === 'install' ? t('正在提交安装…', 'Submitting…') : t('安装并重启', 'Install and restart') }}</ActionButton>
        <ActionButton :action="discardUpload" :disabled="!canChangeUpload">{{ t('移除更新包', 'Remove update') }}</ActionButton>
      </div>
    </div>
    <p v-if="installError" class="install-error" role="alert">{{ installError }}</p>
    <p v-if="showStaging && (!staged || staged.canPrepare)" class="local-hint">
      <template v-if="!staged">{{ t('可上传系统镜像（.img）或签名更新包（.elyupd）。', 'Upload a system image (.img) or signed update (.elyupd). ') }}</template>
      {{ t('安装后设备会自动重启，保留配置和用户数据。', 'The router will restart after installation and keep your settings and data.') }}
    </p>
    <div v-if="!pendingManifest && !state?.busy" class="maintenance-actions">
      <button v-if="showStaging && !staged" class="pill" type="button" :disabled="!canChangeUpload" @click="chooseUpdate">{{ t('上传系统镜像', 'Upload system image') }}</button>
      <ActionButton v-if="currentPhase === 'prepared'" :action="() => submit('schedule',state?.operation?.manifestSha256)" :disabled="!writable || busy">{{ t('安排启动', 'Schedule boot') }}</ActionButton>
      <ActionButton v-if="currentPhase === 'awaitingBoot'" class="primary" :action="() => submit('restart',state?.operation?.manifestSha256)" :disabled="!writable || busy">{{ t('重启设备', 'Restart') }}</ActionButton>
      <ActionButton v-if="currentPhase === 'interrupted' || currentPhase === 'prepared' || currentPhase === 'awaitingBoot'" :action="() => submit('cancel',state?.operation?.manifestSha256)" :disabled="!writable || busy">{{ t('取消升级', 'Cancel update') }}</ActionButton>
    </div>
    <p v-if="message" role="status" :class="{ 'local-hint': pendingManifest }">{{ message }}</p>
    <input ref="filePicker" type="file" accept=".img,.elyupd" hidden @change="upload">
  </OsGlass>
  <OsGlass class="card online-update">
    <div class="card-head">
      <div>
        <h2>{{ t('GitHub 在线更新', 'GitHub updates') }}</h2>
        <p>
          <a class="text-action update-repository" href="https://github.com/Echoe-Starely/Elysium-OS"
            target="_blank" rel="noopener noreferrer" aria-label="Elysium OS · GitHub">Echoe-Starely/Elysium-OS
            <svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" aria-hidden="true">
              <path d="M6 3H3v10h10v-3M8 2.5h5.5V8M7 9l6.5-6.5" stroke-width="1.5" stroke-linejoin="round" />
            </svg>
          </a>
        </p>
      </div>
      <ActionButton :action="checkRelease" :disabled="busy">{{ checking ? t('正在检查…', 'Checking…') : t('检查更新', 'Check for updates') }}</ActionButton>
    </div>
    <div class="service-line update-route">
      <div>
        <span>{{ t('更新线路', 'Update route') }}</span>
        <small>{{ t('检查和下载更新时，线路不会自动切换。', 'Checks and downloads stay on the selected route.') }}</small>
      </div>
      <eu-segmented ref="routePicker" :aria-label="t('更新线路', 'Update route')" :value="displayedRoute"
        :aria-busy="!!switchingTo" @eu-change="selectRoute">
        <span ref="routeIndicator" class="route-selection" aria-hidden="true">
          <OsGlass as="span" class="range-rail range-rail--filled" v-bind="filledRail" />
        </span>
        <button type="button" value="world" :disabled="routeLocked">{{ t('World 代理', 'World proxy') }}</button>
        <button type="button" value="direct" :disabled="routeLocked">{{ t('直连', 'Direct') }}</button>
      </eu-segmented>
    </div>
    <div v-if="release?.release" class="service-line">
      <span>{{ t('可用版本', 'Available version') }}</span><strong>r{{ release.release.releaseCounter }}</strong>
    </div>
    <div class="update-feedback" :class="{ downloading: download }">
      <p v-if="onlineMessage" role="status">{{ onlineMessage }}</p>
      <p v-else-if="transfer" role="status">{{ transferMessage }}</p>
      <p v-else-if="download">{{ t('路由器正在下载系统更新，关闭页面后会继续。', 'The router will continue downloading if you close this page.') }}</p>
      <p v-else-if="release?.state === 'unavailable'" role="status">{{ selectedRoute === "world"
        ? t('未能通过 World 检查更新。请检查代理或手动切换到直连后重试。', 'Could not check for updates via World. Check the proxy or switch to Direct and retry.')
        : t('直连检查更新失败。请检查网络，或切换到 World 代理后重试。', 'Direct check failed. Check the network or switch to World proxy and retry.') }}</p>
      <p v-else-if="release?.state === 'upToDate'">{{ t('系统已是最新版本。', 'The system is up to date.') }}</p>
      <p v-else-if="staged && showStaging && !staged.canPrepare" role="status">{{ t('下载其他版本前，请先移除上方的更新包。', 'Remove the package above before downloading another version.') }}</p>
      <p v-else-if="staged && showStaging" role="status">
        <template v-if="packageSource?.online && staged.canPrepare && !installError && (!release?.release || release.release.manifestSha256 === staged.manifestSha256)">
          {{ t(`r${staged.releaseCounter} 已下载并通过签名校验。`, `r${staged.releaseCounter} downloaded. Signature verified.`) }}
        </template>
        <template v-else>{{ t(`请在上方「系统升级」中处理 r${staged.releaseCounter} 更新包。`, `Manage the r${staged.releaseCounter} package under System update above.`) }}</template>
      </p>
      <p v-else>{{ t('系统仅在随附的 Chat 或 World 版本更高时更新该应用。已单独更新的同版或新版会保留。', 'Chat and World update only when the bundled version is newer.') }}</p>
      <button v-if="staged && showStaging" type="button" class="text-action view-package" @click="viewPackage">{{ staged.canPrepare ? t('查看待安装更新', 'View staged update') : t('查看更新包', 'View package') }}</button>
      <template v-if="download">
        <span class="download-size" aria-hidden="true">{{ downloadText }}</span>
        <progress :max="download.total" :value="download.received" :aria-valuetext="downloadText"
          :aria-label="t('系统更新包下载进度', 'System update download progress')" />
      </template>
    </div>
    <dl v-if="transfer && controllable" class="transfer-details">
      <div><dt>{{ t('下载速度', 'Speed') }}</dt><dd>{{ transfer.bytesPerSecond === null ? '—' : downloadSize(transfer.bytesPerSecond) + '/s' }}</dd></div>
      <div><dt>{{ t('预计剩余', 'Time left') }}</dt><dd>{{ downloadEta(transfer.etaSeconds) }}</dd></div>
    </dl>
    <div v-if="controllable" class="maintenance-actions">
      <ActionButton :action="() => controlDownload(transfer?.phase === 'paused' ? 'resumeDownload' : 'pauseDownload')"
        :disabled="!writable || controlling">{{ transfer?.phase === 'paused' ? t('继续下载', 'Resume download') : t('暂停下载', 'Pause download') }}</ActionButton>
      <ActionButton :action="() => controlDownload('cancelDownload')" :disabled="!writable || controlling">{{ t('取消下载', 'Cancel download') }}</ActionButton>
    </div>
    <div v-else-if="!transfer && release?.release && showStaging && !staged" class="maintenance-actions">
      <ActionButton :action="() => submit('download',release?.release?.manifestSha256)" :disabled="!canChangeUpload">{{ t('下载更新', 'Download update') }}</ActionButton>
    </div>
  </OsGlass>
  </div>
</template>

<style scoped>
.update-settings { grid-template-columns:minmax(0,1fr); }
.update-settings .card-head, .update-settings .service-line { flex-wrap:wrap; }
.update-settings .card-head div { overflow-wrap:anywhere; min-width:0; }
.update-settings .local-hint, .update-settings .update-feedback { margin-top:16px; }
.update-settings .maintenance-actions:last-of-type { margin-bottom:0; }
.staged-update { padding-block:16px; }
.staged-update p { font-size:0.875rem; margin:4px 0 0; }
.staged-update .maintenance-actions, .local-update > .maintenance-actions:empty { margin:0; }
.local-update .install-error { margin:12px 0 0; font-weight:600; color:var(--warn); overflow-wrap:anywhere; }
.view-package { color:var(--os-text); text-decoration:underline; text-underline-offset:0.25em; min-height:40px; }
.online-update .card-head { margin-bottom:0; }
.online-update .service-line { margin-top:12px; }
.update-route { padding-block:0.5rem 1rem; gap:0.75rem; }
.update-route small { display:block; margin-top:0.25rem; }
.update-route eu-segmented { position:relative; display:flex; padding:3px; border-radius:2rem; background:var(--button-fill); }
.route-selection { position:absolute; pointer-events:none; border-radius:inherit; }
.route-selection .range-rail { display:block; width:100%; height:100%; border-radius:inherit; }
.update-route button { position:relative; border:0; background:none; padding:0.5rem 1rem; min-height:44px; min-width:5rem; border-radius:2rem; font-size:0.875rem; }
.update-route button[aria-checked=true] { color:var(--os-text); font-weight:600; }
@media (forced-colors:active) {
  .route-selection { display:none; }
  .update-route button[aria-checked=true] { border:2px solid Highlight; }
}
@media (forced-colors:none) {
  .update-route button:focus-visible {
    outline-color:transparent;
    text-decoration:underline 2px;
    text-underline-offset:0.25em;
  }
}
.online-update .update-repository { gap:0.25rem; }
.update-feedback { display:flex; flex-wrap:wrap; gap:0.5rem 0.75rem; align-items:center; }
.update-feedback p { margin:0; font-size:0.875rem; flex:1 1 14rem; }
.update-feedback.downloading { gap:0.5rem; }
.update-feedback.downloading p { flex-basis:auto; }
.update-feedback .download-size { font-variant-numeric:tabular-nums; font-size:0.875rem; }
.update-feedback progress { flex-basis:100%; margin:0; }
.transfer-details { display:flex; flex-wrap:wrap; gap:0.5rem 2rem; margin:0.75rem 0 0; font-size:0.875rem; }
.transfer-details div { display:flex; gap:0.5rem; align-items:baseline; }
.transfer-details dd { margin:0; font-weight:600; font-variant-numeric:tabular-nums; }
@media (max-width:36rem) {
  .update-route eu-segmented { width:100%; }
  .update-route button { flex:1; min-width:0; padding-inline:0.25rem; }
  .transfer-details { display:grid; }
  .transfer-details div { justify-content:space-between; }
}
</style>
