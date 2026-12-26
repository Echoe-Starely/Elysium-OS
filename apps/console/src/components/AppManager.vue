<script setup lang="ts">
import InstalledIcon from "./InstalledIcon.vue";
import { nextTick, onActivated, onDeactivated, onUnmounted, ref, shallowRef } from "vue";
import OsGlass from "./OsGlass.vue";
import ActionButton from "./ActionButton.vue";
import { applicationPlatform as platform, type Application, type RunningApp, type Action } from "../services/applicationPlatform";
import { GatewayHttpError } from "../services/authGateway";
import { t } from "../services/locale";

defineProps<{ theme:"light"|"dark" }>();
const emit = defineEmits<{ catalog:[entries:RunningApp[]]; sessionExpired: []; installed: []; close: [] }>();
const fileInput = ref<HTMLInputElement>(), review = ref<HTMLElement>(), frame = ref<HTMLIFrameElement>();
const apps = ref<RunningApp[]>([]);
const staged = shallowRef<{ file: File; app: Application }>();
const offers = ref<Record<string, Application>>({});
const opened = ref<{ id: string; sha: string; document: string }>();
const removing = ref("");
const busy = ref(false), message = ref(""), failed = ref(false), owner = ref("");
let ticket = 0, sending = false;
function errorText(e: unknown) {
  if (e instanceof GatewayHttpError) {
    if (e.status === 401) emit("sessionExpired");
    if (e.status === 403) return t("当前账号没有操作权限。", "You don't have permission to do this.");
    switch (e.code) {
      case "not_newer": return t("已安装相同或更高版本。", "This version or a newer one is installed.");
      case "source_mismatch": case "release_changed":
        return t("应用来源或版本发生变化，请重新检查。", "The source or version changed. Check again.");
      case "system_mutation_busy": return t("系统正在执行其他更改，请稍后重试。", "Another change is in progress. Try again later.");
      case "incompatible_application": return t("此应用与当前系统不兼容。", "This app needs a different system version.");
      case "invalid_signature": case "invalid_application_package": case "invalid_size":
        return t("安装包校验失败，请选择完整的签名包，最大 72 MiB。", "Choose a valid signed package up to 72 MiB.");
      case "no_release": return t("GitHub 上还没有可用的发布包。", "No release is available on GitHub.");
      case "app_start_failed": return t("应用启动失败，请检查运行状态。", "The app failed to start. Check its status.");
    }
  }
  return t("操作未完成，请刷新状态后重试。", "Refresh the status and try again.");
}
async function refresh() {
  const attempt = ++ticket;
  try {
    const result = await platform.list();
    if (attempt !== ticket) return;
    emit("catalog",result);
    apps.value = result.filter(item => !item.native);
    if (!result.some(a => a.id === opened.value?.id && a.sha256 === opened.value.sha && a.running)) opened.value = undefined;
  } catch (e) {
    if (attempt !== ticket || (e instanceof GatewayHttpError && e.status === 404)) return;
    owner.value = ""; failed.value = true; message.value = errorText(e);
  }
}
function choose() {
  if (!busy.value) fileInput.value?.click();
}
defineExpose({ choose, refresh });
async function run(id: string, operation: () => Promise<void>) {
  if (busy.value) return;
  busy.value = true; failed.value = false; owner.value = id; message.value = "";
  try { await operation(); }
  catch (e) { failed.value = true; message.value = errorText(e); }
  finally { busy.value = false; }
}
async function select(event: Event) {
  const input = event.target as HTMLInputElement;
  const file = input.files?.[0];
  input.value = "";
  if (!file) return;
  staged.value = undefined; removing.value = "";
  await run("", async () => {
    message.value = t("正在核对签名和版本…", "Checking signature and version…");
    const app = await platform.upload(file, "inspect");
    staged.value = { file, app }; message.value = "";
  });
  await nextTick(); review.value?.querySelector("button")?.focus();
}
function dismiss() {
  staged.value = undefined; message.value = ""; emit("close");
}
function install() {
  const selection = staged.value;
  if (!selection) return;
  return run("", async () => {
    message.value = t("正在安装，请勿断电…", "Installing. Keep the router powered on…");
    const app = await platform.upload(selection.file, "install");
    if (app.sha256 !== selection.app.sha256) throw new Error("package changed");
    staged.value = undefined; opened.value = undefined;
    delete offers.value[app.id];
    message.value = t("已安装 ", "Installed ") + app.name + " " + app.version;
    emit("installed");
    await refresh();
    await nextTick(); review.value?.querySelector("button")?.focus();
  });
}
async function manage(app: RunningApp, action: Action) {
  return run(app.id, async () => {
    removing.value = "";
    message.value = action === "check" ? t("正在从 GitHub 获取版本…", "Checking GitHub…") : t("正在处理…", "Working…");
    const target = action === "update" ? offers.value[app.id] : app;
    const result = await platform.manage(target, action);
    delete offers.value[app.id];
    message.value = "";
    if (action === "check" && "sha256" in result) {
      offers.value[app.id] = result;
      message.value = t("可更新至 ", "Update available • ") + result.version;
    } else if ("current" in result) {
      message.value = t("已是最新版本。", "Up to date.");
    } else if (action === "uninstall") {
      owner.value = ""; message.value = app.name + t(" 已卸载，数据已保留。", " removed. Data kept.");
    }
    await refresh();
  });
}
function toggle(app: RunningApp) {
  if (opened.value?.id === app.id) { opened.value = undefined; return; }
  return run(app.id, async () => {
    opened.value = { id: app.id, sha: app.sha256, document: await platform.view(app.id) };
    await nextTick();
    frame.value?.scrollIntoView({ block: "nearest" });
    frame.value?.focus();
  });
}
async function receive(event: MessageEvent) {
  const view = opened.value, source = frame.value?.contentWindow;
  if (!view || !source || event.source !== source || event.origin !== "null" || sending ||
      event.data?.type !== "elysium.request" || !event.data.body || typeof event.data.body !== "object" ||
      Array.isArray(event.data.body)) return;
  sending = true;
  try {
    const result = await platform.send(view.id, event.data.body);
    if (opened.value === view && source === frame.value?.contentWindow) source.postMessage({ type: "elysium.result", result }, "*");
  } catch (e) {
    if (opened.value === view) { owner.value = view.id; failed.value = true; message.value = errorText(e); }
  } finally { sending = false; }
}
onActivated(() => { window.addEventListener("message", receive); void refresh(); });
function leave() {
  ticket++; opened.value = undefined; removing.value = ""; staged.value = undefined;
  window.removeEventListener("message", receive);
}
onDeactivated(leave);
onUnmounted(leave);
</script>

<template>
  <input ref="fileInput" type="file" hidden accept=".elypkg,.elyapp" @change="select">
  <OsGlass v-if="staged || (!owner && message)" as="section" class="card installed-app">
    <div ref="review" @keydown.esc="!busy && dismiss()">
      <template v-if="staged">
        <h2>{{ staged.app.name }} {{ staged.app.version }}</h2>
        <p>{{ t("签名已验证", "Signature verified") }} · {{ staged.app.repository }}</p>
        <p>{{ staged.app.native
          ? t("将更新系统级应用服务和界面。现有数据会保留。", "Updates privileged services and the app interface. Keeps existing data.")
          : t("允许后台运行和读写自己的数据。应用服务无法联网。", "Can run in the background and use its own storage. No network access for the service.") }}</p>
        <div class="actions">
          <button class="pill" type="button" :disabled="busy" @click="dismiss">{{ t("取消", "Cancel") }}</button>
          <ActionButton class="primary" :disabled="busy" :action="install">{{ t("确认安装", "Confirm install") }}</ActionButton>
        </div>
      </template>
      <div v-if="!owner && message" class="line">
        <p :role="failed ? 'alert' : 'status'">{{ message }}</p>
        <button v-if="!staged && !busy" class="text-action" type="button" @click="dismiss">{{ t("关闭", "Close") }}</button>
      </div>
    </div>
  </OsGlass>
  <OsGlass v-if="apps.length" as="section" class="card installed-app" aria-labelledby="other-apps">
    <h2 id="other-apps">{{ t("已安装的应用", "Installed apps") }}</h2>
    <article v-for="app in apps" :key="app.id">
      <div class="line">
        <div class="installed-title">
          <InstalledIcon class="installed-logo" :id="app.id" :entry="app" :theme="theme" />
          <div>
          <h3>{{ app.name }} <span class="badge" :class="{good:app.running}">{{ app.running ? t("运行中", "Running") : app.enabled ? t("未就绪", "Not ready") : t("已停止", "Stopped") }}</span></h3>
          <p>{{ app.version }} · {{ app.repository }}</p>
          </div>
        </div>
        <div v-if="removing !== app.id" class="actions">
          <button class="text-action" type="button" :disabled="busy" @click="removing = app.id">{{ t("卸载", "Uninstall") }}</button>
          <ActionButton :disabled="busy" :action="() => manage(app, app.running ? 'stop' : 'start')">{{ app.running ? t("停止", "Stop") : t("启动", "Start") }}</ActionButton>
          <ActionButton v-if="offers[app.id]" class="primary" :disabled="busy" :action="() => manage(app,'update')">{{ t("更新至 ", "Update to ") }}{{ offers[app.id].version }}</ActionButton>
          <ActionButton v-else :disabled="busy" :action="() => manage(app,'check')">{{ t("检查更新", "Check for updates") }}</ActionButton>
          <ActionButton :disabled="busy || !app.running" :aria-expanded="opened?.id === app.id" :action="() => toggle(app)">{{ opened?.id === app.id ? t("收起", "Collapse") : t("打开", "Open") }}</ActionButton>
        </div>
        <div v-else class="actions" @keydown.esc="removing = ''">
          <p>{{ t("卸载会停止服务，应用数据会保留。", "Uninstalling stops the service and keeps its data.") }}</p>
          <button class="pill" type="button" :disabled="busy" @click="removing = ''">{{ t("取消", "Cancel") }}</button>
          <ActionButton :disabled="busy" :action="() => manage(app,'uninstall')">{{ t("确认卸载", "Confirm uninstall") }}</ActionButton>
        </div>
      </div>
      <p v-if="owner === app.id && message" :role="failed ? 'alert' : 'status'">{{ message }}</p>
    </article>
    <iframe v-if="opened" :key="opened.sha" ref="frame" :title="apps.find(a => a.id === opened?.id)?.name"
      sandbox="allow-scripts" referrerpolicy="no-referrer" :srcdoc="opened.document"></iframe>
  </OsGlass>
</template>

<style scoped>
.installed-title { display:flex; align-items:center; gap:1rem; min-inline-size:0; }
.installed-title > div { min-inline-size:0; }
.installed-logo { flex:none; inline-size:4.25rem; block-size:2.875rem; }
@media (max-width:680px) { .installed-logo { inline-size:3.125rem; block-size:2.375rem; } .installed-title {gap:0.75rem;} }
.installed-app { margin-block-start: 1.25rem; overflow-wrap: anywhere; }
article { margin-block-start: 1rem; padding-block-start: 1rem; border-block-start: 1px solid var(--os-divider); }
.line, .actions, h3 { display: flex; flex-wrap: wrap; align-items: center; gap: 0.625rem; }
.line { justify-content: space-between; gap: 1rem; }
h3 { font-size: 1.05rem; margin: 0; }
p { margin: 0.5rem 0; color: var(--os-muted); font-size: 0.875rem; }
.actions { margin-block-start: 0.5rem; }
.actions .text-action { margin-inline-end: 0.5rem; }
iframe { display: block; border: 0; width: 100%; margin-block-start: 1rem; height: min(42vh, 20rem); }
@media (max-width: 680px) {
  .installed-app { margin-block-start: 1rem; }
  .actions { gap: 0.375rem; }
  button { min-height: 44px; }
  .actions .pill { padding-inline: 0.75rem; }
}
</style>
