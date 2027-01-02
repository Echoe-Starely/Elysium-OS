<script setup lang="ts">
import InstalledIcon from "../components/InstalledIcon.vue";
import type { RunningApp } from "../services/applicationPlatform";
import { computed, onActivated, onDeactivated, ref, watch } from "vue";
import type { ChatState, NativeApplicationCatalogue, WorldStatus } from "@elysium/os-contracts";
import AppUpdatePanel from "../components/AppUpdatePanel.vue";
import AppManager from "../components/AppManager.vue";
import ActionButton from "../components/ActionButton.vue";
import PageHeading from "../components/PageHeading.vue";
import OsGlass from "../components/OsGlass.vue";
import { packageGateway } from "../services/packageGateway";
import { worldGateway } from "../services/worldGateway";
import { createChatGateway } from "../services/chatGateway";
import { GatewayHttpError } from "../services/authGateway";
import { t } from "../services/locale";
import { useAppUpdates } from "../services/useAppUpdates";

const props = defineProps<{ preview:boolean; theme:"light"|"dark" }>();
const manager = ref<InstanceType<typeof AppManager>>();
const inventory = ref<RunningApp[]>([]);
const installer = ref<InstanceType<typeof ActionButton>>();
const reloadApp = ref(false);
function reloadPage() { window.location.reload(); }
const emit = defineEmits<{ open:[id:"world"|"chat"]; sessionExpired:[] }>();
const chatGateway = createChatGateway({ csrfTokenProvider: () => null });
const catalogue = ref<NativeApplicationCatalogue>();
const world = ref<WorldStatus>();
const chat = ref<Pick<ChatState, "serviceStatus"> & { online:boolean; phase?:string; configured:boolean }>();
const worldError = ref(0), chatError = ref(0);
const reading = ref(false);
const worldEntry = computed(() => catalogue.value?.applications.find(item => item.id === "elysium.world"));
const missing = computed<boolean>(() => !installingWorld.value && !!catalogue.value && (!worldEntry.value || worldEntry.value.state === "packageMissing") &&
  !world.value?.enabled && !world.value?.active && !reading.value && worldError.value !== 403);
function stateText(error: number) {
  if (props.preview) return t("设计预览", "Preview");
  if (error === 403) return t("无访问权限", "Access denied");
  if (error === 401) return t("登录已过期", "Session expired");
  if (error && inBackground.value && [409, 503].includes(error)) return t("状态待确认", "Status pending");
  return error ? t("读取失败", "Unavailable") : t("读取中", "Loading");
}
const worldLabel = computed(() => {
  if (installingWorld.value) return t("正在安装", "Installing");
  if (missing.value) return t("未安装", "Not installed");
  if (!world.value) return stateText(worldError.value);
  if (world.value.active) return t("运行中", "Running");
  return world.value.enabled ? t("已启用", "Enabled") : t("已停用", "Disabled");
});
const chatLabel = computed(() => installingChat.value ? t("正在安装", "Installing") :
  !chat.value ? stateText(chatError.value) :
  chat.value.serviceStatus === "ready" ? t("运行中", "Running") : t("未就绪", "Not ready"));
const accountLabel = computed(() => {
  if (chat.value?.online) return t("QQ 在线", "QQ online");
  switch (chat.value?.phase) {
    case "preparing": return t("登录中", "Signing in");
    case "recovering": return t("正在恢复账号", "Restoring account");
    case "qr": return t("待扫码", "Scan QR code");
    case "scanned": return t("待确认", "Awaiting confirmation");
    case "expired": return t("二维码过期", "QR code expired");
    case "error": return t("登录异常", "Sign-in error");
    case "online": return t("连接中", "Connecting");
    default: return t("QQ 离线", "QQ offline");
  }
});

let active = false;
let generation = 0;
let timer: ReturnType<typeof setTimeout> | undefined;
const errorCode = (reason: unknown) => reason instanceof GatewayHttpError ? reason.status : -1;
async function refresh() {
  clearTimeout(timer);
  if (!active || props.preview || document.hidden || reading.value) return;
  const visit = generation;
  reading.value = true;
  // A restarting service can hold its status request open. Let the other
  // app report independently instead of waiting for that request to time out.
  async function load<T>(request: Promise<T>, apply: (value: T | undefined, error: number) => void) {
    let value: T | undefined, error = 0;
    try { value = await request; } catch (reason) { error = errorCode(reason); }
    if (visit === generation) apply(value, error);
  }
  await Promise.all([
    load(worldGateway.status(), (state, error) => {
      world.value = state;
      worldError.value = error;
    }),
    load(chatGateway.readState(), (state, error) => {
      chatError.value = error;
      chat.value = state && {
        serviceStatus:state.serviceStatus, phase:state.login?.phase,
        online:state.online && state.connected && state.qq.phase === "online" && !!state.qq.accountId,
        configured:!!state.model.model.trim(),
      };
    }),
  ]);
  if (visit !== generation) return;
  reading.value = false;
  if (worldError.value === 401 || chatError.value === 401) emit("sessionExpired");
  else timer = setTimeout(refresh, 15_000);
}
function refreshNow() {
  generation++;
  reading.value = false;
  void refresh();
}
const { cards, mode, ready, available, offers, checking, readingVersions, inBackground, unavailable, run, cancel, sync } =
  useAppUpdates(props.preview, missing, () => emit("sessionExpired"), refreshNow);
const installingWorld = computed(() => cards.world.job?.phase === "installing" && ![401, 403].includes(worldError.value));
const installingChat = computed(() => cards.chat.job?.phase === "installing" && ![401, 403].includes(chatError.value));
for (const id of ["world", "chat"] as const) {
  watch(() => cards[id].update?.version, (version, previous) => {
    if (previous && version && version !== previous) {
      reloadApp.value = true;
      void manager.value?.refresh();
    }
  });
}

function refreshAfterInstall() {
  // AppManager already reloads its inventory after emitting installed.
  refreshNow();
  void sync();
}

onActivated(() => {
  active = true;
  document.addEventListener("visibilitychange", refreshNow);
  refreshNow();
  const visit = generation;
  if (!props.preview) void packageGateway.readNativeApplications().then(value => {
    if (visit === generation) catalogue.value = value;
  }).catch(() => { /* Direct app reads remain available. */ });
});
onDeactivated(() => {
  active = false;
  document.removeEventListener("visibilitychange", refreshNow);
  refreshNow();
});
</script>

<template>
  <section class="ecosystem">
    <PageHeading class="page-heading">
      <div><h1>{{ t("生态", "Apps") }}</h1><p>{{ t("管理和更新路由器上的原生应用。", "Manage and update native apps.") }}</p></div>
      <div v-if="!preview" class="update-tools">
        <ActionButton ref="installer" :action="() => manager?.choose()">
          {{ t("安装应用", "Install app") }}
        </ActionButton>
        <template v-if="mode === 'queue'">
          <ActionButton :disabled="!ready || readingVersions || checking || !available.length" :action="() => run('check', available)">
            {{ checking ? t("检查中", "Checking") : t("一键检查更新", "Check all") }}
          </ActionButton>
          <ActionButton :disabled="!ready || readingVersions || checking || !offers.length" :action="() => run('install', offers)">
            {{ t("全部更新", "Update all") }}<template v-if="offers.length"> ({{ offers.length }})</template>
          </ActionButton>
        </template>
      </div>
    </PageHeading>
    <p v-if="unavailable" class="queue-note" role="alert">
      {{ t("暂时无法读取更新进度，正在重新连接。已提交的任务可能仍在运行。", "Reconnecting to check progress. Submitted updates may still be running.") }}
    </p>
    <p v-else-if="inBackground" class="queue-note" role="status">
      {{ t("关闭页面后，路由器会继续更新。请勿断电。", "Updates continue on the router after you close this page. Keep it powered on.") }}
    </p>
    <div class="native-apps">
      <OsGlass as="article" class="card native-app" aria-labelledby="world-title">
        <div class="app-info">
          <InstalledIcon class="app-card-logo" id="world" :entry="inventory.find(a => a.id === 'world')" :theme="theme" />
          <div class="app-name">
            <h2 id="world-title">Elysium World</h2>
            <span class="badge" :class="{good:world?.active && !installingWorld, warn:worldError && !missing && !installingWorld}">{{ worldLabel }}</span>
          </div>
          <p>{{ t("管理订阅、节点与代理线路", "Manage subscriptions, nodes and proxy routes") }}</p>
        </div>
        <AppUpdatePanel app="world" :preview="preview || missing" :ready="ready" :card="cards.world" @run="run($event, ['world'])" @cancel="cancel('world')">
          <button class="pill" type="button" :disabled="!preview && (worldError === 403 || missing)" @click="emit('open','world')">{{ t("打开 World", "Open World") }}</button>
        </AppUpdatePanel>
      </OsGlass>
      <OsGlass as="article" class="card native-app" aria-labelledby="chat-title">
        <div class="app-info">
          <InstalledIcon class="app-card-logo" id="chat" :entry="inventory.find(a => a.id === 'chat')" :theme="theme" />
          <div class="app-name">
            <h2 id="chat-title">Elysium Chat</h2>
            <span class="badge" :class="{good:chat?.serviceStatus === 'ready' && !installingChat, warn:chatError && !installingChat}">{{ chatLabel }}</span>
          </div>
          <p>{{ t("管理 QQ 登录、模型、人设与回复规则", "Manage QQ sign-in, models, personas and replies") }}</p>
          <small v-if="chat && !installingChat">{{ accountLabel }} · {{ chat.configured ? t("模型已配置", "Model configured") : t("尚未配置模型", "No model configured") }}</small>
        </div>
        <AppUpdatePanel app="chat" :preview="preview" :ready="ready" :card="cards.chat" @run="run($event, ['chat'])" @cancel="cancel('chat')">
          <button class="pill" type="button" :disabled="chatError === 403" @click="emit('open','chat')">{{ t("打开 Chat", "Open Chat") }}</button>
        </AppUpdatePanel>
      </OsGlass>
    </div>
    <AppManager v-if="!preview" :theme="theme" @catalog="inventory = $event" ref="manager" @installed="refreshAfterInstall" @session-expired="emit('sessionExpired')"
      @close="installer?.$el.focus()" />
    <p v-if="reloadApp" role="status">
      <button class="pill" type="button" @click="reloadPage">{{ t("刷新以加载新版应用界面", "Reload to load updated app interfaces") }}</button>
    </p>
  </section>
</template>

<style scoped>
.page-heading .pill { flex: none; white-space: nowrap; }
.page-heading { padding-bottom: 1rem; flex-wrap: wrap; }
.update-tools { display:flex; align-items:center; flex-wrap:wrap; gap:0.5rem; }
.queue-note { margin:0 0 1rem; font-size:0.875rem; }
@media (max-width: 680px) {
  .update-tools { inline-size:100%; justify-content:space-between; gap:0.375rem; }
  .update-tools .pill { padding-inline:0.75rem; min-height:44px; }
}
.native-apps {
  display: grid;
  gap: 1.25rem;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 29rem), 1fr));
  /* Match app summaries even when stacked, and let update details use the space they need. */
  grid-auto-rows: 1fr auto;
}
.native-app {
  display: grid;
  grid-row: span 2;
  grid-template-rows: subgrid;
  grid-template-columns: minmax(0, 1fr);
  align-items: start;
  gap: 1.5rem;
  min-width: 0;
}
.app-info { display: grid; grid-template-columns:auto minmax(0, 1fr); gap: 0.375rem 1rem; align-items: start; }
.app-card-logo {
  grid-row:1 / 3; align-self:center; inline-size:5.5rem; block-size:3.25rem;
  margin-inline:-0.625rem; max-inline-size:none; object-fit:contain;
}
.app-name { display: flex; align-items: center; gap: 0.5rem 0.875rem; flex-wrap: wrap; }
.ecosystem :deep(.badge.good) { color:color-mix(in srgb, var(--good) 82%, var(--os-text)); }
.app-info p, .app-info small { grid-column: 2; margin: 0; color:var(--os-muted); font-size: 0.875rem; }
@media (max-width: 680px) {
  .native-app { gap: 1rem; }
  .native-apps { gap: 1rem; }
  .app-info { column-gap: 0.75rem; }
  .app-card-logo { grid-row:1; inline-size:4.125rem; block-size:2.375rem; margin-inline:-0.5rem; }
  .app-info p,.app-info small { grid-column: 1 / -1; }
}
</style>
