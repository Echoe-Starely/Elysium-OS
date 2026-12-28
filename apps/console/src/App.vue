<script setup lang="ts">
import { t } from "./services/language";
import { bindInteractionPolicy, bindTheme } from "@elysium/ui";
import { computed, nextTick, onBeforeUnmount, onMounted, provide, ref, shallowRef, watch } from "vue";
import type { AuthSession, SystemSnapshot, SystemStatusSnapshot } from "@elysium/os-contracts";
import OsGlass from "./components/OsGlass.vue";
import OsTabs from "./components/OsTabs.vue";
import OsNotice from "./components/OsNotice.vue";
import WorkspacePlaceholder from "./components/WorkspacePlaceholder.vue";
import ApplicationFrame from "./components/ApplicationFrame.vue";
import ThemeControl from "./components/ThemeControl.vue";
import BrandLogo from "./components/BrandLogo.vue";
import LoginPage from "./pages/LoginPage.vue";
import PrimaryNavigation from "./components/PrimaryNavigation.vue";
import HomePage from "./pages/HomePage.vue";
import NetworkPage from "./pages/NetworkPage.vue";
import { WorldPage, ChatPage } from "./services/appHost";
import { authGateway, GatewayHttpError } from "./services/authGateway";
import { loadLocale, observeDeviceZone, resetLocale } from "./services/locale";
import { systemGateway } from "./services/systemGateway";
import { clearSessionObservations, writeSessionObservation } from "./services/sessionObservations";
import { appendTrendSample, restoreTrendSamples, sampleIntervalMs, type TrendSample } from "./services/trendHistory";
import { readNavigationPlacement, writeNavigationPlacement, type NavigationPlacement } from "./services/interfacePreferences";
import { readGlassPreferences, writeGlassPreferences } from "./services/glassPreferences";
import { consoleGlassPreferences, consoleTheme } from "./integrations/elysium-ui/appearance";
import { bindWallpaperInk } from "./services/wallpaperInk";
import { applicationTabs, chatWorkspaceTab, chatWorkspaceTabs, clearWorkspace, readApplicationTab, readWorkspace, writeWorkspace } from "./services/workspacePreferences";
import { useWorkspaceNavigation } from "./services/useWorkspaceNavigation";
import "./styles/console.css";

const sections = computed(() => [
  { id:"home", label:t('首页', 'Home'), icon:"M2 10 10 3l8 7M5 9v9h10V9M9 18v-5h3v5" },
  { id:"network", label:t('网络', 'Network'), icon:"M7 2h6v6H7zM1 14h6v5H1zM13 14h6v5h-6zM10 8v3M4 14v-3h12v3" },
  { id:"ecosystem", label:t('生态', 'Apps'), icon:"M2 2h6v6H2zM12 2h6v6h-6zM2 12h6v6H2zM12 12h6v6h-6z" },
  { id:"storage", label:t('存储', 'Storage'), icon:"M2 3h16v6H2zM2 12h16v6H2zM13 6h3M13 15h3" },
  { id:"status", label:t('状态', 'Status'), icon:"M1 11h4l3-8 4 15 3-8h4" },
  { id:"system", label:t('系统', 'System'), icon:"M3 5h14M3 11h14M3 17h14M7 2v6m6 0v6m-5 0v6" },
]);
const reloading = (performance.getEntriesByType("navigation")[0] as PerformanceNavigationTiming | undefined)?.type === "reload";
const workspace = readWorkspace();
const restorationHeight = workspace ? workspace.scrollY + window.innerHeight : 0;
const route = location.hash.slice(1);
const section = ref(sections.value.some(item => item.id === route) ? route : "home");
const systemTab = ref(workspace?.systemTab ?? "general");
const restoringWorkspace = ref(!!workspace || reloading && sections.value.some(item => item.id === route));
const notice = ref<InstanceType<typeof OsNotice>>();
const restoringView = ref(!!workspace || reloading);
const placement = ref(readNavigationPlacement());
const root = ref<HTMLElement>();
const managementHost = location.hostname;
const scheme = matchMedia("(prefers-color-scheme: dark)");
const theme = ref<"light" | "dark">(scheme.matches ? "dark" : "light");
try { const saved = localStorage.getItem("elysium-os.interface.theme"); if (saved === "light" || saved === "dark") theme.value = saved; } catch { /* Preferences are optional. */ }
let appearance: ReturnType<typeof bindTheme>;
watch(theme, value => {
  appearance?.setMode(value);
  try { localStorage.setItem("elysium-os.interface.theme", value); } catch { /* Keep the selection for this session. */ }
});
function moveNavigation(value: NavigationPlacement) { placement.value = value; writeNavigationPlacement(value); }

const glass = ref(readGlassPreferences());
provide(consoleGlassPreferences, computed(() => ({
  blur:glass.value.blur, displacement:glass.value.refraction,
})));
watch(glass, value => writeGlassPreferences(value), { deep:true });
watch(() => glass.value.opacity, opacity => appearance?.update(consoleTheme(theme.value, opacity)));
const background = ref("");
const wallpaperUrl = ref<string>();
const wallpaperLayer = computed(() => wallpaperUrl.value ? `url(${JSON.stringify(wallpaperUrl.value)})` : undefined);
const wallpaperImage = computed(() => wallpaperLayer.value ?? (background.value ? `url(${JSON.stringify(background.value)})` : undefined));
let wallpaperInk:ReturnType<typeof bindWallpaperInk>|undefined;
watch(background,value=>void wallpaperInk?.update(value));
watch(theme,()=>wallpaperInk?.refresh(),{flush:"post"});
const backgroundError = ref("");
try { const saved = localStorage.getItem("elysium-console-custom-background"); if (saved?.startsWith("data:image/")) background.value = saved; } catch { /* Keep the default background. */ }
watch(background, (source, _previous, onCleanup) => {
  wallpaperUrl.value = undefined;
  const prefix = /^data:(image\/[\w.+-]+);base64,/.exec(source);
  if (!prefix) return;
  try {
    // A short URL keeps large wallpaper data out of CSS custom properties.
    const decoded = atob(source.slice(prefix[0].length));
    const bytes = new Uint8Array(decoded.length);
    for (let index = 0; index < decoded.length; index++) bytes[index] = decoded.charCodeAt(index);
    const url = URL.createObjectURL(new Blob([bytes], { type: prefix[1] }));
    wallpaperUrl.value = url;
    onCleanup(() => URL.revokeObjectURL(url));
  } catch {
    // Keep the page wallpaper visible while the cards use their transparent tint.
  }
}, { immediate: true });
function changeBackground(value: string) {
  background.value = value;
  backgroundError.value = "";
  try {
    if (value) localStorage.setItem("elysium-console-custom-background", value);
    else localStorage.removeItem("elysium-console-custom-background");
  } catch {
    backgroundError.value = value
      ? t('图片已应用，但浏览器未能保存。刷新后可能恢复为之前的背景。', 'Background applied, but this browser could not save it. It may revert on refresh.')
      : t('默认背景已恢复，但浏览器未能保存。刷新后可能恢复为之前的背景。', 'Default background restored, but this browser could not save it. It may revert on refresh.');
  }
}

const { application, requestedApplication, switchApplication, resetApplication } = useWorkspaceNavigation(root, workspace?.application ?? "console");
const networkVisible = computed(() => application.value === "console" && section.value === "network");
const opened = ref<string[]>(workspace?.opened ?? []);
const worldLabels = computed(() => [t('主页', 'Home'), t('控制面板', 'Dashboard'), t('规则', 'Rules'), t('订阅', 'Subscriptions'), t('日志', 'Logs')]);
const restoringApp = computed(() => application.value === "world" ? "world" : "chat");
const restoringAppTabs = computed(() => restoringApp.value === "chat" ? chatWorkspaceTabs :
  applicationTabs.world.map((value, index) => ({ value, label: worldLabels.value[index]! })));
const restoringAppTab = computed(() => restoringApp.value === "chat" ? chatWorkspaceTab(readApplicationTab("chat")) : readApplicationTab("world"));
const descriptions = computed<Record<string, string>>(() => ({
  home:t('查看本机状态与网络概况。', 'See your router and network at a glance.'), network:t('管理物理端口、外网线路与家庭网络。', 'Manage ports, internet connections and your home network.'),
  ecosystem:t('管理已安装的应用与服务。', 'Manage native apps and services.'), storage:t('查看系统与文件的空间占用，调整磁盘容量分配。', 'Check disk usage and adjust partition sizes.'),
  status:t('查看本机运行状态。', 'Check system health and recent activity.'), system:t('管理设备名称、外观、登录与维护设置。', 'Manage appearance, sign-in and updates.'),
}));
const tabs = computed(() => [
  {value:"console",label:t('系统界面', 'Console')}, ...opened.value.map(value => value === "world"
    ? {value,label:"World"} : {value,label:"Chat"}),
]);
function openApplication(value: string) {
  if (!opened.value.includes(value)) opened.value = [...opened.value, value];
  void switchApplication(value);
}
async function closeApplication(value: string) {
  if (requestedApplication.value === value) {
    await switchApplication("console");
    if (requestedApplication.value === value) return;
  }
  const focusInDock = document.activeElement?.closest(".os-tabs__dock");
  opened.value = opened.value.filter(item => item !== value);
  if (!opened.value.length && focusInDock) {
    await nextTick();
    root.value?.querySelector<HTMLElement>('.navigation [aria-current="page"]')?.focus({ preventScroll: true });
  }
}
const readRoute = () => {
  const name = location.hash.slice(1);
  section.value = sections.value.some(item => item.id === name) ? name : "home";
};
function navigate(name: string) {
  section.value = name;
  if (location.hash !== "#" + name) location.hash = name;
}
watch([section, application], ([value, app]) => { if (value === "status" && app === "console" && authenticated.value) void readSystem(); }, { flush: "post" });

const session = ref<AuthSession>();
const authenticating = ref(true);
const authBusy = ref(false);
const setup = ref(false);
const username = ref("Elysium");
const password = ref("");
const confirmation = ref("");
const authError = ref("");
const authUnavailable = ref(false);
const authInvalid = ref(false);
const authenticated = computed(() => !!session.value?.authenticated);
const showWorkspace = computed(() => authenticated.value || restoringWorkspace.value);
// Import once, then mount the current page synchronously inside its original KeepAlive.
// A slow response must not activate a page the user has already left.
const Pages = shallowRef<typeof import("./deferred")>();
const deferredSection = computed(() => application.value === "console" && section.value !== "home" && section.value !== "network" ? section.value : undefined);
const waitingForPages = computed(() => !!deferredSection.value && !Pages.value);
const pagesFailed = ref(false);
let loadingPages = false;
async function loadPages() {
  if (loadingPages || !waitingForPages.value) return;
  loadingPages = true;
  pagesFailed.value = false;
  try { Pages.value = await import("./deferred"); }
  catch { pagesFailed.value = true; }
  finally { loadingPages = false; }
}
watch([authenticated, waitingForPages], ([signedIn, waiting]) => {
  if (signedIn && waiting && !pagesFailed.value) void loadPages();
});
function finishRestoring() { restoringView.value = false; }
watch([section, application, systemTab], finishRestoring, {flush:"sync"});
watch([authenticated, authenticating, waitingForPages, restoringView], ([signedIn, checking, waiting, restoring], _, onCleanup) => {
  if (!restoring || !signedIn || checking || waiting) return;
  if (workspace) window.scrollTo({top:workspace.scrollY,behavior:"instant"});
  if (reloading) notice.value?.show(t('刷新成功', 'Refreshed'));
  // Data such as storage capacity can arrive after the first render. Keep the
  // saved scroll range until the panel fills it, without chasing user scrolls.
  const panel = workspace?.scrollY && root.value?.querySelector<HTMLElement>(".console-applications > .os-tabs__panel:not([hidden])");
  if (!panel || panel.offsetHeight >= restorationHeight) return finishRestoring();
  const observer = new ResizeObserver(() => {
    if (panel.offsetHeight >= restorationHeight) finishRestoring();
  });
  observer.observe(panel);
  const interaction = new AbortController();
  for (const event of ["pointerdown", "wheel", "keydown", "resize"]) {
    window.addEventListener(event, finishRestoring, {capture:true,passive:true,signal:interaction.signal});
  }
  const timeout = window.setTimeout(finishRestoring, 3500);
  onCleanup(() => { observer.disconnect(); interaction.abort(); window.clearTimeout(timeout); });
}, {flush:"post"});
function saveWorkspace() {
  if (authenticated.value) writeWorkspace({application:application.value, opened:opened.value, systemTab:systemTab.value, scrollY:restoringView.value && workspace ? workspace.scrollY : window.scrollY});
}
watch([application, opened, systemTab], saveWorkspace, {deep:true,flush:"sync"});
const preview = computed(() => import.meta.env.DEV && session.value?.csrfToken === "development-csrf");
// Gateway snapshots and trend windows are replaced as a whole on each read.
const snapshot = shallowRef<SystemSnapshot>();
const status = shallowRef<SystemStatusSnapshot>();
const samples = shallowRef<TrendSample[]>([]);
const observationGeneration = ref(0);
const sampleError = ref("");
let poll: number | undefined;
let readingRevision: number | undefined;
let sessionRevision = 0;
async function readSystem() {
  const revision = sessionRevision;
  if (readingRevision === revision || !session.value?.capabilities.includes("system.read")) return;
  readingRevision = revision;
  const statusRequested = section.value === "status" && application.value === "console";
  try {
    const [metrics, checks] = await Promise.allSettled([
      systemGateway.readSnapshot(),
      statusRequested ? systemGateway.readStatus() : Promise.resolve(undefined),
    ]);
    if (revision !== sessionRevision) return;
    if ([metrics, checks].some(result => result.status === "rejected" && result.reason instanceof GatewayHttpError && [401, 403].includes(result.reason.status))) {
      const current = await authGateway.readSession();
      if (revision === sessionRevision) {
        sampleError.value = t('暂时无法读取已授权的状态。', 'Could not read the authorized status.');
        setSession(current, false);
      }
      return;
    }
    if (metrics.status === "fulfilled") {
      const data = metrics.value;
      const sameSource = (snapshot.value?.source ?? "openwrt") === data.source;
      snapshot.value = data;
      observeDeviceZone(data.device.timeZone);
      const next = appendTrendSample(sameSource ? samples.value : [], data);
      if (next !== samples.value) {
        samples.value = next;
        if (data.source === "openwrt") writeSessionObservation("trend", session.value, next);
      }
    }
    if (statusRequested) status.value = checks.status === "fulfilled" ? checks.value : undefined;
    sampleError.value = metrics.status === "rejected" || statusRequested && checks.status === "rejected" ? t('部分状态暂时无法读取。', 'Some status data is unavailable.') : "";
  } catch { if (revision === sessionRevision) sampleError.value = t('系统状态暂时无法读取。', 'System status is unavailable.'); }
  finally {
    if (readingRevision === revision) readingRevision = undefined;
    // Opening Status during the background metrics request must also fetch checks.
    if (revision === sessionRevision && !statusRequested && section.value === "status"
      && application.value === "console" && !document.hidden) void readSystem();
  }
}
function setSession(value?: AuthSession, fetchImmediately = true) {
  const previous = session.value;
  const changedOwner = previous?.authenticated && (
    previous.username !== value?.username || previous.csrfToken !== value?.csrfToken
    || previous.expiresAt !== value?.expiresAt || previous.capabilities.includes("system.read") !== value?.capabilities.includes("system.read"));
  if (!value?.authenticated || !value.capabilities.includes("system.read") || changedOwner) {
    resetLocale();
    clearSessionObservations();
    samples.value = []; snapshot.value = undefined; status.value = undefined; sampleError.value = "";
  } else if (!previous?.authenticated) {
    samples.value = restoreTrendSamples(value);
  }
  if (changedOwner) observationGeneration.value++;
  sessionRevision++;
  session.value = value;
  if (poll !== undefined) window.clearInterval(poll);
  if (value?.authenticated) {
    restoringWorkspace.value = false;
    saveWorkspace();
    if ((!previous?.authenticated || changedOwner) && value.capabilities.includes("system.read")) void loadLocale();
    if (fetchImmediately) void readSystem();
    poll = window.setInterval(() => { if (!document.hidden) void readSystem(); }, sampleIntervalMs);
  } else {
    finishRestoring();
    restoringWorkspace.value = false;
    clearWorkspace();
    resetApplication(); opened.value = [];
  }
}
async function initialize() {
  authenticating.value = true;
  authUnavailable.value = false; authError.value = ""; authInvalid.value = false;
  try {
    const value = await authGateway.readSession();
    setSession(value);
    if (!value.authenticated) setup.value = await authGateway.readSetup();
  } catch { authError.value = t('无法读取本机管理会话，请确认设备连接正常。', 'Could not check the session. Check your connection to the router.'); authUnavailable.value = true; }
  finally { authenticating.value = false; }
}
async function signIn() {
  if (authBusy.value) return;
  authBusy.value = true; authError.value = ""; authInvalid.value = false;
  let passwordWasSet = false;
  try {
    if (setup.value) {
      if (password.value.length < 6 || password.value !== confirmation.value) { authInvalid.value = true; throw new Error(t('请核对密码，两次输入需要一致且至少为 6 个字符。', 'Passwords must match and be at least 6 characters long.')); }
      await authGateway.setInitialPassword(password.value, confirmation.value);
      passwordWasSet = true;
      username.value = "Elysium";
      setSession(await authGateway.login("Elysium", password.value));
      setup.value = false;
    } else setSession(await authGateway.login(username.value.trim(), password.value));
    if (!session.value?.authenticated) { authError.value = t('用户名或密码不正确，请重试。', 'Incorrect username or password. Try again.'); authInvalid.value = true; }
  } catch (error) {
    if (passwordWasSet) {
      setup.value = false;
      authError.value = t('密码已设置，请用刚设置的密码登录。', 'Password set. Sign in with your new password.');
    } else if (error instanceof GatewayHttpError && error.code === "invalid_credentials") {
      authInvalid.value = true;
      authError.value = t('用户名或密码不正确，请重试。', 'Incorrect username or password. Try again.');
    } else if (error instanceof GatewayHttpError && error.code === "invalid_password") {
      authInvalid.value = true;
      authError.value = t('请核对密码，两次输入需要一致且至少为 6 个字符。', 'Passwords must match and be at least 6 characters long.');
    } else {
      authError.value = error instanceof TypeError || error instanceof DOMException
        ? t('本机登录服务暂时不可用，请稍后重试。', 'Sign-in is temporarily unavailable. Try again later.')
        : error instanceof Error ? error.message : t('登录失败，请稍后再试。', 'Sign-in failed. Try again later.');
    }
  }
  finally { password.value = ""; confirmation.value = ""; authBusy.value = false; }
}
async function signOut() {
  if (authBusy.value) return;
  authBusy.value = true;
  try { setSession(await authGateway.logout()); } catch { authError.value = t('暂时无法退出登录。', 'Could not sign out. Try again.'); }
  finally { authBusy.value = false; }
}
let interaction: ReturnType<typeof bindInteractionPolicy> | undefined;
// Touch browsers may defer :active until after touchend. Keep the visual
// feedback on the control itself, without intercepting taps or scrolling.
let held: { target: Element; pointer: number } | undefined;
function releaseTouch(event?: PointerEvent) {
  if (!held || (event && event.pointerId !== held.pointer)) return;
  held.target.removeAttribute("data-touch-pressed");
  held = undefined;
}
function beginTouch(event: PointerEvent) {
  if (event.pointerType !== "touch" || !event.isPrimary) return;
  releaseTouch();
  const target = event.target instanceof Element && event.target.closest("button:enabled,a[href],summary");
  if (!target || target.getAttribute("aria-disabled") === "true") return;
  held = { target, pointer: event.pointerId };
  target.setAttribute("data-touch-pressed", "");
}
function clearTouch() { releaseTouch(); }
function refreshVisibleSystem() {
  if (document.hidden) clearTouch();
  if (!document.hidden) void readSystem();
}
onMounted(() => {
  appearance = bindTheme(root.value!, consoleTheme(theme.value, glass.value.opacity));
  interaction = bindInteractionPolicy(root.value!, {
    contextMenu: false,
    selection: "editable-only",
    editableSelector: ".ssh-settings code,input:not([readonly]):not([disabled]), textarea:not([readonly]):not([disabled]), [contenteditable]:not([contenteditable='false'])",
  });
  wallpaperInk = bindWallpaperInk(root.value!);
  void wallpaperInk.update(background.value);
  window.addEventListener("hashchange", readRoute);
  window.addEventListener("pagehide", saveWorkspace);
  window.addEventListener("blur", clearTouch);
  window.addEventListener("pointerup", releaseTouch, true);
  window.addEventListener("pointercancel", releaseTouch, true);
  document.addEventListener("visibilitychange", refreshVisibleSystem);
  // Explicit secondary deep links can fetch the module alongside the session.
  if (waitingForPages.value) void loadPages();
  else if (workspace) window.scrollTo({top:workspace.scrollY,behavior:"instant"});
  void initialize();
});
onBeforeUnmount(() => {
  document.removeEventListener("visibilitychange", refreshVisibleSystem);
  window.removeEventListener("pagehide", saveWorkspace);
  window.removeEventListener("blur", clearTouch);
  window.removeEventListener("pointerup", releaseTouch, true);
  window.removeEventListener("pointercancel", releaseTouch, true);
  clearTouch();
  interaction?.dispose();
  wallpaperInk?.dispose();
  appearance?.dispose(); if (poll !== undefined) window.clearInterval(poll);
  window.removeEventListener("hashchange", readRoute); sessionRevision++;
});
</script>

<template>
  <main ref="root" class="console" :class="{ 'console--wallpaper':background && showWorkspace, 'console--login':!showWorkspace }"
    @pointerdown.capture="beginTouch"
    :data-world-wallpaper-effects="(glass.blur > 0 || glass.refraction > 0) && (!background || !!wallpaperUrl) || undefined"
    :style="{ '--console-wallpaper-image': wallpaperLayer, '--world-wallpaper-blur': `${glass.blur}px` }">
    <div v-if="background && showWorkspace" class="console-wallpaper" :style="{ backgroundImage: wallpaperImage }" aria-hidden="true"></div>
    <LoginPage v-if="!showWorkspace" v-model:username="username" v-model:password="password" v-model:confirmation="confirmation" :theme="theme" :setup="setup" :checking="authenticating" :busy="authBusy" :unavailable="authUnavailable" :invalid="authInvalid" :error="authError" @submit="signIn" @retry="initialize" @theme="theme = $event" />
    <OsNotice ref="notice" />

    <OsTabs v-if="showWorkspace" :theme="theme" :model-value="requestedApplication" :presented-value="application" :items="tabs" @update:model-value="switchApplication" class="console-applications" :style="restoringView && workspace?.scrollY && !waitingForPages && !authUnavailable ? {minHeight:`${restorationHeight}px`} : undefined" :label="t('已打开的应用', 'Open apps')" :inert="authenticating || undefined" :aria-busy="authenticating" dock>
      <template #console>
        <div :class="['console-layout', 'console-layout--' + placement]">
          <OsGlass as="aside" class="navigation" data-workspace-navigation optical>
            <div class="navigation-content">
              <button class="brand" type="button" @click="navigate('home')"><BrandLogo /><strong>Elysium OS</strong></button>
              <p v-if="placement === 'left'" class="navigation-caption">{{ t('家庭网络', 'Home network') }}</p>
              <PrimaryNavigation :items="sections" :active="section" :placement="placement" @navigate="navigate" />
              <div class="navigation-actions">
                <ThemeControl v-if="placement === 'top'" :theme="theme" @theme="theme = $event" />
                <div class="account">
                  <div v-if="placement === 'left'" class="device-label">
                    <strong>{{ snapshot?.device.hostname ?? 'Elysium' }}<template v-if="snapshot"> · {{ snapshot.device.model }}</template></strong>
                    <small>{{ t('本机管理', 'Local address') }} <bdi>{{ managementHost }}</bdi></small>
                  </div>
                  <button type="button" class="text-action" :disabled="authBusy || !authenticated" @click="signOut">{{ placement === 'left' ? t('退出登录', 'Sign out') : t('退出', 'Sign out') }}</button>
                </div>
              </div>
            </div>
          </OsGlass>
          <div class="console-page">
            <div v-if="placement === 'left'" class="console-toolbar">
              <span>{{ t('本机管理 ·', 'Local management ·') }} {{ managementHost }}</span>
              <ThemeControl :theme="theme" @theme="theme = $event" />
            </div>
            <WorkspacePlaceholder v-if="!authenticated" :title="sections.find(item => item.id === section)!.label" :description="descriptions[section]!" :checking="authenticating" :error="authError" @retry="initialize" />
            <template v-else>
            <p v-if="authError" role="alert">{{ authError }}</p>
            <KeepAlive><HomePage v-if="section === 'home'" :snapshot="snapshot" :samples="samples" :error="sampleError" @navigate="navigate" /></KeepAlive>
            <NetworkPage :key="'NetworkPage-' + observationGeneration" v-show="section === 'network'" :visible="networkVisible" :snapshot="networkVisible ? snapshot : undefined" :writable="!!session?.capabilities.includes('network.write')" />
            <WorkspacePlaceholder v-if="waitingForPages" :title="sections.find(item => item.id === section)!.label" :description="descriptions[section]!" :checking="!pagesFailed"
              :error="t('页面加载失败，请检查网络后重试。如果系统刚升级，请先保存其他页面的更改，再刷新浏览器。', 'Could not load this page. Check your connection and try again. If the system just updated, save changes on other pages before reloading the browser.')"
              @retry="loadPages" />
            <template v-if="Pages">
              <KeepAlive :key="'Ecosystem-' + observationGeneration"><Pages.EcosystemPage :theme="theme" v-if="deferredSection === 'ecosystem'" :preview="preview" @open="openApplication" @session-expired="initialize" /></KeepAlive>
              <KeepAlive :key="'Storage-' + observationGeneration"><Pages.StoragePage v-if="deferredSection === 'storage'" :snapshot="snapshot" :session="session" @session-expired="initialize" /></KeepAlive>
              <KeepAlive :key="'Status-' + observationGeneration"><Pages.StatusPage :visible="deferredSection === 'status'" @refresh="readSystem" v-if="deferredSection === 'status'" :snapshot="snapshot" :status="status" :samples="samples" :error="sampleError" /></KeepAlive>
              <KeepAlive :key="'System-' + observationGeneration"><Pages.SystemPage v-if="deferredSection === 'system'" v-model:tab="systemTab" :snapshot="snapshot" :theme="theme" :placement="placement" :glass="glass" :background="background" :background-error="backgroundError" :session="session" @theme="theme = $event" @placement="moveNavigation" @glass="glass = $event" @background="changeBackground" @session="setSession" /></KeepAlive>
            </template>
            <footer v-if="preview" class="preview-note">{{ t('开发预览 · 模拟数据', 'Development preview · Sample data') }}</footer>
            </template>
          </div>
        </div>
      </template>
      <template #world><WorldPage :key="'WorldPage-' + observationGeneration" v-if="authenticated" :visible="application === 'world'" :theme="theme" :session="session" :preview="preview" @theme="theme = $event" @close="closeApplication('world')" @session-expired="initialize" /></template>
      <template #chat><ChatPage :key="'ChatPage-' + observationGeneration" v-if="authenticated" :visible="application === 'chat'" :theme="theme" :csrf-token="session?.csrfToken" @theme="theme = $event" @close="closeApplication('chat')" /></template>
      <template #before-panels>
        <ApplicationFrame v-if="!authenticated && application !== 'console'" :data-workspace-panel="application" :model-value="restoringAppTab" :tabs="restoringAppTabs" :name="restoringApp === 'world' ? 'Elysium World' : 'Elysium Chat'" :app-id="restoringApp" :theme="theme" @theme="theme = $event" @close="closeApplication(restoringApp)">
          <template v-for="item in restoringAppTabs" :key="item.value" #[item.value]><WorkspacePlaceholder :title="item.label" description="" :checking="authenticating" :error="authError" @retry="initialize" /></template>
        </ApplicationFrame>
      </template>
    </OsTabs>
  </main>
</template>
