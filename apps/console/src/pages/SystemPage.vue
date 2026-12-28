<script setup lang="ts">
import { t } from "../services/language";
import PageHeading from "../components/PageHeading.vue";
import { computed, onBeforeUnmount, ref } from "vue";
import type { AuthSession, SystemSnapshot } from "@elysium/os-contracts";
import OsGlass from "../components/OsGlass.vue";
import GlassAdjusters from "../components/GlassAdjusters.vue";
import OsSelect from "../components/OsSelect.vue";
import ActionButton from "../components/ActionButton.vue";
import UpdateSettings from "./UpdateSettings.vue";
import PowerSettings from "./PowerSettings.vue";
import TimeSettings from "./TimeSettings.vue";
import { language, localeState, timeZone, zoneLabel } from "../services/locale";
import SshSettings from "./SshSettings.vue";
import { authGateway } from "../services/authGateway";
import { readGlassPreferences } from "../services/glassPreferences";
import { pickLocalUpload } from "../services/localUploadPicker";
import type { NavigationPlacement } from "../services/interfacePreferences";
type Glass = ReturnType<typeof readGlassPreferences>;
const props = defineProps<{ tab:string; snapshot?:SystemSnapshot; theme:"light"|"dark"; placement:NavigationPlacement; glass:Glass; background:string; backgroundError:string; session?:AuthSession }>();
const emit = defineEmits<{ "update:tab":[value:string]; theme:[value:"light"|"dark"]; placement:[value:NavigationPlacement]; glass:[value:Glass]; background:[value:string]; session:[value:AuthSession] }>();
const tabs = computed(() => [
  { value: "general", label: t('常规', 'General') },
  { value: "appearance", label: t('外观', 'Appearance') },
  { value: "security", label: t('登录与安全', 'Sign-in and security') },
  { value: "time", label: t('时间与语言', 'Time and language') },
  { value: "updates", label: t('系统升级', 'System update') },
]);
const compactLabels = computed(() => [
  t("常规", "General"), t("外观", "Theme"), t("安全", "Security"), t("时间与语言", "Locale"), t("升级", "Update"),
]);
const interfaceLanguage = computed(() => language.value === "en-US" ? "English" : "简体中文");
const themeOptions = computed(() => [
  { value: "light", label: t("浅色", "Light") }, { value: "dark", label: t("深色", "Dark") },
]);
const placementOptions = computed(() => [
  { value: "left", label: t("左侧固定", "Fixed left") }, { value: "top", label: t("顶部固定", "Fixed top") },
]);
const deviceTimeZone = computed(() => zoneLabel(timeZone.value));
const host = location.hostname;
const username = ref(props.session?.username ?? "");
const password = ref(""), nextPassword = ref("");
const message = ref("");
const filePicker = ref<HTMLInputElement>();
const backgroundLoading = ref(false);
const backgroundMessage = ref("");
let backgroundReader: FileReader | undefined;
let backgroundRequest = 0;
const canSaveLogin = () => !!props.session?.csrfToken && !!password.value && !!username.value.trim() && (username.value.trim() !== props.session?.username || nextPassword.value.length >= 6);
function tab(value: string) { emit("update:tab",value); message.value = ""; }
function selectPlacement(value: string) { if (value === "left" || value === "top") emit("placement",value); }
const glassPreview = import.meta.env.DEV ? `${import.meta.env.BASE_URL}previews/glass/index.html` : "";
function cancelBackgroundRead() {
  backgroundRequest++;
  backgroundReader?.abort();
  backgroundReader = undefined;
  backgroundLoading.value = false;
}
function restoreBackground() {
  cancelBackgroundRead();
  backgroundMessage.value = "";
  emit("background", "");
}
async function chooseBackground() {
  const input = filePicker.value;
  if (!input) return;
  const request = backgroundRequest;
  try {
    const file = await pickLocalUpload("background", input);
    if (file && filePicker.value === input && request === backgroundRequest) useBackground(file);
  } catch {
    if (filePicker.value === input && request === backgroundRequest) backgroundMessage.value = t('背景图片暂时无法读取。', 'Could not read the background image.');
  }
}
function importBackground(event: Event) {
  const input = event.target as HTMLInputElement, file = input.files?.[0];
  input.value = "";
  if (file) useBackground(file);
}
function useBackground(file: File) {
  cancelBackgroundRead();
  backgroundMessage.value = "";
  if (!["image/png","image/jpeg","image/webp","image/gif"].includes(file.type) || file.size > 4 * 1024 ** 2) { backgroundMessage.value = t('请选择小于 4 MB 的 PNG、JPEG、WebP 或 GIF 图片。', 'Choose a PNG, JPEG, WebP or GIF under 4 MB.'); return; }
  const request = backgroundRequest;
  const reader = new FileReader();
  backgroundReader = reader;
  backgroundLoading.value = true;
  reader.onload = async () => {
    try {
      if (typeof reader.result !== "string") throw new Error("Image read failed");
      const image = new Image();
      image.src = reader.result;
      await image.decode();
      if (request === backgroundRequest) emit("background", reader.result);
    } catch {
      if (request === backgroundRequest) backgroundMessage.value = t('无法识别这张图片，请选择有效的图片文件。', 'Unrecognized image. Choose a valid image file.');
    } finally {
      if (request === backgroundRequest) backgroundLoading.value = false;
    }
  };
  reader.onerror = () => {
    if (request !== backgroundRequest) return;
    backgroundLoading.value = false;
    backgroundMessage.value = t('背景图片暂时无法读取。', 'Could not read the background image.');
  };
  reader.readAsDataURL(file);
}
onBeforeUnmount(cancelBackgroundRead);
async function saveLogin() {
  if (!canSaveLogin() || (nextPassword.value && nextPassword.value.length < 6)) return;
  try {
    const next = await authGateway.changeLogin({currentPassword:password.value,username:username.value.trim(),...(nextPassword.value ? {newPassword:nextPassword.value} : {})});
    message.value = t('登录设置已保存。', 'Sign-in settings saved.'); emit("session",next);
  } catch { message.value = t('保存未完成，请检查当前密码和输入。', 'Could not save. Check your current password and other fields.'); }
  finally { password.value = ""; nextPassword.value = ""; }
}
</script>

<template>
  <section class="system-page">
    <PageHeading class="page-heading"><div><h1>{{ t('系统', 'System') }}</h1><p>{{ t('查看设备设置，管理外观、登录和系统升级。', 'Manage your device, appearance, sign-in and updates.') }}</p></div></PageHeading>
    <eu-segmented class="page-tabs" :aria-label="t('系统设置分类', 'System settings')" :value="props.tab" @eu-change="tab($event.detail.value)"><button v-for="(item, index) in tabs" :key="item.value" type="button" :value="item.value" :aria-label="item.label">
        <span class="tab-full">{{ item.label }}</span><span class="tab-short">{{ compactLabels[index] }}</span>
      </button></eu-segmented>
    <div v-if="props.tab === 'general'" class="system-grid">
      <OsGlass class="card system-general">
        <h2>{{ t('设备设置', 'Device settings') }}</h2><p>{{ t('名称用于识别这台软路由。', 'This name identifies your router.') }}</p>
        <div class="form-stack">
          <label class="field">{{ t('设备名称', 'Device name') }}<input :value="snapshot?.device.hostname ?? ''" readonly :placeholder="t('等待读取', 'Loading')"></label>
          <div class="form-columns"><label class="field">{{ t('管理地址', 'Management address') }}<input :value="host" readonly></label><div class="field"><span>{{ t('网络模式', 'Network mode') }}</span><strong>{{ snapshot ? t('路由管理', 'Router') : '—' }}</strong></div></div>
          <small>{{ t('管理地址在网络页调整。', 'Change the management address in Network.') }}</small>
          <hr>
          <div class="form-columns">
            <div class="field"><span>{{ t('界面语言', 'Console language') }}</span><strong>{{ interfaceLanguage }}</strong></div>
            <div class="field"><span>{{ localeState === "browser" ? t('显示时区', 'Display time zone') : t('设备时区', 'Device time zone') }}</span><strong>{{ deviceTimeZone }}</strong></div>
          </div>
        </div>
      </OsGlass>
      <div class="system-side">
        <OsGlass class="card system-appearance-summary">
          <h2>{{ t('外观', 'Appearance') }}</h2>
          <div class="service-line"><span>{{ t('主题', 'Theme') }}</span><strong>{{ theme === 'light' ? t('浅色', 'Light') : t('深色', 'Dark') }}</strong></div>
          <div class="service-line"><span>{{ t('导航位置', 'Navigation position') }}</span><strong>{{ placement === 'left' ? t('左侧', 'Left') : t('顶部', 'Top') }}</strong></div>
          <button type="button" class="pill" @click="tab('appearance')">{{ t('调整外观', 'Customize appearance') }}</button>
        </OsGlass>
        <PowerSettings :session="session" :live="snapshot?.source === 'openwrt'" />
      </div>
    </div>
    <div v-else-if="props.tab === 'appearance'" class="system-grid">
      <OsGlass class="card form-stack" optical>
        <h2>{{ t('外观', 'Appearance') }}</h2>
        <OsSelect :label="t('主题', 'Theme')" :model-value="theme" :options="themeOptions" @update:model-value="emit('theme',$event === 'dark' ? 'dark' : 'light')" />
        <OsSelect :label="t('导航位置', 'Navigation position')" :model-value="placement" :options="placementOptions" @update:model-value="selectPlacement" />
        <h3>{{ t('液态玻璃', 'Liquid glass') }}</h3>
        <GlassAdjusters :model-value="glass" :theme="theme" @update:model-value="emit('glass', $event)" />
        <a v-if="glassPreview" class="text-action" :href="glassPreview" target="_blank" rel="noopener">{{ t('预览沉浸光感 ↗', 'Preview lighting ↗') }}</a>
      </OsGlass>
      <OsGlass class="card" optical>
        <h2>{{ t('自定义背景', 'Custom background') }}</h2>
        <p>{{ t('按图片原色显示，玻璃效果应用在卡片上。', 'Keep the original image colors with glass effects on panels.') }}</p>
        <div class="background-preview" :style="background ? {backgroundImage:`url(${JSON.stringify(background)})`} : undefined"></div>
        <button type="button" class="pill" :aria-busy="backgroundLoading" @click="chooseBackground">{{ backgroundLoading ? t('正在读取图片…', 'Reading image…') : t('上传图片', 'Upload image') }}</button>
        <button v-if="background" type="button" class="text-action" @click="restoreBackground">{{ t('恢复默认', 'Restore default') }}</button>
        <input ref="filePicker" type="file" accept="image/png,image/jpeg,image/webp,image/gif" hidden @change="importBackground">
        <p v-if="backgroundMessage || backgroundError" role="status">{{ backgroundMessage || backgroundError }}</p>
      </OsGlass>
    </div>
    <div v-else-if="props.tab === 'security'" class="system-maintenance security-grid">
      <OsGlass class="card">
        <h2>{{ t('登录与安全', 'Sign-in and security') }}</h2>
        <div class="form-stack settings-login">
          <label class="field">{{ t('用户名', 'Username') }}<input v-model="username" autocomplete="username" maxlength="64"></label>
          <label class="field">{{ t('当前密码', 'Current password') }}<input v-model="password" type="password" autocomplete="current-password"></label>
          <label class="field">{{ t('新密码', 'New password') }}<input v-model="nextPassword" type="password" autocomplete="new-password" :placeholder="t('留空则保留当前密码', 'Leave blank to keep your current password')"></label>
          <p v-if="message" role="status">{{ message }}</p>
          <ActionButton class="primary" :action="saveLogin" :disabled="!canSaveLogin() || (!!nextPassword && nextPassword.length < 6)">{{ t('保存设置', 'Save settings') }}</ActionButton>
        </div>
      </OsGlass>
      <p v-if="localeState === 'reading'" role="status">{{ t('正在读取设备设置…', 'Reading device settings…') }}</p>
      <SshSettings v-else :session="session" />
    </div>
    <TimeSettings v-else-if="props.tab === 'time'" :session="session" />
    <UpdateSettings v-else-if="props.tab === 'updates'" :session="session" />
  </section>
</template>

<style scoped>
.tab-short { display: none; }
@media (max-width: 660px) {
  .page-tabs { gap: 0.25rem; justify-content: space-between; }
  .page-tabs button { padding-inline: 0.35rem; min-width: 2.75rem; }
  .tab-short { display: inline; }
  .tab-full { display: none; }
}
</style>
