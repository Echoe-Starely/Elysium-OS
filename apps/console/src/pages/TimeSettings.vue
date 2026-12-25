<script setup lang="ts">
import { computed, onMounted, onActivated, onDeactivated, onBeforeUnmount, ref, watch } from "vue";
import type { AuthSession, SystemLanguage, SystemLocaleChange } from "@elysium/os-contracts";
import ActionButton from "../components/ActionButton.vue";
import OsGlass from "../components/OsGlass.vue";
import OsSelect from "../components/OsSelect.vue";
import { GatewayHttpError } from "../services/authGateway";
import { language, timeZone, zoneLabel, formatDateTime, t, loadLocale, saveLocale, localeState } from "../services/locale";
import { SYSTEM_TIME_ZONES } from "../services/localeGateway";

const props = defineProps<{ session?: AuthSession }>();
const selectedLanguage = ref<SystemLanguage>(language.value);
const selectedZone = ref(timeZone.value || "");
const now = ref(new Date());
const busy = ref(false);
const message = ref("");
const browserOnly = computed(() => localeState.value === "browser");
const writable = computed(() => browserOnly.value || (localeState.value === "device" &&
  props.session?.authenticated && !!props.session.csrfToken && props.session.capabilities.includes("system.update.write")));
const zones = computed(() => {
  const options = SYSTEM_TIME_ZONES.map(value => ({value: String(value), label: zoneLabel(value)}));
  const old = timeZone.value || "";
  if (!options.some(o => o.value === old)) options.unshift({ value:old, label:old || t("保持现有时区", "Keep current zone") });
  return options;
});
const languages = [{ value:"zh-CN", label:"简体中文" }, { value:"en-US", label:"English" }];
const changes = computed(() => {
  const result: SystemLocaleChange = {};
  if (selectedLanguage.value !== language.value) result.language = selectedLanguage.value;
  if (selectedZone.value && selectedZone.value !== timeZone.value) result.timeZone = selectedZone.value;
  return result;
});
const dirty = computed(() => Object.keys(changes.value).length > 0);
watch(language, (value, previous) => {
  if (busy.value || selectedLanguage.value === previous) selectedLanguage.value = value;
});
watch(timeZone, (value, previous) => {
  if (busy.value || selectedZone.value === (previous || "")) selectedZone.value = value || "";
});
async function reload() {
  if (busy.value) return;
  message.value = "";
  await loadLocale();
  selectedLanguage.value = language.value;
  selectedZone.value = timeZone.value || "";
}
watch([selectedZone, selectedLanguage], () => { message.value = ""; }, { flush:"sync" });
function chooseLanguage(value: string) {
  if (value === "en-US" || value === "zh-CN") selectedLanguage.value = value;
}
let clock: number | undefined;
function start() {
  if (clock !== undefined) return;
  now.value = new Date();
  clock = window.setInterval(() => { now.value = new Date(); }, 1000);
}
function stop() { window.clearInterval(clock); clock = undefined; }
onMounted(start);
onActivated(start);
onDeactivated(stop);
onBeforeUnmount(stop);
async function save() {
  if (!dirty.value || busy.value || !writable.value) return;
  busy.value = true;
  message.value = "";
  try {
    await saveLocale(changes.value, props.session?.csrfToken);
    message.value = browserOnly.value ? t("已保存在此浏览器中。", "Saved in this browser.") : t("设备设置已保存。", "Device settings saved.");
  } catch (error) {
    const code = error instanceof GatewayHttpError ? error.status : 0;
    message.value = code === 409 ? t("设备正在执行维护，请稍后重试。", "Maintenance is in progress. Try again later.") :
      code === 401 || code === 403 ? t("请重新登录并确认系统维护权限。", "Sign in again with system maintenance access.") :
      t("无法确认更改，请重新读取设置。", "Could not verify the change. Reload the settings.");
  } finally { busy.value = false; }
}
</script>

<template>
  <OsGlass class="card locale-card">
    <div class="card-head">
      <h2>{{ t("时间与语言", "Time and language") }}</h2>
      <ActionButton v-if="localeState === 'device'" :action="reload" :disabled="busy">{{ dirty ? t("放弃更改并重新读取", "Discard changes and reload") : t("重新读取", "Reload") }}</ActionButton>
      <span v-if="browserOnly" class="badge">{{ t("仅此浏览器", "This browser only") }}</span>
    </div>
    <p v-if="localeState === 'reading'" role="status">{{ t("正在读取设备设置…", "Reading device settings…") }}</p>
    <div v-else-if="localeState === 'failed'" class="maintenance-actions">
      <p role="alert">{{ t("无法读取时间与语言设置。", "Time and language settings are unavailable.") }}</p>
      <ActionButton :action="reload">{{ t("重新读取", "Retry") }}</ActionButton>
    </div>
    <div v-else class="form-stack">
      <p v-if="browserOnly">{{ t("当前固件只支持更改此浏览器的显示偏好，路由器时区保持不变。", "This firmware only supports browser preferences. The router’s time zone will stay unchanged.") }}</p>
      <div class="form-columns">
        <OsSelect :label="t('界面语言', 'Console language')" :model-value="selectedLanguage" :options="languages"
          :disabled="busy || !writable" @update:model-value="chooseLanguage" />
        <OsSelect :label="browserOnly ? t('显示时区', 'Display time zone') : t('设备时区', 'Device time zone')" v-model="selectedZone" :options="zones" :disabled="busy || !writable" />
      </div>
      <div class="service-line"><span>{{ t("当地时间预览", "Local time preview") }}</span>
        <time :datetime="now.toISOString()">{{ formatDateTime(now, selectedZone) }}</time>
      </div>
      <div v-if="writable" class="maintenance-actions">
        <ActionButton class="primary" :action="save" :disabled="busy || !dirty">{{ t("保存设置", "Save settings") }}</ActionButton>
        <span role="status">{{ message }}</span>
      </div>
      <p v-else>{{ t("更改设置需要系统维护权限。", "System maintenance access is required to change settings.") }}</p>
    </div>
  </OsGlass>
</template>

<style scoped>
.locale-card { max-inline-size: 56rem; }
.locale-card .form-stack { margin-top: 1rem; }
.locale-card time { font-variant-numeric: tabular-nums; text-align: end; }
@media (max-width: 680px) {
  .locale-card .form-columns { grid-template-columns: minmax(0, 1fr); }
  .locale-card .service-line { flex-wrap: wrap; gap: 0.5rem; }
}
</style>
