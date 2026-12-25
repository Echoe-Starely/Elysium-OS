<script setup lang="ts">
import { t } from "../services/language";
import { computed, ref, watch } from "vue";
import type { AuthSession, SystemSshChange, SystemSshStatus } from "@elysium/os-contracts";
import ActionButton from "../components/ActionButton.vue";
import OsGlass from "../components/OsGlass.vue";
import { requestSystemSsh } from "../services/systemSshGateway";

const props = defineProps<{ session?: AuthSession }>();
const status = ref<SystemSshStatus>();
const message = ref(""), busy = ref(false);
const writable = computed(() => props.session?.authenticated && !!props.session.csrfToken
  && props.session.capabilities.includes("system.update.write"));
const passwordSupported = computed(() => status.value?.mode !== undefined);
const configured = computed(() => status.value?.mode === "webPassword" || status.value?.mode === "keyOnly");
const passwordActive = computed(() => status.value?.enabled && status.value.mode === "webPassword");
const destination = "ssh root@" + location.hostname.replace(/^\[|\]$/g, "");
let generation = 0;

async function update(change?: SystemSshChange) {
  if (!props.session?.authenticated || (change && (!writable.value || busy.value))) return;
  const token = props.session.csrfToken;
  const current = ++generation;
  busy.value = true;
  message.value = "";
  try {
    const next = await requestSystemSsh(change, token ?? undefined);
    if (generation !== current) return;
    status.value = next;
    if (change && (next.enabled !== change.enabled ||
      (change.enabled && next.mode !== "webPassword") || (!change.enabled && configured.value))) {
      message.value = t("设备返回的状态与设置不一致，请刷新状态。", "The reported status differs from the requested setting. Refresh to check.");
    } else if (change) {
      message.value = next.enabled ? t('设置已保存。', 'Settings saved.') : t('SSH 已关闭。', 'SSH disabled.');
    }
  } catch (error) {
    if (generation !== current) return;
    status.value = undefined;
    message.value = error instanceof Error && error.name === "Error" ? error.message : t('未能确认 SSH 状态，请刷新状态。', 'Could not verify SSH status. Refresh to try again.');
  } finally {
    if (generation === current) busy.value = false;
  }
}

watch(() => props.session?.csrfToken, () => {
  ++generation;
  busy.value = false;
  status.value = undefined;

  message.value = "";
  void update();
}, { immediate: true });

</script>

<template>
  <OsGlass class="card ssh-settings">
    <h2>{{ t('局域网 SSH', 'LAN SSH') }}</h2>
    <template v-if="status">
      <div class="service-line"><span>{{ status.enabled ? t('已开启 · 端口 22', 'Enabled · Port 22') : configured ? t('已配置 · 监听异常', 'Configured · Listener unavailable') : t('已关闭', 'Off') }}</span></div>
      <p v-if="passwordActive">{{ t('在局域网电脑上运行以下命令，按提示输入网页登录密码。', 'Run this command on a computer on your LAN, then enter your web sign-in password.') }}<code>{{ destination }}</code></p>
      <p v-else-if="status.enabled">{{ t('设备已启用仅密钥登录。', 'This device currently requires a key to sign in.') }}<code>{{ destination }}</code></p>
      <p v-else-if="configured" role="status">{{ t('未检测到符合配置的局域网 SSH 服务。重启后仍可能启用，可关闭 SSH 取消配置。', 'The LAN listener does not match the saved configuration. SSH may start after reboot. Disable SSH to clear the setting.') }}</p>
      <p v-else-if="passwordSupported">{{ t('开启后，可在局域网用软路由的网页登录密码连接。', 'Enable SSH to connect from your LAN with your web sign-in password.') }}</p>
      <p v-else>{{ t('此版本不支持通过网页登录密码开启 SSH。', 'This version cannot enable SSH with your web sign-in password.') }}</p>
      <template v-if="writable">
        <div class="maintenance-actions">
          <ActionButton v-if="passwordSupported && !passwordActive" class="primary" :action="() => update({ enabled: true, mode: 'webPassword' })" :disabled="busy">{{ status.mode === "keyOnly" ? t('启用密码登录', 'Enable password sign-in') : t('开启 SSH', 'Enable SSH') }}</ActionButton>
          <ActionButton v-if="status.enabled || configured" :action="() => update({ enabled: false })" :disabled="busy">{{ t('关闭 SSH', 'Disable SSH') }}</ActionButton>
        </div>
      </template>
      <p v-else>{{ t('需要系统维护权限才能更改 SSH 设置。', 'System maintenance access is required to change SSH settings.') }}</p>
    </template>
    <p v-else-if="busy">{{ t('正在读取 SSH 状态…', 'Reading SSH status…') }}</p>
    <p v-if="message" role="status">{{ message }}</p>
    <ActionButton v-if="(!status || (configured && !status.enabled)) && !busy && session?.authenticated" :action="() => update()">{{ t('刷新状态', 'Refresh status') }}</ActionButton>
  </OsGlass>
</template>

<style scoped>
.ssh-settings code {
  display: block;
  margin-block: 1rem;
  padding: 0.75rem 1rem;
  border-radius: 12px;
  background: var(--control-fill);
  color: var(--os-text);
  overflow-wrap: anywhere;
  user-select: text;
}
</style>
