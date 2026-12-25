<script setup lang="ts">
import { t } from "../services/language";
import { computed, nextTick, onBeforeUnmount, ref, useId } from "vue";
import type { ElysiumDialogElement } from "@elysium/ui";
import type { AuthSession, SystemPowerAction } from "@elysium/os-contracts";
import ActionButton from "../components/ActionButton.vue";
import OsGlass from "../components/OsGlass.vue";
import { canManageSystemPower, systemPowerErrorMessage, systemPowerGateway as gateway } from "../services/systemPowerGateway";
const props = defineProps<{ session?: AuthSession; live: boolean }>();
const writable = computed(() => props.live && canManageSystemPower(props.session));
const dialog = ref<ElysiumDialogElement>();
const confirmation = ref<SystemPowerAction>();
const pending = ref(false), message = ref("");
const heading = useId();
let pollTimer: ReturnType<typeof setTimeout> | undefined;
let closed = false;
async function ask(action: SystemPowerAction) {
  if (!writable.value || pending.value) return;
  confirmation.value = action;
  await nextTick();
  dialog.value?.show();
}
async function submit() {
  const action = confirmation.value, token = props.session?.csrfToken;
  if (!action || !token || !writable.value || pending.value) return;
  pending.value = true; message.value = t('正在提交电源请求…', 'Submitting request…');
  dialog.value?.close();
  try {
    const task = await gateway.submit(action, token);
    message.value = action === "restart" ? t('重启请求已受理，请等待设备重新启动和网络恢复。', 'Restart requested. Wait for the router and network to come back online.') : t('关机请求已受理，网络即将断开；再次使用需要手动开机。', 'Shutdown requested. Your connection will drop. Turn the device back on manually.');
    const end = Date.now() + 15_000;
    const poll = async () => {
      if (closed) return;
      try {
        const current = await gateway.readTask();
        if (current?.id === task.id && current.state === "failed") {
          message.value = t('设备未执行电源操作，请检查设备状态后重试。', 'Request not executed. Check the device and retry.'); pending.value = false; return;
        }
        if (current?.id === task.id && current.state === "dispatched") return;
      } catch { /* A reboot or shutdown may disconnect the accepted request's observer. */ }
      if (!closed && Date.now() < end) pollTimer = setTimeout(() => { void poll(); }, 1000);
    };
    if (!closed) pollTimer = setTimeout(() => { void poll(); }, 1000);
  } catch (error) { message.value = systemPowerErrorMessage(error); pending.value = false; }
}
onBeforeUnmount(() => { closed = true; if (pollTimer !== undefined) clearTimeout(pollTimer); dialog.value?.close(); });
</script>

<template>
  <OsGlass class="card system-power">
    <h2>{{ t('设备电源', 'Power') }}</h2>
    <p>{{ t('重启或关闭这台软路由会暂时中断网络。', 'Restarting or shutting down this router interrupts network access.') }}</p>
    <div class="maintenance-actions">
      <button class="pill" type="button" :disabled="!writable || pending" @click="ask('restart')">{{ t('重启设备', 'Restart') }}</button>
      <button class="pill" type="button" :disabled="!writable || pending" @click="ask('shutdown')">{{ t('关闭设备', 'Shut down') }}</button>
    </div>
    <p v-if="!live">{{ t('开发预览不执行设备电源操作。', 'Power controls are unavailable in preview.') }}</p>
    <p v-else-if="!writable">{{ t('需要系统维护权限才能操作设备电源。', 'System maintenance access is required.') }}</p>
    <p v-if="message" role="status">{{ message }}</p>
    <eu-dialog ref="dialog" dismissible @eu-close="confirmation = undefined">
      <dialog class="power-confirmation" :aria-labelledby="heading">
        <OsGlass class="card">
          <h2 :id="heading">{{ confirmation === 'shutdown' ? t('关闭设备？', 'Shut down this device?') : t('重启设备？', 'Restart this device?') }}</h2>
          <p>{{ confirmation === 'shutdown' ? t('关机后所有网络连接将断开，再次使用需要手动按下电源键。', 'All connections will close. Press the power button to turn the device back on.') : t('设备将重新启动，期间所有网络连接会暂时断开。', 'The router will restart. All connections will drop temporarily.') }}</p>
          <div class="maintenance-actions">
            <button class="pill" type="button" data-eu-close autofocus>{{ t('取消', 'Cancel') }}</button>
            <ActionButton class="primary" :action="submit" :disabled="!writable || pending">{{ confirmation === 'shutdown' ? t('确认关机', 'Confirm shutdown') : t('确认重启', 'Confirm restart') }}</ActionButton>
          </div>
        </OsGlass>
      </dialog>
    </eu-dialog>
  </OsGlass>
</template>

<style scoped>
.power-confirmation { border: 0; padding: 0; background: transparent; color: var(--os-text); width: min(480px, calc(100vw - 40px)); overflow: visible; }
.power-confirmation::backdrop { background: #0006; }
</style>
