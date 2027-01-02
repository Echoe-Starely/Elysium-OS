<script setup lang="ts">
import { computed, nextTick, ref, watch } from "vue";
import { sessionNumber, type PortDraft } from "../services/networkUplinks";
import { t } from "../services/language";

const props = defineProps<{ port: PortDraft; disabled: boolean; probing?: boolean; protectedLine?: boolean; canTest?: boolean }>();
const expanded = ref(!!props.probing);
const shown = ref(false);
const toggle = ref<HTMLButtonElement>();
const extraHeading = ref<HTMLElement>();
const placeholder = computed(() => props.port.saved?.connection === "pppoe" && props.port.saved.interfaceName
  && !props.port.credentials.username && !props.port.credentials.password ? t("留空保留原设置", "Leave blank to keep") : undefined);
watch(() => props.port, () => { shown.value = false; expanded.value = !!props.probing; });
watch(() => props.probing, active => { if (active) expanded.value = true; });
watch(() => props.port.extra.length, count => {
  if (expanded.value) void nextTick(() => (count ? extraHeading : toggle).value?.focus());
});
function remove() {
  if (!props.disabled) props.port.extra.splice(0);
}
</script>

<template>
  <div class="dial-sessions">
    <div class="dial-session">
      <div class="network-credentials-stack">
        <label class="field">{{ t('拨号账号', 'PPPoE account') }}
          <input v-model="port.credentials.username" autocomplete="off" :disabled="disabled || protectedLine" :placeholder="placeholder">
        </label>
        <div class="field">
          <label for="pppoe-password">{{ t('密码', 'Password') }}</label>
          <div class="password-field">
            <input id="pppoe-password" v-model="port.credentials.password"
              :type="shown ? 'text' : 'password'" autocomplete="new-password" :disabled="disabled || protectedLine" :placeholder="placeholder">
            <button class="text-action" type="button" :aria-pressed="shown" :disabled="protectedLine" @click="shown = !shown">
              {{ shown ? t('隐藏', 'Hide') : t('显示', 'Show') }}
            </button>
          </div>
        </div>
      </div>
      <div class="dial-heading">
        <p class="field-note">{{ port.extra.length ? t("主线中断时自动尝试恢复连接。", "The primary reconnects automatically if it drops.") : t("线路中断时自动尝试恢复连接。", "Automatically reconnect if the link drops.") }}</p>
        <button v-if="canTest || probing || port.extra.length" ref="toggle" class="text-action" type="button" :aria-expanded="expanded" @click="expanded = !expanded">
          {{ expanded ? t('收起单线多拨', 'Hide extra PPPoE sessions') : probing ? t('查看多拨检测进度 ›', 'View test progress ›') : t('单线多拨 ›', 'Additional PPPoE sessions ›') }}
        </button>
      </div>
      <p v-if="expanded && canTest && !probing">{{ t("先用已保存的账号检测两路能否同时上网。检测通过后，可在 2 分钟内应用一次。", "Test two sessions with the saved login first. After a successful test, apply once within 2 minutes.") }}</p>
    </div>
    <div v-if="expanded && port.extra.length" class="dial-session">
      <div class="dial-heading">
        <h3 ref="extraHeading" tabindex="-1">{{ t("拨号 ", "Session ") + port.extra.map(item => sessionNumber(item.id)).join(t("、", ", ")) }}</h3>
        <button class="text-action" type="button" :disabled="disabled" @click="remove">
          {{ port.extra.length > 1 ? t("移除本端口所有副拨", "Remove all extra sessions on this port") : t("移除副拨", "Remove extra session") }}
        </button>
      </div>
      <p v-if="port.extra[0].saved">{{ t("更改主线或线路策略前，请先移除所有副拨并应用更改。", "Remove all extra sessions and apply before changing the primary or its policy.") }}</p>
      <p v-else>{{ t("第二路沿用主线账号。请在检测通过后 2 分钟内选择线路策略并应用。", "The second session uses the primary login. Choose a policy and apply within 2 minutes of the test.") }}</p>
    </div>
    <div v-if="expanded && (canTest || probing)" class="dial-actions">
      <slot />
    </div>
  </div>
</template>

<style scoped>
.dial-sessions { grid-column: 1 / -1; min-width: 0; }
.dial-session { display: grid; gap: 8px; grid-template-columns: minmax(0, 1fr); }
.dial-session + .dial-session { border-top: 1px solid var(--os-divider); margin-top: 16px; padding-top: 12px; }
.dial-heading .field-note { margin-top: 0; }
.dial-session > p { color: var(--os-muted); font-size: 13px; line-height: 1.6; }
.dial-heading { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 4px 8px; }
.dial-actions { margin-top: 16px; display: flex; align-items: center; flex-wrap: wrap; gap: 12px; }
.network-credentials-stack { grid-template-columns: minmax(0, 1fr); }
.network-credentials-stack input::placeholder { color: var(--os-muted); opacity: 1; }
.network-credentials-stack .field + .field { margin-top: 0; }
@media (width > 720px) {
  .network-credentials-stack { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 20px; }
}
</style>
