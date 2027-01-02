<script setup lang="ts">
import { computed, nextTick, ref, watch } from "vue";
import { addSession, sessionNumber, type PortDraft } from "../services/networkUplinks";
import { t } from "../services/language";
import OsSelect from "./OsSelect.vue";

const props = defineProps<{ port: PortDraft; disabled: boolean; probing?: boolean }>();
const expanded = ref(!!props.probing);
const shown = ref<Record<string, boolean>>({});
const sessions = computed(() => expanded.value ? [props.port, ...props.port.extra] : [props.port]);
const accountOptions = computed(() => [
  { value: "reuse", label: t("复制本线账号和密码", "Copy first account and password") },
  { value: "custom", label: t("单独设置", "Separate account") },
]);
const saved = computed(() => ({ value: "saved", label: t("保留现有账号", "Keep saved account") }));
const placeholder = computed(() => props.port.saved?.connection === "pppoe" && props.port.saved.interfaceName
  && !props.port.credentials.username && !props.port.credentials.password ? t("留空保留原设置", "Leave blank to keep") : undefined);
watch(() => props.port, () => { shown.value = {}; expanded.value = !!props.probing; });
watch(() => props.probing, active => { if (active) expanded.value = true; });
const add = ref<HTMLButtonElement>();
function remove(index: number) {
  const [removed] = props.port.extra.splice(index, 1);
  delete shown.value[removed.id];
  void nextTick(() => add.value?.focus());
}
function switchAccount(session: PortDraft["extra"][number], value: string) {
  if (value !== "reuse" && value !== "custom" && value !== "saved") return;
  session.account = value;
  session.credentials = { username: "", password: "" };
  delete shown.value[session.id];
}
function create() {
  addSession(props.port);
  const last = props.port.extra.at(-1);
  if (last) void nextTick(() => document.getElementById("dial-" + sessionNumber(last.id))?.focus());
}
</script>

<template>
  <div class="dial-sessions">
    <div v-for="(session, index) in sessions" :key="session.id" class="dial-session">
      <template v-if="index">
        <div class="dial-heading">
          <h3 :id="'dial-' + sessionNumber(session.id)" tabindex="-1">{{ t('拨号 ', 'Session ') + sessionNumber(session.id) }}</h3>
          <button class="text-action" type="button" :disabled="disabled" :aria-label="t('移除拨号 ', 'Remove session ') + sessionNumber(session.id)"
            @click="remove(index - 1)">{{ t('移除', 'Remove') }}</button>
        </div>
        <OsSelect :label="t('拨号账号', 'PPPoE account')" :model-value="session.account"
          :options="session.saved ? [saved, ...accountOptions] : accountOptions" :disabled="disabled"
          @update:model-value="switchAccount(session, $event)" />
        <p v-if="session.account === 'reuse'">{{ t('仅在本次应用时复制。以后修改拨号 1 的账号或密码时，需要重新选择复制。', 'Copies once when applied. If you change the first account or password later, select this option again.') }}</p>
      </template>
      <div v-if="!index || session.account === 'custom'" class="network-credentials-stack">
        <label class="field">{{ t('拨号账号', 'PPPoE account') }}
          <input v-model="session.credentials.username" autocomplete="off" :disabled="disabled" :placeholder="!index ? placeholder : undefined">
        </label>
        <div class="field">
          <label :for="index ? 'pppoe-password-' + index : 'pppoe-password'">{{ t('密码', 'Password') }}</label>
          <div class="password-field">
            <input :id="index ? 'pppoe-password-' + index : 'pppoe-password'" v-model="session.credentials.password"
              :type="shown[session.id] ? 'text' : 'password'" autocomplete="new-password" :disabled="disabled" :placeholder="!index ? placeholder : undefined">
            <button class="text-action" type="button" :aria-pressed="!!shown[session.id]" @click="shown[session.id] = !shown[session.id]">
              {{ shown[session.id] ? t('隐藏', 'Hide') : t('显示', 'Show') }}
            </button>
          </div>
        </div>
      </div>
      <template v-if="!index">
        <div class="dial-heading">
          <p class="field-note">{{ t('线路中断时自动尝试恢复连接。', 'Automatically reconnect if the link drops.') }}</p>
          <button class="text-action" type="button" :aria-expanded="expanded" @click="expanded = !expanded">
            {{ expanded ? t('收起单线多拨', 'Hide extra PPPoE sessions') : probing ? t('查看多拨检测进度 ›', 'View test progress ›') : t('单线多拨 ›', 'Additional PPPoE sessions ›') }}
          </button>
        </div>
        <p v-if="expanded">{{ t('需要运营商允许同一条宽带同时拨号。断线时，同一端口的所有拨号都会受影响。', 'Your provider must allow concurrent PPPoE sessions. A cable outage affects all sessions on this port.') }}</p>
      </template>
    </div>
    <div v-if="expanded" class="dial-actions">
      <button v-if="port.extra.length < 7 && !probing" ref="add" class="pill" type="button" :disabled="disabled" @click="create">
        {{ t("添加拨号", "Add session") }}
      </button>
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
