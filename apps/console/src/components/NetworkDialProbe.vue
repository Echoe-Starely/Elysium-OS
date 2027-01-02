<script setup lang="ts">
import { computed, nextTick, ref, watch, type UnwrapNestedRefs } from "vue";
import { t } from "../services/language";
import { probePhase, probeResult, speedComparison, type createProbeController } from "../services/uplinkProbe";
import OsCheckbox from "./OsCheckbox.vue";

const props = defineProps<{
  probe: UnwrapNestedRefs<ReturnType<typeof createProbeController>>;
  portId: string;
  disabled: boolean;
  reason: string;
  writable: boolean;
  canAdd?: boolean;
}>();
const emit = defineEmits<{ start: [speedTest: boolean]; add: [] }>();
const speedServer = "speedtest.dukekunshan.edu.cn:8080";
const reviewing = ref(false);
const speedTest = ref(false);
const heading = ref<HTMLElement>();
const trigger = ref<HTMLButtonElement>();
const task = computed(() => props.probe.task?.stableHardwareId === props.portId ? props.probe.task : undefined);
const startDisabled = computed(() => props.disabled || !props.writable || !!props.reason || props.probe.locked
  || !props.probe.task || props.probe.unavailable);
const stopping = computed(() => props.probe.operation === "cancel" || (!!task.value && props.probe.cancelling === task.value.id));
const result = computed(() => task.value?.phase === "finished" && !reviewing.value && !props.probe.operation);
const running = computed(() => props.probe.active || !!props.probe.operation);
const progress = computed(() => {
  if (props.probe.operation === "start") return t("正在启动检测", "Starting test");
  if (!task.value) return t("正在读取检测进度", "Reading progress");
  if (stopping.value && task.value.phase !== "restoring") return t("正在停止检测", "Stopping test");
  return probePhase(task.value.phase);
});
function review(value: boolean) {
  reviewing.value = value;
  speedTest.value = false;
  void nextTick(() => (value ? heading : trigger).value?.focus());
}
function confirm() {
  if (!reviewing.value || startDisabled.value) return;
  reviewing.value = false;
  emit("start", speedTest.value);
  speedTest.value = false;
}
watch(running, active => { if (active) reviewing.value = false; });
</script>

<template>
  <button v-if="!running && !reviewing" ref="trigger" class="pill" type="button" :disabled="startDisabled" @click="review(true)">
    {{ result ? t("重新检测", "Test again") : t("检测多拨", "Test sessions") }}
  </button>
  <p v-if="reason && !running" class="probe-note">{{ reason }}</p>
  <div v-if="reviewing" class="probe-panel" @keydown.esc.stop="review(false)">
    <h3 ref="heading" tabindex="-1">{{ t("检测单线多拨", "Test a second PPPoE session") }}</h3>
    <p>{{ t("路由器会先检查主线，再临时拨一次。主线异常时会停止测试并检查恢复情况。关闭此页不会中止检测。", "The router checks the primary before trying one extra session. If the primary is disrupted, it stops testing and checks recovery. Closing this page will not stop the test.") }}</p>
    <p class="probe-warning">{{ t("运营商可能断开原线路，导致所有设备暂时断网。请在网络空闲时检测。", "Your provider may disconnect the original session, taking every device offline. Test during a quiet period.") }}</p>
    <label><OsCheckbox><input v-model="speedTest" type="checkbox" :disabled="startDisabled"></OsCheckbox>{{ t("同时对比单路和双路网速", "Compare speeds with one and two sessions") }}</label>
    <p v-if="speedTest">{{ t(`双拨通过后先测双路，再断开副拨测单路。路由器直连测速节点 ${speedServer}，每轮并发 4 路。两轮最多传输 384 MB 测试数据，另有协议开销，期间上网可能变慢。`, `If both sessions work, the router tests them together, then drops the extra session to test the primary. Each round uses four connections directly to ${speedServer}. Both rounds together transfer up to 384 MB plus protocol overhead and may slow your network.`) }}</p>
    <div class="probe-actions">
      <button type="button" class="pill" @click="review(false)">{{ t("返回", "Back") }}</button>
      <button type="button" class="pill primary" :disabled="startDisabled" @click="confirm">{{ t("确认并开始检测", "Confirm and start test") }}</button>
    </div>
  </div>
  <div v-if="running || result" class="probe-panel" aria-live="polite">
    <div v-if="running" class="probe-actions">
      <strong>{{ progress }}</strong>
      <button v-if="probe.active && task && task.phase !== 'restoring'" type="button" class="pill"
        :disabled="!writable || stopping" @click="probe.cancel()">{{ t("停止检测", "Stop test") }}</button>
    </div>
    <template v-else-if="task">
      <h3>{{ t("上次检测结果", "Last test") }}</h3>
      <strong>{{ probeResult(task) }}</strong>
    </template>
    <template v-if="task && probe.operation !== 'start'">
      <dl class="probe-ips">
        <div><dt>{{ t("原线路 IPv4", "Original IPv4") }}</dt><dd>{{ task.primaryIp ?? "—" }}</dd></div>
        <div><dt>{{ t("临时拨号 IPv4", "Temporary IPv4") }}</dt><dd>{{ task.secondaryIp ?? "—" }}</dd></div>
      </dl>
      <table v-if="task.speedTest && (task.single || task.dual)">
        <caption>{{ t("实测直连速率（Mbps）", "Measured direct speeds (Mbps)") }}</caption>
        <thead><tr><th scope="col">{{ t("方向", "Traffic") }}</th><th scope="col">{{ t("单路", "Single") }}</th><th scope="col">{{ t("双路", "Dual") }}</th><th scope="col">{{ t("变化", "Change") }}</th></tr></thead>
        <tbody>
          <tr v-for="row in speedComparison(task.single, task.dual)" :key="row.label">
            <th scope="row">{{ row.label }}</th><td>{{ row.before }}</td><td>{{ row.after }}</td>
            <td>{{ row.delta }}<small v-if="row.percentage">{{ row.percentage }}</small></td>
          </tr>
        </tbody>
      </table>
      <p v-if="task.speedTest && (task.single || task.dual || task.speedError)">{{ t("直连测速节点", "Direct test server") }} {{ speedServer }}</p>
      <p v-if="task.speedError">{{ t("直连测速未完成，不会通过代理补测。缺失的数值无法比较。", "Direct speed test incomplete. The router will not retry through a proxy. Missing values cannot be compared.") }}</p>
      <p v-if="result" :class="{ 'probe-warning': !task.primaryOnline || !task.restored }">
        {{ task.primaryOnline ? t("检测结束时主线可直连外网。", "The primary had direct internet access when the test ended.") : t("检测结束时未能确认主线可上网。请先检查主线，暂勿重试。", "Internet access on the primary was unconfirmed when the test ended. Check the connection before retrying.") }}
        {{ task.restored ? t("临时拨号已清理。", "Temporary session cleared.") : t("未确认临时拨号已清理，请检查线路。", "Temporary session cleanup is unconfirmed. Check the connection.") }}
      </p>
      <div v-if="result && canAdd" class="probe-actions">
        <button class="pill primary" type="button" :disabled="startDisabled" @click="emit('add')">
          {{ t("添加第二路拨号", "Add second session") }}
        </button>
      </div>
      <p v-else-if="result && !reason && !probe.unavailable && task.outcome === 'verified' && task.restored && task.primaryOnline">
        {{ t("上次检测结果已失效。如需添加，请在网络空闲时重新检测。", "The last test is no longer valid. Test again when the network is idle to add a session.") }}
      </p>
    </template>
  </div>
  <div v-if="probe.unavailable || probe.error" class="probe-actions probe-note" role="alert">
    <span>{{ probe.error || t("暂时无法读取检测进度。", "Cannot read test progress right now.") }}</span>
    <button type="button" class="text-action" @click="probe.refresh()">{{ t("刷新进度", "Refresh progress") }}</button>
  </div>
</template>

<style scoped>
.probe-note, .probe-panel { flex-basis: 100%; min-width: 0; }
.probe-panel { display: grid; grid-template-columns: minmax(0, 1fr); gap: 12px; padding-top: 16px; border-top: 1px solid var(--os-divider); }
.probe-note, .probe-panel p, .probe-ips dt, .probe-panel small { color: var(--os-muted); font-size: 13px; line-height: 1.6; overflow-wrap: anywhere; }
.probe-panel .probe-warning { color: var(--warn); }
.probe-panel h3 { justify-self: start; }
.probe-panel label { min-height: 40px; }
.probe-actions { display: flex; align-items: center; flex-wrap: wrap; gap: 8px 12px; }
.probe-ips { display: flex; flex-wrap: wrap; gap: 8px 24px; font-variant-numeric: tabular-nums; }
.probe-ips dd { user-select: text; }
table { width: 100%; border-collapse: collapse; font-variant-numeric: tabular-nums; }
caption { text-align: start; font-weight: 600; padding-bottom: 8px; }
th, td { border-bottom: 1px solid var(--os-divider); text-align: end; padding-block: 8px; }
th:first-child { text-align: start; }
small { display: block; }
@media (max-width: 540px) {
  table { font-size: 13px; }
  .probe-ips { column-gap: 16px; }
}
</style>
