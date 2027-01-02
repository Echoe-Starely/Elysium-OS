<script setup lang="ts">
import { computed } from "vue";
import type { UplinkRuntimeLine, UplinkRuntimeSnapshot } from "@elysium/os-contracts";
import { activeUplinks, setPriority, type UplinkDraft, type uplinkPlan } from "../services/networkUplinks";
import { t } from "../services/language";
import OsSelect from "./OsSelect.vue";
import OsGlass from "./OsGlass.vue";

const props = defineProps<{
  draft: UplinkDraft;
  plan: ReturnType<typeof uplinkPlan>;
  runtime?: UplinkRuntimeSnapshot;
  disabled: boolean;
}>();
const modes = computed(() => [
  { value: "failover", label: t("主备切换", "Failover") },
  { value: "loadBalance", label: t("负载均衡", "Load balancing") },
]);
const priorities = computed(() => props.plan.order.map((_, index) => ({
  value: String(index), label: index === 0 ? t("主线路", "Primary")
    : props.plan.rows.length === 2 ? t("备用线路", "Backup") : t("备用 ", "Backup ") + index,
})));
const active = computed(() => activeUplinks(props.runtime));
function status(current?: UplinkRuntimeLine) {
  if (!current) return t("待应用", "Pending");
  if (current.reason === "authenticationFailed") return t("拨号认证失败", "Sign-in failed");
  if (current.reason === "cableDisconnected") return t("网线未连接", "Cable disconnected");
  if (current.state === "connecting") return t("正在连接", "Connecting");
  if (current.state === "degraded" || current.health === "offline") return t("连接受限", "Limited");
  if (current.state === "offline") return t("未连接", "Disconnected");
  if (current.state !== "online") return t("待检测", "Unknown");
  if (active.value.has(current.stableHardwareId)) return t("使用中", "Active");
  return current.health === "online" && props.runtime?.policy?.mode === "failover"
    ? t("待命", "Standby") : t("已连接", "Connected");
}
const rows = computed(() => props.plan.rows.map(row => {
  const current = props.runtime?.uplinks.find(line => line.stableHardwareId === row.id);
  return { ...row, status: status(current), ip: current?.ipv4Address, priority: String(props.plan.order.indexOf(row.id)) };
}));
</script>

<template>
  <OsGlass class="card wide uplink-policy" aria-labelledby="uplink-policy-title">
    <div class="policy-heading">
      <div>
        <h2 id="uplink-policy-title">{{ plan.wanPorts.length > 1 ? t("多线多拨", "Multiple WANs") : t("单线多拨", "Multiple PPPoE sessions") }}</h2>
        <p v-if="draft.mode === 'failover'">{{ t("主线路不可用时，新的 IPv4 连接按顺序转到备用线路。主线路恢复后优先使用。", "New IPv4 connections use the first available backup until the primary recovers.") }}</p>
        <p v-else>{{ t("按权重分配新的 IPv4 连接。每条连接只走一条线路，断线后其余线路继续分担。", "New IPv4 connections are distributed by weight. Each uses one link. If a link drops, the others share new connections.") }}</p>
      </div>
      <OsSelect :label="t('线路策略', 'WAN policy')" :model-value="draft.mode" :options="modes" :disabled="disabled"
        @update:model-value="draft.mode = $event === 'loadBalance' ? 'loadBalance' : 'failover'" />
    </div>
    <div v-for="row in rows" :key="row.id" class="policy-row" role="group" :aria-label="row.name">
      <div class="policy-line">
        <strong>{{ row.name }}</strong>
        <span :class="{ 'active-line': active.has(row.id) }">{{ row.status }}</span>
        <span v-if="row.ip">{{ row.ip }}</span>
      </div>
      <OsSelect v-if="draft.mode === 'failover'" :label="t('优先顺序', 'Priority')" :model-value="row.priority"
        :options="priorities" :disabled="disabled" @update:model-value="draft.order = setPriority(plan.order, row.id, Number($event))" />
      <label v-else class="field">{{ t("权重（1 至 100）", "Weight (1 to 100)") }}
        <input v-model="row.line.weight" type="text" inputmode="numeric" maxlength="3" :disabled="disabled">
      </label>
    </div>
  </OsGlass>
</template>

<style scoped>
.policy-heading, .policy-row { display: grid; grid-template-columns: minmax(0, 1fr) minmax(200px, 24%); align-items: center; gap: 12px 24px; }
.policy-heading { padding-bottom: 16px; }
.policy-row { border-top: 1px solid var(--os-divider); padding-block: 12px; }
.policy-row:last-child { padding-bottom: 0; }
.policy-line { display: grid; grid-template-columns: minmax(140px, 28%) minmax(120px, 25%) minmax(0, 1fr); gap: 8px 16px; align-items: baseline; }
.policy-line span { color: var(--os-muted); font-variant-numeric: tabular-nums; overflow-wrap: anywhere; }
.policy-line span.active-line { color: var(--good); }
.policy-heading p { line-height: 1.6; max-width: 68ch; }
@media (max-width: 950px) {
  .policy-line { display: flex; flex-wrap: wrap; }
}
@media (max-width: 720px) {
  .policy-heading, .policy-row { grid-template-columns: minmax(0, 1fr); }
}
</style>
