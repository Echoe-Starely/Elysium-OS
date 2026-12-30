<script setup lang="ts">
import { computed } from "vue";
import { t } from "../services/locale";
import type { PartitionSizes } from "../services/partitionDraft";

const props = defineProps<{ sizes: PartitionSizes; capacity?: number; compact?: boolean }>();
const gib = (size: number) => (size / 1024 ** 3).toFixed(1);
const segments = computed(() => {
  const { systemBytes, applicationsBytes, unallocatedBytes } = props.sizes;
  const total = systemBytes + applicationsBytes + unallocatedBytes;
  return [
    { id: "system", label: t("系统空间", "System"), bytes: systemBytes },
    { id: "applications", label: t("应用空间", "Apps"), bytes: applicationsBytes },
    { id: "unallocated", label: t("未分配", "Unallocated"), bytes: unallocatedBytes },
  ].map(item => ({ ...item, width: total ? item.bytes / total * 100 + "%" : "0%" }));
});
</script>

<template>
  <div class="partition-disk-meta">
    <span><slot /></span>
    <span v-if="capacity">{{ gib(capacity) }} GiB {{ t("总容量", "total") }}</span>
  </div>
  <div class="partition-bar" role="img" :aria-label="t('系统空间、应用空间和未分配空间的容量比例', 'System, app and unallocated space')">
    <span v-for="item in segments" :key="item.id" :class="['partition-segment', 'partition-segment--' + item.id]"
      :style="{ width: item.width }" :title="item.label + ' ' + gib(item.bytes) + ' GiB'"></span>
  </div>
  <div class="partition-legend" :class="{ compact }">
    <div v-for="item in segments" :key="item.id" class="partition-legend-item">
      <span :class="['partition-dot', 'partition-dot--' + item.id]"></span>
      <span>{{ item.label }}</span><strong>{{ gib(item.bytes) }} GiB</strong>
    </div>
  </div>
</template>

<style scoped>
.partition-disk-meta { margin-top:16px; }
.partition-disk-meta,.partition-legend { display:flex; align-items:center; justify-content:space-between; gap:14px; flex-wrap:wrap; }
.partition-disk-meta { color:var(--os-muted); font-size:13px; }
.partition-bar { display:flex; width:100%; height:14px; margin:16px 0 12px; overflow:hidden; border-radius:999px; background:var(--os-surface-muted,rgba(255,255,255,.08)); }
.partition-segment { min-width:0; }
.partition-segment--system { background:#a992ff; }
.partition-segment--applications { background:#7ec8ff; }
.partition-segment--unallocated { background:color-mix(in srgb,var(--os-muted) 40%,transparent); }
.partition-legend { justify-content:flex-start; gap:12px 22px; }
.partition-legend-item { display:flex; align-items:center; gap:8px; }
.partition-legend-item strong { margin-left:4px; font-variant-numeric:tabular-nums; }
.partition-dot { width:9px; height:9px; border-radius:50%; }
.partition-dot--system { background:#a992ff; }.partition-dot--applications { background:#7ec8ff; }.partition-dot--unallocated { background:#9a9aa4; }
@media (max-width:750px) {
  .compact { gap:7px 16px; }
  .compact .partition-legend-item { gap:6px; font-size:13px; }
  .compact .partition-legend-item strong { margin:0; }
}
@media (max-width:540px) {
  .partition-legend:not(.compact) { display:grid; grid-template-columns:minmax(0,1fr); gap:10px; }
  .partition-legend-item strong { margin-left:auto; }
}
</style>
