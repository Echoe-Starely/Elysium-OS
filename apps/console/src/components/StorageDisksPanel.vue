<script setup lang="ts">
import { t } from "../services/locale";
import { computed, onBeforeUnmount, ref, watch } from "vue";
import type { StorageDisksSnapshot, StoragePartition, StoragePartitionRole } from "@elysium/os-contracts";
import { GatewayHttpError } from "../services/authGateway";
import { inspectStoragePartition } from "../services/storageDiskInspection";
import { formatBytes } from "../services/storageFormat";
import { storageText } from "../services/storageText";
import OsGlass from "./OsGlass.vue";
import ActionButton from "./ActionButton.vue";

const props = defineProps<{ snapshot?: StorageDisksSnapshot; loading?: boolean }>();
const emit = defineEmits<{ refresh: []; sessionExpired: [] }>();
const roles = computed<Record<StoragePartitionRole,string>>(() => ({
  system: t("系统空间", "System"), data: t("应用与文件", "Apps & files"),
  systemReserved: t("系统保留", "Reserved"), other: t("数据卷", "Data volume"),
}));
const disks = computed(() => {
  let additional = 0;
  return (props.snapshot?.disks ?? []).map(disk => ({
    ...disk, label: disk.systemDisk ? t("系统盘", "System disk") : `${t("附加磁盘", "Additional disk")} ${++additional}`,
  })).sort((a, b) => Number(b.systemDisk) - Number(a.systemDisk));
});
const canInspect = computed(() => {
  const system = props.snapshot?.disks.filter(disk => disk.systemDisk) ?? [];
  return props.snapshot?.complete && system.length === 1 && system[0]?.partitions.some(part => part.role === "system");
});
const selection = ref("");
const inspection = ref("");
const volumeCapacity = ref<number>();
const checking = ref(false);
let request: AbortController | undefined;
function resetInspection() {
  request?.abort();
  selection.value = "";
  inspection.value = "";
  volumeCapacity.value = undefined;
  checking.value = false;
}
watch(() => [props.snapshot, props.loading], resetInspection);
onBeforeUnmount(resetInspection);

async function inspect(partition: StoragePartition) {
  if (!canInspect.value || props.loading || checking.value) return;
  const controller = new AbortController();
  request = controller;
  selection.value = partition.id;
  checking.value = true;
  volumeCapacity.value = undefined;
  inspection.value = "正在读取卷状态…";
  try {
    const { filesystem } = await inspectStoragePartition(partition, controller.signal);
    if (controller.signal.aborted) return;
    if (!filesystem) {
      inspection.value = "设备未识别此卷的格式。";
    } else {
      const status = filesystem.journalReplayRequired ? "文件系统有待恢复的记录"
        : filesystem.cleanFlag ? "上次已正常关闭" : "上次未正常关闭";
      volumeCapacity.value = filesystem.capacityBytes;
      inspection.value = status;
    }
  } catch (error) {
    if (controller.signal.aborted) return;
    if (error instanceof GatewayHttpError && [401, 403].includes(error.status)) emit("sessionExpired");
    inspection.value = error instanceof GatewayHttpError ? error.message : "无法核对卷状态，请刷新磁盘列表后重试。";
  } finally {
    if (!controller.signal.aborted) checking.value = false;
  }
}
</script>

<template>
  <OsGlass class="card storage-disks" aria-labelledby="storage-disks-title">
    <div class="card-head">
      <h2 id="storage-disks-title">{{ t("磁盘", "Disks") }}<span v-if="disks.length > 1"> · {{ disks.length }}</span></h2>
      <ActionButton :disabled="loading" :action="() => emit('refresh')">{{ t("刷新磁盘", "Refresh disks") }}</ActionButton>
    </div>
    <p v-if="loading" role="status">{{ t("正在读取磁盘…", "Reading disks…") }}</p>
    <p v-else-if="!snapshot" role="status">{{ t("磁盘信息暂时无法读取，请刷新重试。", "Disk details unavailable. Refresh to retry.") }}</p>
    <p v-else-if="!snapshot.complete" role="status">{{ t("设备只返回了部分磁盘信息，可刷新后再查看。", "Some disk information is missing. Refresh to retry.") }}</p>
    <p v-else-if="!disks.length">{{ t("未检测到磁盘。", "No disks detected.") }}</p>
    <div v-if="disks.length" class="inventory-list" :tabindex="disks.length > 1 || disks[0].partitions.length > 4 ? 0 : undefined"
      role="group" :aria-label="t('磁盘与分区', 'Disks and partitions')">
      <section v-for="disk in disks" :key="disk.id" class="inventory-disk">
        <div class="disk-summary">
          <h3>{{ disk.label }}</h3><strong>{{ formatBytes(disk.capacityBytes) }}</strong>
        </div>
        <p class="disk-meta">{{ disk.removable ? t("可移除介质", "Removable") : t("固定介质", "Fixed") }} · {{ disk.readOnly ? t("只读", "Read-only") : t("可写", "Writable") }} · {{ disk.mounted ? t("已挂载", "Mounted") : t("未挂载", "Unmounted") }}</p>
        <table v-if="disk.partitions.length" class="disk-partitions" :aria-label="t(disk.label + '的分区', 'Partitions on ' + disk.label)">
          <thead><tr><th scope="col">{{ t("分区用途", "Partition") }}</th><th scope="col">{{ t("挂载状态", "Status") }}</th><th scope="col">{{ t("容量", "Capacity") }}</th></tr></thead>
          <tbody>
            <tr v-for="part in disk.partitions" :key="part.id">
              <th scope="row">{{ roles[part.role] }}<template v-if="disk.partitions.length > 1 && disk.partitions.some(other => other !== part && other.role === part.role)"> {{ part.number }}</template></th>
              <td>
                <span>{{ part.mounted ? t("已挂载", "Mounted") : t("未挂载", "Unmounted") }}</span>
                <button v-if="canInspect && !disk.systemDisk && !disk.mounted && !part.mounted" class="text-action volume-inspect"
                  type="button" :disabled="loading || checking" @click="inspect(part)">{{ t("查看卷状态", "Check volume") }}</button>
                <p v-if="selection === part.id" class="volume-status" role="status">
                  <template v-if="volumeCapacity !== undefined">{{ t("卷容量", "Volume size") }} {{ formatBytes(volumeCapacity) }} · </template>
                  {{ storageText(inspection) }}
                </p>
              </td>
              <td>{{ formatBytes(part.capacityBytes) }}</td>
            </tr>
          </tbody>
        </table>
        <p v-else class="disk-meta">{{ snapshot?.complete ? t("未检测到分区。", "No partitions detected.") : t("设备暂未返回此盘的分区。", "Partition details unavailable.") }}</p>
      </section>
    </div>
  </OsGlass>
</template>

<style scoped>
.storage-disks { min-width:0; align-self:start; }
@media (width > 1000px) {
  .inventory-list { max-block-size:clamp(310px,35dvh,440px); overflow:auto; scrollbar-width:thin; }
}
.storage-disks .card-head,.disk-summary { display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:12px; }
.disk-summary h3 { margin:0; font-size:1rem; font-weight:550; }
.disk-summary strong { font-size:1.1rem; font-weight:600; }
.inventory-disk + .inventory-disk { margin-top:16px; padding-top:20px; border-top:1px solid var(--os-divider); }
.disk-summary strong,.disk-partitions td { font-variant-numeric:tabular-nums; }
.disk-meta,.volume-status { color:var(--os-muted); font-size:13px; }
.disk-meta { margin:6px 0 12px; }
.disk-partitions { border-collapse:collapse; width:100%; font-size:14px; overflow-wrap:anywhere; }
.disk-partitions :is(th,td) { text-align:start; padding-block:12px; }
.disk-partitions :is(th,td):not(:last-child) { padding-right:8px; }
.disk-partitions thead th { font-size:13px; color:var(--os-muted); font-weight:400; }
.disk-partitions tbody tr { border-top:1px solid var(--os-divider); }
.disk-partitions tbody th { font-weight:500; }
.disk-partitions :is(th,td):last-child { text-align:end; white-space:nowrap; }
.volume-inspect { display:flex; min-height:36px; text-decoration:underline; text-underline-offset:3px; }
.volume-status { margin:5px 0 0; }
</style>
