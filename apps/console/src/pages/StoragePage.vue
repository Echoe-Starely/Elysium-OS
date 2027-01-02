<script setup lang="ts">
import { t } from "../services/locale";
import { storageText } from "../services/storageText";
import PageHeading from "../components/PageHeading.vue";
import { computed, nextTick, onActivated, onBeforeUnmount, onDeactivated, onMounted, ref, watch } from "vue";
import type { AuthSession, StoragePoolSnapshot, StorageDisksSnapshot, SystemSnapshot } from "@elysium/os-contracts";
import OsGlass from "../components/OsGlass.vue";
import OsSelect from "../components/OsSelect.vue";
import ActionButton from "../components/ActionButton.vue";
import OsDialog from "../components/OsDialog.vue";
import PartitionAllocation from "../components/PartitionAllocation.vue";
import NativeCapacity from "../components/NativeCapacity.vue";
import StorageUsageDetails from "../components/StorageUsageDetails.vue";
import StorageDisksPanel from "../components/StorageDisksPanel.vue";
import { canExpandApplications } from "../services/storageCapacityGateway";
import { HttpStorageGateway, systemStorageAllocation } from "../services/storageGateway";
import { MaintenanceGptError, storageMaintenanceGateway, type MaintenanceGptCheck, type PartitionMaintenance } from "../services/storageMaintenanceGateway";
import { systemPowerErrorMessage, systemPowerGateway } from "../services/systemPowerGateway";
import { GatewayHttpError } from "../services/authGateway";
import { readPartitionDraft, savePartitionDraft, type PartitionSizes } from "../services/partitionDraft";
import { writeSessionObservation } from "../services/sessionObservations";
import { readPreviousPartitionDisplay, readPreviousSystemUsage, readPreviousUsage, type SystemUsageDisplay } from "../services/storageObservations";
const props = defineProps<{ snapshot?:SystemSnapshot; session?:AuthSession }>();
const emit = defineEmits<{ sessionExpired: [] }>();
const gateway = new HttpStorageGateway();
const previousUsage = readPreviousUsage(props.session);
const previousPool = ref(previousUsage?.report.pool);
const previousSystem = ref(readPreviousSystemUsage(props.session));
const previousLayout = readPreviousPartitionDisplay(props.session);
const pool = ref<StoragePoolSnapshot>();
const displayedPool = computed(() => pool.value ?? previousPool.value);
const disks = ref<StorageDisksSnapshot>();
const disksLoaded = ref(false);
const disksLoading = ref(false);
const systemAllocation = computed(() => systemStorageAllocation(disks.value));
const maintenanceToken = computed(() => canExpandApplications(props.session) ? props.session?.csrfToken : null);
const poolError = ref("");
const editorDialog = ref<InstanceType<typeof OsDialog>>();
const partitionEditor = ref(false);
const checkingPlan = ref(false);
const selectedRegion = ref<"system" | "applications">("applications");
const allocationTarget = ref<"system" | "applications">("applications");
const compressionGiB = ref(0);
const allocationGiB = ref(0);
const partitionNotice = ref<() => string>();
const maintenance = ref<PartitionMaintenance>();
const maintenanceLoaded = ref(false);
const maintenanceBusy = ref(false);
const confirmMigrationFor = ref("");
const maintenanceError = ref("");
const rejectedPlanId = ref("");
const gptCheck = ref<MaintenanceGptCheck>();
const gptFields = computed<Record<string,string>>(() => ({
  signature:t('签名', 'Signature'),revision:t('版本', 'Revision'),headerSize:t('表头大小', 'Header size'),headerCrc:t('表头校验和', 'Header checksum'),reserved:t('保留字段', 'Reserved field'),
  currentLba:t('表头所在扇区', 'Header sector'),alternateLba:t('另一份表头所在扇区', 'Alternate header sector'),firstUsableLba:t('首个可用扇区', 'First usable sector'),lastUsableLba:t('末个可用扇区', 'Last usable sector'),
  diskGuid:t('磁盘标识', 'Disk ID'),entriesLba:t('分区表起始扇区', 'Partition table start sector'),entryCount:t('分区表项数量', 'Entry count'),entrySize:t('分区表项大小', 'Entry size'),entriesCrc:t('分区表校验和', 'Partition table checksum'),
  partitionType:t('分区类型', 'Partition type'),partitionGuid:t('分区标识', 'Partition ID'),startLba:t('起始扇区', 'Start sector'),endLba:t('末尾扇区', 'End sector'),attributes:t('分区属性', 'Attributes'),name:t('分区名称', 'Name'),
  contents:t('内容', 'Contents'),additionalEntry:t('额外分区表项', 'Extra partition entry'),bootIndicator:t('引导标记', 'Boot flag'),protectiveSpan:t('保护范围', 'Protected range'),unrecognizedBackup:t('无法识别备份分区表', 'Unrecognized backup table'),read:t('读取失败', 'Read failed'),
}));
const gptDescription = computed(() => {
  const check = gptCheck.value;
  if (!check || check.status === "ready") return "";
  const location = {protectiveMbr:t('保护 MBR', 'Protective MBR'),primary:t('主 GPT', 'Primary GPT'),backup:t('备份 GPT', 'Backup GPT'),factoryBackup:t('原镜像末端的备份 GPT', 'Backup GPT at the end of the original image'),physicalTail:t('物理盘尾', 'End of physical disk'),disk:t('系统盘', 'System disk')};
  const partition = {efi:t('启动分区', 'Boot partition'),A:t('系统 A 槽', 'System slot A'),B:t('系统 B 槽', 'System slot B'),system:t('系统分区', 'System partition'),data:t('应用分区', 'App partition'),extra:t('额外分区', 'Additional partition')};
  const detail = [check.location && location[check.location], typeof check.partition === "number" ? t(`第 ${check.partition} 分区`, `Partition ${check.partition}`) : check.partition && partition[check.partition],
    check.field && (gptFields.value[check.field] ?? check.field)].filter(Boolean).join(" · ");
  const summary = check.status === "mismatch" ? t('分区表校验未通过', 'Partition table check failed') : t('暂时无法读取分区表', 'Partition table unavailable');
  return detail ? t(`${summary}（${detail}）。`, `${summary} (${detail}).`) : t(`${summary}。`, `${summary}.`);
});
const confirming = ref(false);
const confirmPanel = ref<HTMLElement>();
const alertPanel = ref<HTMLElement>();
watch(alertPanel, panel => panel?.scrollIntoView({ block: "nearest" }), { flush: "post" });
const pendingInput = computed(() => !!compressionGiB.value || !!allocationGiB.value);
watch(confirmPanel, panel => {
  if (!panel) return;
  panel.focus({ preventScroll: true });
  panel.scrollIntoView({ block: "nearest" });
}, { flush: "post" });
const storageActive = ref(true);
const pendingRestart = ref<{ id: string; started: number }>();
const restartRequested = computed(() => !!pendingRestart.value);
const waitingForRestart = computed(() => storageActive.value && !maintenanceError.value ? pendingRestart.value : undefined);
const waitedSeconds = ref(0);
const waited = computed(() => {
  const minutes = Math.floor(waitedSeconds.value / 60), seconds = waitedSeconds.value % 60;
  return minutes ? t(`已等待 ${minutes} 分 ${seconds} 秒`, `Waiting for ${minutes}m ${seconds}s`)
    : t(`已等待 ${seconds} 秒`, `Waiting for ${seconds}s`);
});
watch(waitingForRestart, (restart, _, onCleanup) => {
  if (!restart) return;
  const tick = () => { waitedSeconds.value = Math.floor((performance.now() - restart.started) / 1000); };
  tick();
  const timer = window.setInterval(tick, 1000);
  onCleanup(() => window.clearInterval(timer));
});
// Reuse the console's successful snapshot reads as the reconnection signal.
// The maintenance environment itself has no HTTP endpoint.
watch([() => props.snapshot, storageActive], ([snapshot, active]) => {
  if (active && snapshot && waitingForRestart.value) void readMaintenance();
});
let readGeneration = 0;
let maintenanceRead: Promise<void> | undefined;
const nativeCapacity = ref<InstanceType<typeof NativeCapacity>>();
const usageDetails = ref<InstanceType<typeof StorageUsageDetails>>();
const partitionCard = ref<InstanceType<typeof OsGlass>>();
const bytes = (value: number) => (value / 1024 ** 3).toFixed(1);
const mebibytes = (value: number) => Number((value / 1024 ** 2).toFixed(1));
const gibibytes = 1024 ** 3;
function capacityLimit(gib: number) {
  const whole = Math.floor(gib);
  const mib = Math.round((gib - whole) * 1024);
  if (!mib) return `${whole} GiB`;
  return whole ? `${whole} GiB ${mib} MiB` : `${mib} MiB`;
}
const partitionDraft = ref<PartitionSizes>();
const disk = computed(() => disks.value?.disks.find(item => item.systemDisk));
const observedPartition = computed(() => {
  const current = disk.value, allocation = systemAllocation.value;
  if (!current || !allocation) return;
  const lastEnd = Math.max(...current.partitions.map(part => part.startBytes + part.capacityBytes));
  const alignedEnd = Math.floor((current.capacityBytes - 33 * current.logicalSectorBytes) / 2 ** 20) * 2 ** 20;
  return {
    diskId:current.id, geometry:JSON.stringify([current.capacityBytes,current.logicalSectorBytes,...current.partitions.map(part => [part.number,part.startBytes,part.capacityBytes])]),
    systemBytes:allocation.systemBytes, applicationsBytes:current.partitions.find(part => part.role === "data")!.capacityBytes,
    unallocatedBytes:Math.max(0,alignedEnd-lastEnd),
  };
});
const originalPartitionDraft = ref<typeof observedPartition.value>();
const systemUsage = computed(() => {
  const plan = maintenance.value, actual = observedPartition.value;
  const onlineGuid = nativeCapacity.value?.plan?.diskGuid;
  if (!plan || !actual || (onlineGuid && plan.diskGuid !== onlineGuid)
    || (plan.layoutMode ?? "ab") !== systemAllocation.value?.layoutMode
    || plan.systemBytes !== actual.systemBytes || plan.applicationsBytes !== actual.applicationsBytes
    || plan.rootUsedBytes > actual.systemBytes) return;
  const available = plan.layoutMode === "single" && plan.largestRootFreeBytes <= actual.systemBytes - plan.rootUsedBytes
    ? plan.largestRootFreeBytes : undefined;
  return { used: plan.rootUsedBytes, total: actual.systemBytes, available };
});
const displayedSystem = computed<SystemUsageDisplay | undefined>(() => {
  const current = systemUsage.value, allocation = systemAllocation.value;
  if (current && allocation) return { ...current, bootBytes: allocation.bootBytes };
  // A new, incompatible inventory invalidates the old display. Cached values
  // never supply resize geometry or enable maintenance actions.
  if (disks.value && (!allocation || maintenance.value || allocation.systemBytes !== previousSystem.value?.total)) return;
  return previousSystem.value;
});
watch(systemUsage, value => {
  if (!value || !systemAllocation.value) return;
  previousSystem.value = { ...value, bootBytes: systemAllocation.value.bootBytes };
  writeSessionObservation("storage-summary", props.session, previousSystem.value);
});
const outdatedDraft = computed(() => originalPartitionDraft.value?.geometry !== observedPartition.value?.geometry
  || originalPartitionDraft.value?.systemBytes !== observedPartition.value?.systemBytes
  || originalPartitionDraft.value?.applicationsBytes !== observedPartition.value?.applicationsBytes
  || originalPartitionDraft.value?.unallocatedBytes !== observedPartition.value?.unallocatedBytes);
const restoringLayout = computed(() => !disksLoaded.value || !maintenanceLoaded.value ? previousLayout : undefined);
const partitionCardStyle = computed(() => {
  const layout = restoringLayout.value;
  if (layout?.grouped && layout.viewportWidth === globalThis.innerWidth) return { minHeight: `${layout.cardHeight}px` };
});
const displayDiskCapacity = computed(() => disk.value?.capacityBytes ?? restoringLayout.value?.capacityBytes);
// Only the dialog previews pending edits. Keep the overview tied to device readings.
const overview = computed(() => observedPartition.value ?? restoringLayout.value);
const armed = computed(() => maintenance.value?.task?.state === "armed");
const canMigrate = computed(() => maintenance.value?.canMigrateToSingle && !draftChanged.value && !armed.value && !!maintenanceToken.value);
const partitionOptions = computed(() => ([
  { value: "system", label: t("系统空间", "System") },
  { value: "applications", label: t("应用空间", "Apps") },
]));
const selectedCurrentBytes = computed(() => selectedRegion.value === "system" ? partitionDraft.value?.systemBytes ?? 0 : partitionDraft.value?.applicationsBytes ?? 0);
const systemQuantum = computed(() => systemAllocation.value?.layoutMode === "single" ? 2**20 : 2**21);
const selectedMinimumBytes = computed(() => selectedRegion.value === "system" ? maintenance.value?.minimumSystemBytes ?? (systemAllocation.value?.layoutMode === "single" ? gibibytes / 2 : gibibytes)
  : Math.max(maintenance.value?.minimumApplicationsBytes ?? gibibytes / 2, pool.value?.usedBytes ?? 0));
function alignedLimit(bytes: number, system: boolean) {
  const unit = system ? systemQuantum.value : 2**20;
  return Math.max(0, Math.floor(bytes / unit) * unit / gibibytes);
}
const maxCompressionGiB = computed(() => alignedLimit(selectedCurrentBytes.value - selectedMinimumBytes.value, selectedRegion.value === "system"));
const maxAllocationGiB = computed(() => {
  let room = partitionDraft.value?.unallocatedBytes ?? 0;
  if (allocationTarget.value === "system" && maintenance.value && partitionDraft.value) {
    room = Math.min(room, maintenance.value.maximumSystemBytes - partitionDraft.value.systemBytes);
  }
  return alignedLimit(room, allocationTarget.value === "system");
});
const validAmount = (value:number,max:number,system:boolean) => Number.isFinite(value) && value>0 && value<=max
  && Number.isSafeInteger(value*gibibytes/(system ? systemQuantum.value : 2**20));
const regionLabel = (region: "system" | "applications") => region === "system" ? t('系统空间', 'System') : t('应用空间', 'Apps');
const nativeExpansionTarget = computed(() => {
  const plan = nativeCapacity.value?.plan;
  const original = originalPartitionDraft.value;
  const data = disk.value?.partitions.find(partition => partition.role === "data");
  if (outdatedDraft.value || !plan || !original || !data || !disk.value || plan.status !== "EXPANSION_AVAILABLE"
    || (maintenance.value && maintenance.value.diskGuid !== plan.diskGuid)
    || data.startBytes !== plan.dataStartSector * disk.value.logicalSectorBytes
    || plan.currentPartitionBytes !== original.applicationsBytes
    || plan.targetPartitionBytes <= original.applicationsBytes
    || plan.targetPartitionBytes > original.applicationsBytes + original.unallocatedBytes) return;
  return plan.targetPartitionBytes;
});
const matchesExpansionPlan = computed(() => {
  const current = partitionDraft.value;
  const original = originalPartitionDraft.value;
  const maximum = nativeExpansionTarget.value;
  return !!current && !!original && maximum !== undefined && current.applicationsBytes > original.applicationsBytes
    && current.applicationsBytes <= maximum && current.applicationsBytes % (1024 ** 2) === 0 && current.systemBytes === original.systemBytes;
});
const draftChanged = computed(() => !!partitionDraft.value && !!originalPartitionDraft.value && (
  partitionDraft.value.systemBytes !== originalPartitionDraft.value.systemBytes
  || partitionDraft.value.applicationsBytes !== originalPartitionDraft.value.applicationsBytes));
const offlineChange = computed(() => {
  const draft=partitionDraft.value, current=originalPartitionDraft.value;
  return !!current && !!draft && (draft.systemBytes!==current.systemBytes || draft.applicationsBytes<current.applicationsBytes);
});
const gptBlocksDraft = computed(() => offlineChange.value && !!(rejectedPlanId.value || gptDescription.value));
const scratch = computed(() => {
  const plan=maintenance.value, draft=partitionDraft.value;
  if (!plan || !draft || !offlineChange.value) return;
  const rootsMove = draft.systemBytes !== plan.systemBytes;
  const tail = plan.maximumCombinedBytes - Math.max(plan.systemBytes + plan.applicationsBytes, draft.systemBytes + draft.applicationsBytes);
  const available = rootsMove ? tail : Math.max(tail, plan.largestRootFreeBytes);
  const estimated = plan.dataUsedBytes + draft.applicationsBytes * 0.02 + 32 * 2**20
    + (rootsMove ? plan.rootUsedBytes + draft.systemBytes * 0.02 + (plan.layoutMode === "single" ? 32 : 64) * 2**20 : 0);
  return {available:Math.max(0,available), estimated, rootsMove};
});
const refusalReason = computed(() => {
  const reason=maintenance.value?.task?.reason ?? "";
  if (reason.includes("disk GPT does not match the journaled geometry")) {
    return t('磁盘分区表（GPT）与维护计划记录的布局不一致，设备已停止执行。', 'Maintenance stopped because the GPT layout differs from the plan.');
  }
  const budget=/estimated scratch (\d+) MiB; common tail (\d+) MiB/.exec(reason);
  if (budget) return t(`维护环境未能备齐副本。预计需要 ${budget[1]} MiB，盘尾可用 ${budget[2]} MiB。可以减少目标容量，留出更多空间后重试。`, `Maintenance needs ${budget[1]} MiB for a copy, but only ${budget[2]} MiB is free at the end of the disk. Try a smaller target size.`);
  return reason || t('请重新检查磁盘状态。', 'Check disk status again.');
});
const maintenanceMatches = computed(() => {
  const plan=maintenance.value, current=originalPartitionDraft.value,draft=partitionDraft.value;
  const online=nativeCapacity.value?.plan;
  return !!plan && !!current && !!draft && !!maintenanceToken.value && !outdatedDraft.value
    && (plan.layoutMode ?? "ab") === systemAllocation.value?.layoutMode
    && (!plan.gptCheck || plan.gptCheck.status === "ready") && plan.planId !== rejectedPlanId.value
    && (!online || online.diskGuid === plan.diskGuid)
    && plan.systemBytes===current.systemBytes && plan.applicationsBytes===current.applicationsBytes
    && offlineChange.value && !!scratch.value && scratch.value.available >= (scratch.value.rootsMove ? 32*2**20 : 1)
    && draft.systemBytes>=plan.minimumSystemBytes && draft.systemBytes<=plan.maximumSystemBytes
    && draft.applicationsBytes>=plan.minimumApplicationsBytes && draft.systemBytes+draft.applicationsBytes<=plan.maximumCombinedBytes
    && plan.task?.state!=="armed";
});
function adoptObservedPartition() {
  confirming.value = false;
  const observed = observedPartition.value;
  originalPartitionDraft.value = observed;
  partitionDraft.value = observed && {...observed};
  partitionNotice.value = undefined;
}
const diskGuid = computed(() => {
  const online = nativeCapacity.value?.plan?.diskGuid, offline = maintenance.value?.diskGuid;
  if (online && offline && online !== offline) return;
  const guid = online ?? offline;
  return guid && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(guid) ? guid.toLowerCase() : undefined;
});
let restoredGuid = "";
watch([observedPartition, diskGuid], ([observed, guid]) => {
  if (observed && guid && guid !== restoredGuid) {
    const saved = readPartitionDraft(guid);
    if (restoredGuid) { adoptObservedPartition(); rejectedPlanId.value = ""; }
    restoredGuid = guid;
    if (saved) {
      originalPartitionDraft.value = {...saved.original, diskId:observed.diskId};
      partitionDraft.value = saved.target;
      rejectedPlanId.value = saved.rejectedPlanId;
      partitionNotice.value = () => t("已恢复本标签页的分区草案。", "Restored the partition draft for this tab.");
    }
  }
  if (!draftChanged.value || (observed && originalPartitionDraft.value?.diskId === observed.diskId
      && partitionDraft.value?.systemBytes === observed.systemBytes && partitionDraft.value.applicationsBytes === observed.applicationsBytes)) {
    adoptObservedPartition();
  } else if (outdatedDraft.value) confirming.value = false;
}, { immediate:true });
watch([partitionDraft, originalPartitionDraft, rejectedPlanId, diskGuid], () => {
  if (!diskGuid.value || diskGuid.value !== restoredGuid) return;
  const original = originalPartitionDraft.value, target = partitionDraft.value;
  savePartitionDraft(diskGuid.value, draftChanged.value && original && target
    ? {original, target, rejectedPlanId:rejectedPlanId.value} : undefined);
}, {deep:true});
function readMaintenance() {
  if (maintenanceRead) return maintenanceRead;
  const generation = ++readGeneration;
  maintenanceRead = loadMaintenance(generation).finally(() => {
    if (generation === readGeneration) maintenanceRead = undefined;
  });
  return maintenanceRead;
}
async function loadMaintenance(generation: number) {
  try {
    const value=await storageMaintenanceGateway.read();
    if (generation !== readGeneration || (restartRequested.value && !storageActive.value)) return;
    const restart = pendingRestart.value;
    const power = restart && value.task?.state === "armed"
      ? await systemPowerGateway.readTask() : null;
    if (generation === readGeneration) {
      maintenance.value = value;
      gptCheck.value = value.gptCheck;
      maintenanceError.value = "";
      if (value.planId !== rejectedPlanId.value || value.gptCheck?.status === "ready") rejectedPlanId.value = "";
      if (restart && !armed.value) {
        pendingRestart.value = undefined;
        void refreshCapacity();
      } else if (restart && power?.id !== restart.id) {
        maintenanceError.value = t("设备已连接，但维护计划仍待执行。请重新检查或重新登录核对。", "The router is online, but maintenance is still pending. Check again or sign in again to verify.");
      } else if (power?.state === "failed") {
        pendingRestart.value = undefined;
        maintenanceError.value = t("设备未执行重启，请检查设备状态后重试。", "The router did not restart. Check its status and try again.");
      }
    }
  } catch (error) {
    if (generation === readGeneration) {
      if (restartRequested.value) {
        if (error instanceof GatewayHttpError && [401, 403].includes(error.status)) emit("sessionExpired");
        else if (error instanceof MaintenanceGptError) maintenanceError.value = t("无法核对分区表，请重新检查。", "Unable to verify the partition table. Check again.");
        return;
      }
      maintenance.value = undefined;
      gptCheck.value = error instanceof MaintenanceGptError ? error.check : undefined;
      maintenanceError.value = "暂时无法取得离线维护计划，请重新检查。";
    }
  } finally {
    if (generation === readGeneration) maintenanceLoaded.value = true;
  }
}
const draftWarning = computed(() => {
  if (!draftChanged.value || !outdatedDraft.value) return "";
  return observedPartition.value
    ? t("磁盘布局已变化。草案已保留，请撤销调整后按当前容量重新分配。", "Disk layout changed. Your draft is saved. Discard it before reallocating space.")
    : t("暂时无法核对磁盘布局。草案已保留，请重新检查。", "Disk layout unavailable. Your draft is saved. Check again.");
});
const gptWarning = computed(() => {
  if (armed.value || !(gptDescription.value || rejectedPlanId.value)) return "";
  const check = gptCheck.value, migration = maintenance.value?.canMigrateToSingle;
  const parts = [gptDescription.value || t("磁盘分区表（GPT）与设备布局不一致。", "The GPT does not match the disk layout.")];
  if (rejectedPlanId.value || (gptBlocksDraft.value && check?.status === "mismatch"))
    parts.push(t("本次计划未提交，无需重启。", "Plan not submitted. No restart needed."));
  if (gptBlocksDraft.value && migration && maintenanceToken.value)
    parts.push(t("请先撤销调整，再选择「迁移到单系统」。", "Discard changes, then select “Migrate to a single system”."));
  else if (check?.status === "unavailable")
    parts.push(t("请点击「重新检查」重试读取。", "Select “Check again” to retry."));
  else if (!migration) parts.push(check?.location === "physicalTail"
    ? t("请先核对这块磁盘末尾的备份分区表。", "Check the backup partition table at the end of the disk.")
    : t("请核对磁盘分区表后再重新检查。", "Verify the partition table before trying again."));
  return parts.join(t("", " "));
});

function closePartitionEditor() {
  editorDialog.value?.close();
  partitionEditor.value = false;
  confirmMigrationFor.value = "";
  confirming.value = false;
}
watch([diskGuid, pendingInput, () => maintenance.value?.planId, () => nativeCapacity.value?.plan?.planId,
  () => partitionDraft.value?.systemBytes, () => partitionDraft.value?.applicationsBytes, maintenanceToken],
  () => { confirming.value = false; });
watch([armed, partitionDraft, canMigrate, () => maintenance.value?.planId, diskGuid],
  ([pending, draft, migration, planId, guid], [, , , , previousGuid]) => {
    if (pending || !draft || (previousGuid && guid !== previousGuid)
      || (confirmMigrationFor.value && (!migration || planId !== confirmMigrationFor.value))) closePartitionEditor();
  });

async function openPartitionEditor(migrationPlanId = "") {
  if (!partitionDraft.value || armed.value || maintenanceBusy.value || restartRequested.value) return;
  confirming.value = false;
  confirmMigrationFor.value = migrationPlanId;
  partitionEditor.value = !migrationPlanId;
  compressionGiB.value = 0;
  allocationGiB.value = 0;
  if (!draftChanged.value) partitionNotice.value = undefined;
  checkingPlan.value = true;
  await nextTick();
  if (partitionEditor.value || confirmMigrationFor.value) editorDialog.value?.showModal();
  try { await readMaintenance(); }
  finally { checkingPlan.value = false; }
}
function compressRegion() {
  if (!partitionDraft.value || !validAmount(compressionGiB.value,maxCompressionGiB.value,selectedRegion.value==="system")) return;
  confirming.value=false;
  const amount = compressionGiB.value * gibibytes;
  if (selectedRegion.value === "system") partitionDraft.value.systemBytes -= amount;
  else partitionDraft.value.applicationsBytes -= amount;
  partitionDraft.value.unallocatedBytes += amount;
  compressionGiB.value = 0;
  const region = selectedRegion.value;
  partitionNotice.value = () => t(`草案将从${regionLabel(region)}释放 ${capacityLimit(amount / gibibytes)}。`, `Draft frees ${capacityLimit(amount / gibibytes)} from ${regionLabel(region)}.`);
}
function allocateSpace() {
  if (!partitionDraft.value || !validAmount(allocationGiB.value,maxAllocationGiB.value,allocationTarget.value==="system")) return;
  confirming.value=false;
  const amount = allocationGiB.value * gibibytes;
  if (allocationTarget.value === "system") partitionDraft.value.systemBytes += amount;
  else partitionDraft.value.applicationsBytes += amount;
  partitionDraft.value.unallocatedBytes -= amount;
  allocationGiB.value = 0;
  const region = allocationTarget.value;
  partitionNotice.value = () => t(`草案将为${regionLabel(region)}增加 ${capacityLimit(amount / gibibytes)}。`, `Draft adds ${capacityLimit(amount / gibibytes)} to ${regionLabel(region)}.`);
}
function resetPartitionDraft() { compressionGiB.value = allocationGiB.value = 0; adoptObservedPartition(); partitionNotice.value = () => t("已撤销本次调整。", "Changes discarded."); }
function previewNativeExpansion() {
  const original = originalPartitionDraft.value;
  const target = nativeExpansionTarget.value;
  if (!original || target === undefined) return;
  compressionGiB.value = allocationGiB.value = 0;
  confirming.value=false;
  partitionDraft.value = {
    systemBytes: original.systemBytes,
    applicationsBytes: target,
    unallocatedBytes: original.unallocatedBytes - (target - original.applicationsBytes),
  };
  partitionNotice.value = () => t(`扩展计划将应用空间从 ${bytes(original.applicationsBytes)} GiB 增至 ${bytes(target)} GiB。`, `App storage will grow from ${bytes(original.applicationsBytes)} GiB to ${bytes(target)} GiB.`);
}
async function applyPartitionDraft() {
  if (partitionEditor.value && confirming.value && matchesExpansionPlan.value && !checkingPlan.value && !armed.value) {
    if (!nativeCapacity.value?.canSubmit || !partitionDraft.value) return;
    const target = partitionDraft.value.applicationsBytes;
    partitionNotice.value = undefined;
    // The existing monitor owns progress, failed requests and follow-up reads.
    closePartitionEditor();
    await nativeCapacity.value.expand(target === nativeExpansionTarget.value ? undefined : target);
  }
}
async function refreshCapacity() {
  if (restartRequested.value) return readMaintenance();
  await Promise.all([nativeCapacity.value?.refresh(), loadDisks(), loadPool(), usageDetails.value?.refresh()]);
}
async function maintenanceAction(action:"prepare"|"convert"|"cancel"|"restart") {
  const plan=maintenance.value, draft=partitionDraft.value, token=maintenanceToken.value;
  if (!plan || !draft || !token || checkingPlan.value || maintenanceBusy.value || restartRequested.value) return;
  ++readGeneration;
  maintenanceRead = undefined;
  maintenanceBusy.value=true; maintenanceError.value="";
  try {
    if (action==="prepare" && partitionEditor.value && confirming.value && maintenanceMatches.value) {
      maintenance.value=await storageMaintenanceGateway.prepare(plan.planId,draft.systemBytes,draft.applicationsBytes,token);
      confirming.value=false; partitionNotice.value = undefined;
    } else if (action==="convert" && confirmMigrationFor.value === plan.planId && canMigrate.value) {
      maintenance.value=await storageMaintenanceGateway.prepareSingleSystem(plan.planId,token);
      confirmMigrationFor.value="";
    } else if (action==="cancel" && plan.task?.state==="armed") {
      maintenance.value=await storageMaintenanceGateway.cancel(plan.planId,token); resetPartitionDraft();
    } else if (action==="restart" && plan.task?.state==="armed") {
      const { id } = await systemPowerGateway.submit("restart",token);
      pendingRestart.value = { id, started: performance.now() };
    }
  } catch (error) {
    if(action === "restart") {
      maintenanceError.value=systemPowerErrorMessage(error);
      if(error instanceof GatewayHttpError && [401,403].includes(error.status)) emit("sessionExpired");
      return;
    }
    confirming.value = false;
    await readMaintenance();
    if ((action === "prepare" || action === "convert") && error instanceof GatewayHttpError && error.code === "maintenance_gpt_mismatch") {
      confirming.value = false;
      rejectedPlanId.value = plan.planId;
      if (error instanceof MaintenanceGptError) gptCheck.value = error.check;
    } else if(error instanceof GatewayHttpError && error.status===409) {
      maintenanceError.value="设备布局或维护状态已变更，请重新检查后再操作。";
    } else if(error instanceof GatewayHttpError && [401,403].includes(error.status)) {
      maintenanceError.value="请使用有系统维护权限的账号重新登录。";
      emit("sessionExpired");
    } else {
      maintenanceError.value="未确认设备已完成请求，请核对当前维护状态。";
    }
  } finally {maintenanceBusy.value=false;}
}
function refreshExpandedStorage() {
  void loadPool();
  void loadDisks();
  void readMaintenance();
}
async function loadPool() {
  try { pool.value = await gateway.readPool(); previousPool.value = pool.value; poolError.value = ""; }
  catch { pool.value = undefined; poolError.value = "应用与文件用量暂时无法读取。"; }
}
async function loadDisks() {
  if (disksLoading.value) return;
  disksLoading.value = true;
  try { disks.value = await gateway.readDisks(); } catch { disks.value = undefined; }
  finally { disksLoading.value = false; disksLoaded.value = true; }
}
// Storage is read on demand. A page open longer than the restoration window
// still has a visible result to carry across an immediate browser reload.
function rememberVisibleStorage() {
  usageDetails.value?.rememberObservation();
  if (displayedSystem.value) writeSessionObservation("storage-summary", props.session, displayedSystem.value);
  const observed = observedPartition.value, currentDisk = disk.value;
  if (observed && currentDisk) {
    const state = maintenanceLoaded.value ? maintenance.value?.task?.state : restoringLayout.value?.lastTask;
    const cardHeight = partitionCard.value?.$el.getBoundingClientRect?.().height;
    if (cardHeight) writeSessionObservation("storage-layout", props.session, {
      diskId: observed.diskId, capacityBytes: currentDisk.capacityBytes, systemBytes: observed.systemBytes,
      applicationsBytes: observed.applicationsBytes, unallocatedBytes: observed.unallocatedBytes,
      lastTask: state === "succeeded" || state === "cancelled" ? state : undefined,
      viewportWidth: globalThis.innerWidth, cardHeight, grouped: true,
    });
  }
}
function enterStorage() {
  storageActive.value = true;
  globalThis.addEventListener?.("pagehide", rememberVisibleStorage);
}
function leaveStorage() {
  storageActive.value = false;
  globalThis.removeEventListener?.("pagehide", rememberVisibleStorage);
  closePartitionEditor();
}
onMounted(() => { enterStorage(); void loadPool(); void loadDisks(); });
onActivated(enterStorage);
onDeactivated(leaveStorage);
onBeforeUnmount(leaveStorage);
</script>

<template>
  <PageHeading class="storage-heading">
    <div>
      <h1>{{ t("存储", "Storage") }}</h1>
      <p>{{ t("查看空间占用，管理磁盘和分区。", "Check usage and manage disks and partitions.") }}</p>
    </div>
  </PageHeading>
  <div class="page-grid storage-grid">
    <OsGlass class="card storage-pool">
      <h2>{{ t('应用与文件', 'Apps & files') }}</h2>
      <template v-if="displayedPool">
        <div class="storage-number"><strong>{{ bytes(displayedPool.usedBytes) }}</strong><span>GiB {{ t('已使用 / 共', 'used of') }} {{ bytes(displayedPool.capacityBytes) }} GiB</span><span class="storage-available">{{ bytes(displayedPool.availableBytes) }} GiB {{ t('可用', 'available') }}</span></div>
        <progress :value="displayedPool.usedBytes" :max="displayedPool.capacityBytes" :aria-label="t('共享空间使用量', 'Shared storage usage')" />
        <small>{{ poolError ? t('用量暂时无法更新，显示上次读数。', 'Unable to update. Showing the last reading.') : t('应用、个人文件、容器和持久日志共用此空间。', 'Shared by apps, personal files, containers and persistent logs.') }}</small>
      </template>
      <p v-else role="status">{{ storageText(poolError) || t('正在读取应用与文件用量…', 'Reading app and file usage…') }}</p>
    </OsGlass>
    <OsGlass class="card storage-system">
      <h2>{{ disksLoaded && !displayedSystem && !systemAllocation && snapshot ? t('已挂载空间合计', 'Mounted storage') : t('系统空间', 'System') }}</h2>
      <template v-if="displayedSystem">
        <div class="storage-number"><strong>{{ bytes(displayedSystem.used) }}</strong><span>GiB {{ t('已使用 / 共', 'used of') }} {{ bytes(displayedSystem.total) }} GiB</span><span v-if="displayedSystem.available !== undefined" class="storage-available">{{ bytes(displayedSystem.available) }} GiB {{ t('可用', 'available') }}</span></div>
        <progress :value="displayedSystem.used" :max="displayedSystem.total" :aria-label="t('系统空间使用量', 'System storage usage')" />
        <small>{{ !systemUsage && (maintenanceError || disksLoaded && !disks) ? t('用量暂时无法更新，显示上次读数。', 'Unable to update. Showing the last reading.') : t(`启动分区 ${mebibytes(displayedSystem.bootBytes)} MiB 另行保留。`, `${mebibytes(displayedSystem.bootBytes)} MiB reserved separately for boot.`) }}</small>
      </template>
      <template v-else-if="systemAllocation">
        <div class="storage-number"><strong>{{ bytes(systemAllocation.systemBytes) }}</strong><span>GiB {{ t('总容量', 'total') }}</span></div>
        <p role="status">{{ maintenanceLoaded ? t('系统用量暂时无法确认。', 'System usage unavailable.') : t('正在读取系统用量…', 'Reading system usage…') }}</p>
        <small>{{ t(`启动分区 ${mebibytes(systemAllocation.bootBytes)} MiB 另行保留。`, `${mebibytes(systemAllocation.bootBytes)} MiB reserved separately for boot.`) }}</small>
      </template>
      <template v-else-if="disksLoaded && snapshot">
        <div class="storage-number"><strong>{{ bytes(snapshot.resources.storageUsedBytes) }}</strong><span>GiB {{ t('已使用 / 共', 'used of') }} {{ bytes(snapshot.resources.storageTotalBytes) }} GiB</span></div>
        <progress v-if="snapshot.resources.storageTotalBytes > 0" :value="snapshot.resources.storageUsedBytes" :max="snapshot.resources.storageTotalBytes" :aria-label="t('已挂载空间使用量', 'Mounted storage usage')" />
        <small>{{ t('包含已挂载的系统、应用与文件空间。', 'Includes mounted system, app and file storage.') }}</small>
      </template>
      <p v-else role="status">{{ disksLoaded ? t('系统空间暂时无法读取。', 'System storage unavailable.') : t('正在读取系统空间…', 'Reading system storage…') }}</p>
    </OsGlass>
    <OsGlass ref="partitionCard" class="card partition-tool" :style="partitionCardStyle">
      <div class="card-head"><div><h2>{{ t('容量分配', 'Disk allocation') }}</h2><p>{{ t('在系统、应用与文件之间分配磁盘空间。', 'Divide space between the system and app data.') }}</p></div>
        <div class="partition-tools">
          <ActionButton :disabled="maintenanceBusy" :action="refreshCapacity">{{ t("重新检查", "Check again") }}</ActionButton>
          <button v-if="(partitionDraft || restoringLayout) && !armed" type="button" class="pill partition-open" aria-haspopup="dialog"
            :disabled="!partitionDraft || maintenanceBusy || restartRequested" @click="openPartitionEditor()">
            <span :class="{ concealed: draftChanged }">{{ t("调整分区", "Resize partitions") }}</span>
            <span :class="{ concealed: !draftChanged }">{{ t("继续草案", "Edit draft") }}</span>
          </button>
        </div>
      </div>
      <NativeCapacity ref="nativeCapacity" embedded :class="{ 'partition-restoring': restoringLayout }" :session="session" @session-expired="emit('sessionExpired')" @expanded="refreshExpandedStorage" @inspected="readMaintenance" />
      <p v-if="gptWarning" role="alert">{{ gptWarning }}</p>
      <PartitionAllocation v-if="overview" :sizes="overview" :capacity="displayDiskCapacity">
        {{ observedPartition ? t("当前分配", "Current layout") : t("上次分配", "Last known layout") }} · {{ overview.diskId }}
      </PartitionAllocation>
      <p v-else>{{ t("等待设备提供完整磁盘布局。", "Waiting for the complete disk layout.") }}</p>
      <p v-if="restoringLayout?.lastTask === 'succeeded' && !maintenanceLoaded" role="status">{{ t('上次分区调整已完成，容量已由设备重新读取。', 'Partition changes complete. Capacity updated.') }}</p>
      <p v-else-if="restoringLayout?.lastTask === 'cancelled' && !maintenanceLoaded" role="status">{{ t('维护计划已取消。', 'Maintenance cancelled.') }}</p>
      <section v-if="restartRequested" class="partition-editor">
        <h3 role="status">{{ t("重启请求已受理", "Restart accepted") }}</h3>
        <p v-if="maintenanceError" role="alert">{{ maintenanceError }}</p>
        <template v-else>
          <p role="timer">{{ waited }}</p>
          <p>{{ t("网络和管理页可能中断数分钟或更久。请勿断电或强制重启。可给软路由接上显示器查看进度。", "The network and console may be offline for several minutes or longer. Do not power off or force a restart. Connect a monitor to the router to see progress.") }}</p>
          <p>{{ t("恢复连接后此页会自动检查结果，也可重新登录查看。", "This page checks the result on reconnection. You can also sign in again to check.") }}</p>
        </template>
      </section>
      <template v-else-if="partitionDraft">
        <p v-if="draftWarning" role="alert">{{ draftWarning }}</p>
        <div v-if="maintenance?.canMigrateToSingle && !armed && maintenanceToken" class="partition-editor">
          <button type="button" class="pill" aria-haspopup="dialog" :disabled="maintenanceBusy || !canMigrate"
            @click="openPartitionEditor(maintenance?.planId)">{{ t("迁移到单系统", "Migrate to a single system") }}</button>
        </div>
        <section v-if="maintenance?.task?.state === 'armed'" class="partition-editor" :aria-label="t('待执行的维护计划', 'Pending maintenance')">
          <h3>{{ maintenance.task.operation === 'convertToSingle' ? t('单系统迁移已就绪', 'Single-system migration ready') : t('分区计划已就绪', 'Partition plan ready') }}</h3>
          <p>{{ t(`重启后将系统空间调整至 ${bytes(maintenance.task.systemBytes!)} GiB，应用空间调整至 ${bytes(maintenance.task.applicationsBytes!)} GiB。`, `After restart, the system will have ${bytes(maintenance.task.systemBytes!)} GiB and apps will have ${bytes(maintenance.task.applicationsBytes!)} GiB.`) }}</p>
          <p v-if="maintenance.task.operation !== 'convertToSingle'">{{ t('设备会读回整个应用分区进行校验，即使只用了少量空间，也可能需要数分钟或更久。', 'The router reads back the entire app partition to verify it. This can take several minutes or longer even when little space is used.') }}</p>
          <p>{{ t('维护期间网络和管理页会暂时断开。请勿断电或强制重启。完成后设备会自动启动。', 'The network and console will be offline during maintenance. Do not power off or force a restart. The router starts automatically when finished.') }}</p>
          <div class="partition-editor-actions">
            <ActionButton :disabled="maintenanceBusy || !maintenanceToken" :action="() => maintenanceAction('cancel')">{{ t('取消维护计划', 'Cancel maintenance') }}</ActionButton>
            <ActionButton class="primary" :disabled="maintenanceBusy || !maintenanceToken" :action="() => maintenanceAction('restart')">{{ t('重启并应用分区', 'Restart and apply changes') }}</ActionButton>
          </div>
        </section>
        <p v-else-if="maintenance?.task?.state === 'succeeded'" role="status">{{ t('上次分区调整已完成，容量已由设备重新读取。', 'Partition changes complete. Capacity updated.') }}</p>
        <p v-else-if="maintenance?.task?.state === 'refused' || maintenance?.task?.state === 'failed'" role="status">{{ t('上次分区调整未完成。', 'The last partition change did not finish.') }} {{ refusalReason }}</p>
        <p v-else-if="maintenance?.task?.state === 'cancelled'" role="status">{{ t('维护计划已取消。', 'Maintenance cancelled.') }}</p>
        <p v-if="maintenanceError" class="partition-notice" role="alert">{{ storageText(maintenanceError) }}</p>
      </template>
    </OsGlass>
    <StorageDisksPanel :snapshot="disks" :loading="disksLoading" @refresh="loadDisks" @session-expired="emit('sessionExpired')" />
    <StorageUsageDetails ref="usageDetails" :system-used-bytes="displayedSystem?.used" :session="session" :initial-observation="previousUsage" @refresh-system="readMaintenance" @session-expired="emit('sessionExpired')" />
  </div>

  <OsDialog v-if="(partitionEditor || confirmMigrationFor) && partitionDraft" ref="editorDialog"
    :width="partitionEditor ? '900px' : '560px'" class="partition-modal" aria-labelledby="partition-title" @close="closePartitionEditor">
    <div class="edit-heading">
      <h2 id="partition-title">{{ partitionEditor ? t("调整分区", "Resize partitions") : t("确认迁移到单系统", "Confirm single-system migration") }}</h2>
      <button type="button" class="pill" @click="closePartitionEditor">{{ t("关闭", "Close") }}</button>
    </div>
    <p v-if="checkingPlan" role="status">{{ t("正在核对维护计划…", "Checking the maintenance plan…") }}</p>
    <template v-if="confirmMigrationFor && maintenance">
      <p v-if="maintenanceError" role="alert">{{ storageText(maintenanceError) }}</p>
      <p>{{ t('重启后合并两个系统分区，保留当前系统的配置和应用数据。备用系统将被移除。准备完成后可以选择重启时间。', 'Restarting merges the two system partitions and removes the standby system. Current settings and app data are kept. Choose when to restart after preparation.') }}</p>
      <p v-if="maintenance.gptCheck?.location === 'physicalTail' && maintenance.gptCheck.field === 'signature'">{{ t('检测到磁盘末尾有旧内容。迁移时会先把末尾 33 个扇区备份到启动分区，校验后再写入新的分区表。', 'Old data detected at the end of the disk. Migration backs up the last 33 sectors to the boot partition and verifies them before writing the new partition table.') }}</p>
      <div class="partition-editor-actions">
        <ActionButton class="primary" :disabled="checkingPlan || maintenanceBusy || !canMigrate" :action="() => maintenanceAction('convert')">{{ t("确认准备迁移", "Prepare migration") }}</ActionButton>
      </div>
    </template>
    <template v-else-if="partitionEditor">
      <p class="edit-intro">{{ t("先预览容量变化。关闭窗口不会应用调整。", "Preview the changes first. Closing this window won’t apply them.") }}</p>
      <PartitionAllocation :sizes="partitionDraft" :capacity="displayDiskCapacity" compact>
        {{ draftChanged ? t("分配草案（尚未生效）", "Draft allocation") : t("当前分配", "Current layout") }}
      </PartitionAllocation>
      <p v-if="draftChanged && observedPartition" class="partition-notice">{{ t(
        `磁盘实际分配为系统 ${bytes(observedPartition.systemBytes)} GiB、应用 ${bytes(observedPartition.applicationsBytes)} GiB。`,
        `Current allocation is ${bytes(observedPartition.systemBytes)} GiB for the system and ${bytes(observedPartition.applicationsBytes)} GiB for apps.`) }}</p>
      <p v-if="partitionNotice" class="partition-notice" role="status">{{ partitionNotice() }}</p>
      <div class="partition-editor partition-editor-grid">
        <section>
          <h3>{{ t("压缩空间", "Shrink a partition") }}</h3>
          <p>{{ t("释放的容量可以保留，也可以重新分配。", "Keep the freed space or assign it to another partition.") }}</p>
          <OsSelect :label="t('区域', 'Partition')" v-model="selectedRegion" :options="partitionOptions" :disabled="maintenanceBusy" />
          <label class="partition-number">{{ t("压缩容量（GiB）", "Shrink by (GiB)") }}
            <input v-model.number="compressionGiB" type="number" min="0" :max="maxCompressionGiB" step="any" :disabled="maintenanceBusy">
            <small>{{ t("最多可压缩", "Shrink by up to") }} {{ capacityLimit(maxCompressionGiB) }}</small>
          </label>
          <button class="pill" type="button" :disabled="checkingPlan || maintenanceBusy || outdatedDraft || !validAmount(compressionGiB,maxCompressionGiB,selectedRegion==='system')"
            @click="compressRegion">{{ t("预览压缩", "Preview shrink") }}</button>
        </section>
        <section>
          <h3>{{ t("分配空间", "Assign free space") }}</h3>
          <p>{{ t("只扩展应用空间通常无需重启。调整系统空间需重启并移动应用分区。", "Expanding app storage alone usually needs no restart. Resizing the system moves the app partition and requires a restart.") }}</p>
          <OsSelect :label="t('目标区域', 'Destination')" v-model="allocationTarget" :options="partitionOptions" :disabled="maintenanceBusy" />
          <label class="partition-number">{{ t("分配容量（GiB）", "Add (GiB)") }}
            <input v-model.number="allocationGiB" type="number" min="0" :max="maxAllocationGiB" step="any" :disabled="maintenanceBusy">
            <small>{{ t("当前可分配", "Available") }} {{ capacityLimit(maxAllocationGiB) }}</small>
          </label>
          <button class="pill" type="button" :disabled="checkingPlan || maintenanceBusy || outdatedDraft || !validAmount(allocationGiB,maxAllocationGiB,allocationTarget==='system')"
            @click="allocateSpace">{{ t("预览分配", "Preview allocation") }}</button>
        </section>
      </div>
      <p v-if="scratch" class="partition-notice">{{ t(`维护副本预计需要 ${bytes(scratch.estimated)} GiB，当前可暂存 ${bytes(scratch.available)} GiB。`, `The copy needs about ${bytes(scratch.estimated)} GiB. ${bytes(scratch.available)} GiB is available.`) }} {{ scratch.rootsMove ? t('调整系统时，请在盘尾保留未分配空间。', 'Leave free space at the end of the disk when resizing the system.') : t('缩小应用时可借用系统分区的可用空间。', 'Shrinking apps can use free space on the system partition.') }} {{ t("设备会先验证副本容量和内容。", "The device checks the size and contents of the copy first.") }}</p>
      <div v-if="draftWarning || gptWarning || maintenanceError || !maintenanceToken" ref="alertPanel" role="alert" class="partition-alert">
        <p v-if="draftWarning">{{ draftWarning }}</p>
        <p v-if="gptWarning">{{ gptWarning }}</p>
        <p v-if="maintenanceError">{{ storageText(maintenanceError) }}</p>
        <p v-if="!maintenanceToken">{{ t("当前账号没有系统维护权限。", "Your account lacks maintenance permission.") }}</p>
      </div>
      <div v-if="confirming && originalPartitionDraft && (maintenanceMatches || matchesExpansionPlan)" ref="confirmPanel" tabindex="-1" role="status" class="partition-confirm">
        <strong>{{ offlineChange ? t("确认离线分区计划", "Confirm offline changes") : t("确认扩展应用空间", "Confirm app storage expansion") }}</strong>
        <p>{{ t("系统", "System") }} {{ bytes(originalPartitionDraft.systemBytes) }} → {{ bytes(partitionDraft.systemBytes) }} GiB ·
          {{ t("应用", "Apps") }} {{ bytes(originalPartitionDraft.applicationsBytes) }} → {{ bytes(partitionDraft.applicationsBytes) }} GiB.
          {{ offlineChange ? t("确认后可选择何时重启。维护期间网络和管理页可能中断数分钟或更久。", "Choose when to restart after confirming. The network and console may be offline for several minutes or longer.") : t("确认后开始在线扩展，通常无需重启。", "Online expansion starts when you confirm. A restart is usually unnecessary.") }}</p>
      </div>
      <p v-if="pendingInput && draftChanged" class="partition-notice" role="status">{{ t("请先预览新输入的容量，或清空输入后继续。", "Preview the new amount or clear the input before continuing.") }}</p>
      <div class="partition-editor-actions">
        <ActionButton plain class="text-action" :disabled="maintenanceBusy" :action="resetPartitionDraft">{{ t("撤销调整", "Discard changes") }}</ActionButton>
        <ActionButton v-if="nativeExpansionTarget !== undefined && partitionDraft.applicationsBytes !== nativeExpansionTarget"
          :disabled="checkingPlan || maintenanceBusy" :action="previewNativeExpansion">{{ t("全部分给应用", "Assign all to apps") }}</ActionButton>
        <button v-if="!confirming" type="button" class="pill primary"
          :disabled="checkingPlan || maintenanceBusy || pendingInput || (offlineChange ? !maintenanceMatches : !matchesExpansionPlan || !nativeCapacity?.canSubmit)"
          @click="confirming = true">{{ offlineChange
            ? (gptBlocksDraft ? t("无法提交分区调整", "Cannot submit changes") : t("准备离线调整", "Prepare offline changes"))
            : t("提交应用空间扩展", "Expand app storage") }}</button>
        <ActionButton v-else-if="offlineChange" class="primary" :disabled="maintenanceBusy || !maintenanceMatches"
          :action="() => maintenanceAction('prepare')">{{ t("确认准备", "Confirm preparation") }}</ActionButton>
        <ActionButton v-else class="primary" :disabled="!matchesExpansionPlan || !nativeCapacity?.canSubmit"
          :action="applyPartitionDraft">{{ t("确认扩展", "Confirm expansion") }}</ActionButton>
      </div>
    </template>
  </OsDialog>
</template>

<style scoped>
.storage-heading { padding-bottom:16px; }
.storage-grid { grid-template-columns:repeat(2,minmax(0,1fr)); }
.storage-grid > * { min-width:0; }
@media (width > 1000px) {
  .storage-grid .storage-disks { grid-column:1; grid-row:3; align-self:stretch; }
  .storage-grid .storage-usage { grid-column:2; grid-row:2 / 4; }
}
.storage-grid .storage-pool,.storage-grid .storage-system { min-height:0; }
.storage-grid .storage-number { margin-top:16px; gap:4px 10px; font-variant-numeric:tabular-nums; }
.storage-number strong { font-size:clamp(28px,3vw,34px); }
.storage-grid progress { margin:16px 0; }
.partition-tool .card-head { align-items:center; flex-wrap:wrap; }
.partition-tool { overflow-wrap:anywhere; }
@media (max-width: 1000px) {
  .storage-grid { grid-template-columns:minmax(0,1fr); gap:16px; }
}
.partition-restoring { display:none; }
/* Reserve the same button width in both languages while a draft is being edited. */
.partition-tools .partition-open { display:inline-grid; }
.partition-open span { grid-area:1/1; }
.partition-open .concealed { visibility:hidden; }
.partition-tools { display:flex; align-items:center; gap:8px; flex-wrap:wrap; }
.os-dialog :deep(.partition-modal)::backdrop { background:rgb(0 0 0 / 52%); backdrop-filter:blur(5px); }
.edit-heading { display:flex; align-items:center; gap:12px; justify-content:space-between; }
.edit-heading h2 { font-size:22px; }
.edit-heading button { flex:none; }
.edit-intro { font-size:14px; color:var(--os-muted); line-height:1.55; margin:4px 0 20px; }
.partition-notice { margin:14px 0 0; color:var(--os-muted); font-size:13px; }
.partition-editor { margin-top:20px; padding-top:20px; border-top:1px solid var(--os-divider); }
.partition-tool .partition-editor p { margin-top:8px; }
.partition-editor [role=timer] { font-variant-numeric:tabular-nums; }
.partition-editor-grid { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:42px; }
.partition-editor-grid section { display:flex; flex-direction:column; align-items:flex-start; gap:12px; min-width:0; }
.partition-editor-grid h3 { font-size:16px; }
.partition-editor-grid p { margin-bottom:4px; color:var(--os-muted); font-size:13px; }
.partition-editor-grid .os-select { width:100%; margin-top:auto; }
.partition-editor-grid section button.pill { margin-top:3px; align-self:flex-end; }
.partition-number { display:grid; grid-template-columns:minmax(0,1fr) minmax(100px,1fr); align-items:center; gap:12px; width:100%; }
.partition-number input { width:100%; min-height:36px; padding:6px 10px; color:inherit; border:1px solid var(--os-divider); border-radius:10px; background:var(--button-fill); }
.partition-number small { grid-column:2; color:var(--os-muted); margin-top:-6px; font-size:12px; }
.partition-editor-actions { display:flex; align-items:center; justify-content:flex-end; gap:14px; flex-wrap:wrap; margin-top:22px; border-top:1px solid var(--os-divider); padding-top:18px; }
.partition-editor-actions > .text-action { margin-inline-end:auto; }
.partition-alert { margin-top:14px; color:var(--warn); line-height:1.6; }
.partition-alert,.partition-confirm { scroll-margin-block:78px 150px; }
.partition-confirm { margin-top:18px; padding:14px 16px; border:1px solid var(--os-divider); border-radius:12px; }
.partition-confirm p { margin:6px 0 0; font-variant-numeric:tabular-nums; }
@media (max-height:540px), (max-width:750px) {
  .edit-heading {
    --inset:clamp(14px,3vw,24px);
    position:sticky; top:calc(-1 * var(--inset)); z-index:2; background:var(--os-solid);
    margin:calc(-1 * var(--inset)) calc(-1 * var(--inset)) 0; padding:var(--inset);
  }
}
@media (max-width:750px) {
  .partition-editor-grid { grid-template-columns:minmax(0,1fr); gap:20px; }
  .partition-editor-grid section { gap:9px; }
  .partition-editor-grid section+section { border-top:1px solid var(--os-divider); padding-top:16px; }
  .partition-editor-grid section button.pill,.partition-editor-actions > :last-child { width:100%; }
  .partition-editor-actions { gap:8px; }
}
@media (max-width:540px) {
  .storage-heading { min-height:0; }
  .storage-heading p { display:none; }
}
</style>
