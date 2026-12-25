<script setup lang="ts">
import { t } from "../services/locale";
import { storageText } from "../services/storageText";
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import type { AuthSession, StorageCapacitySnapshot, StorageCapacityTask } from "@elysium/os-contracts";
import { authGateway, GatewayHttpError } from "../services/authGateway";
import { canExpandApplications, capacityTaskActive, storageCapacityGateway as gateway, storageCapacityErrorMessage, storageCapacityMessage } from "../services/storageCapacityGateway";
import ActionButton from "./ActionButton.vue";
const props=defineProps<{ embedded?: boolean; session?: AuthSession }>();
const emit=defineEmits<{expanded:[]; inspected:[]; sessionExpired:[]}>();

const standaloneSession=ref<AuthSession>(), snapshot=ref<StorageCapacitySnapshot>();
const session=computed(()=>props.embedded ? props.session : standaloneSession.value);
const task=ref<StorageCapacityTask|null>(null), tracked=ref("");
const loading=ref(false), submitting=ref(false), error=ref(""), observation=ref("");
const unconfirmed=ref(false);
const canSubmit=computed(()=>canExpandApplications(session.value) && !loading.value && !submitting.value && !tracked.value && !unconfirmed.value
  && !snapshot.value?.busy && snapshot.value?.capabilities.expandApplications.available && snapshot.value.plan?.status !== "READY"
  && task.value?.state !== "rebootRequired");
const plan=computed(()=>snapshot.value?.plan);
const progress=computed(()=>storageText(storageCapacityMessage(task.value)));
const gib=(bytes:number)=>(bytes/1024**3).toFixed(1);
let closed=false, timer:ReturnType<typeof setTimeout>|undefined, retries=0;
const completed=new Set<string>();
const request=new AbortController();
function schedule(){
  if(closed || timer || !session.value?.authenticated || !(tracked.value || snapshot.value?.busy)) return;
  timer=setTimeout(()=>{timer=undefined;void inspect(false);},Math.min(15_000,1000*2**Math.min(retries,4)));
}
function accept(value:StorageCapacitySnapshot){
  snapshot.value=value; retries=0;
  if(value.task?.state === "succeeded" && !completed.has(value.task.id)){completed.add(value.task.id);emit("expanded");}
  if(tracked.value){
    if(value.task?.id===tracked.value){
      task.value=value.task;
      if(!capacityTaskActive(value.task)){tracked.value="";observation.value="";}
    }else{
      observation.value="原扩展任务的记录暂时无法核实，继续检查设备状态。";
    }
  }else{
    task.value=value.task;
    if(capacityTaskActive(value.task)) tracked.value=value.task!.id;
  }
}
async function inspect(clearError=true){
  if(closed || loading.value || submitting.value) return;
  loading.value=true;
  if(clearError) error.value="";
  try { const value=await gateway.read(request.signal);if(!closed){accept(value);if(clearError && !tracked.value && !value.busy){unconfirmed.value=false;observation.value="";}if(!clearError)error.value="";} }
  catch(failure){
    if(closed)return;
    snapshot.value=undefined;
    retries++;error.value=storageCapacityErrorMessage(failure);
    if(failure instanceof GatewayHttpError && [401,403].includes(failure.status)) {
      standaloneSession.value=undefined;
      if(props.embedded) emit("sessionExpired");
      return;
    }
  }finally{loading.value=false;if(!closed)schedule();}
}
async function refresh(){
  if(closed || submitting.value || loading.value)return;
  if(!props.embedded) {
    try{standaloneSession.value=await authGateway.readSession();}catch{standaloneSession.value=undefined;}
  }
  if(!closed) {
    await inspect();
    if(!closed) emit("inspected");
  }
}
async function expand(target?: number){
  if(!canSubmit.value || !plan.value || !session.value?.csrfToken)return;
  const planId=plan.value.planId;
  submitting.value=true;error.value="";observation.value="";
  try{
    const value=target === undefined
      ? await gateway.expand(planId,session.value.csrfToken,request.signal)
      : await gateway.expand(planId,session.value.csrfToken,request.signal,target);
    if(closed)return;
    unconfirmed.value=false;
    accept(value);
  }catch(failure){
    if(closed)return;
    unconfirmed.value=true;
    error.value=storageCapacityErrorMessage(failure);
    // A missing HTTP reply does not permit another write. Recover the accepted task by observation.
    try{
      const value=await gateway.read(request.signal);
      if(closed)return;
      accept(value);
      const matches=value.task?.planId===planId && (target===undefined || value.task.targetPartitionBytes===target);
      if(matches)unconfirmed.value=false;
      if(failure instanceof GatewayHttpError && [409,503].includes(failure.status))unconfirmed.value=false;
      if(matches && value.task && capacityTaskActive(value.task))tracked.value=value.task.id;
    }catch{if(!closed){snapshot.value=undefined;observation.value="尚未确认设备是否受理，请重新检查容量后再操作。";}}
  }finally{submitting.value=false;if(!closed)schedule();}
}
onMounted(()=>void refresh());
onBeforeUnmount(()=>{closed=true;request.abort();if(timer)clearTimeout(timer);});
defineExpose({ plan, canSubmit, expand, refresh });
</script>

<template>
  <div class="native-capacity">
    <ActionButton v-if="!embedded" class="native-capacity-refresh" :action="refresh" :disabled="loading || submitting">{{ t('重新检查', 'Check again') }}</ActionButton>
    <dl v-if="!embedded && plan" class="native-capacity-values">
      <div><dt>{{ t('当前应用容量', 'Current app capacity') }}</dt><dd>{{ gib(plan.filesystemBytes) }} GiB</dd></div>
      <div><dt>{{ t('扩展目标容量', 'Target capacity') }}</dt><dd>{{ gib(plan.targetPartitionBytes) }} GiB</dd></div>
      <div><dt>{{ t('可增加的磁盘空间', 'Space available for expansion') }}</dt><dd>{{ gib(Math.max(0,plan.targetPartitionBytes-plan.currentPartitionBytes)) }} GiB</dd></div>
    </dl>
    <p v-if="progress" role="status">{{ progress }}</p>
    <p v-if="observation" role="status">{{ storageText(observation) }}</p>
    <p v-if="error" role="status">{{ storageText(error) }}</p>
    <p v-else-if="!snapshot && loading" role="status">{{ t('正在检查磁盘容量…', 'Checking disk capacity…') }}</p>
    <p v-else-if="snapshot?.busy && !tracked" role="status">{{ t('设备正在处理其他维护操作，完成后继续检查。', 'Waiting for another maintenance task to finish.') }}</p>
    <p v-else-if="plan?.status === 'READY' && !tracked">{{ t('应用区已使用全部可扩展空间。', 'All available space is allocated to apps.') }}</p>
    <p v-if="session && !canExpandApplications(session)">{{ t('当前账号没有系统维护权限。', 'Your account lacks maintenance permission.') }}</p>
    <div v-if="!embedded || plan?.status === 'PARTITION_READY'" class="native-capacity-actions"><ActionButton :action="() => expand()" :disabled="!canSubmit">{{ plan?.status === 'PARTITION_READY' ? t('完成应用空间扩展', 'Finish expanding app storage') : t('使用剩余空间扩展', 'Expand into free space') }}</ActionButton></div>
  </div>
</template>

<style scoped>
.native-capacity-values {display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:18px;margin:20px 0;}
.native-capacity-values dd {margin:6px 0 0;font-size:24px;font-weight:700;font-variant-numeric:tabular-nums;}
.native-capacity-actions {display:flex;align-items:center;flex-wrap:wrap;gap:16px;margin-top:18px;}
.native-capacity-refresh {flex-shrink:0;white-space:nowrap;}
</style>
