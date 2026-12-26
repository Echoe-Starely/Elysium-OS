<script setup lang="ts">
import InstalledIcon from "./InstalledIcon.vue";
import OsTabs from "./OsTabs.vue";
import OsGlass from "./OsGlass.vue";
import ThemeControl from "./ThemeControl.vue";
defineProps<{ name:string; appId?:string; logo?:Record<"light"|"dark",string>; theme:"light"|"dark"; modelValue:string; tabs:{value:string;label:string}[] }>();
const emit = defineEmits<{ "update:modelValue":[value:string]; theme:[value:"light"|"dark"]; close:[] }>();
</script>
<template>
  <div class="app-view">
    <OsTabs :model-value="modelValue" :items="tabs" :label="name + ' 导航'" header @update:model-value="emit('update:modelValue',$event)">
      <template #rail-start>
        <div class="brand app-brand">
          <img v-if="logo" class="app-brand-logo" :src="logo[theme]" alt="" draggable="false">
          <InstalledIcon v-else-if="appId" class="app-brand-logo" :id="appId" :theme="theme" restore />
          <strong>{{ name }}</strong>
        </div>
      </template>
      <template #rail-end>
        <ThemeControl :theme="theme" @theme="emit('theme',$event)" />
        <OsGlass as="button" type="button" class="pill app-header-action" tint="var(--os-control-tint)" @click="emit('close')">
          <span>关闭界面</span>
        </OsGlass>
      </template>
      <template v-for="item in tabs" :key="item.value" #[item.value]><div class="app-page"><slot :name="item.value" /></div></template>
    </OsTabs>
  </div>
</template>

<style scoped>
.app-view { -webkit-tap-highlight-color:transparent; }
@media (hover:none), (pointer:coarse) {
  .app-view :deep(:where(button:enabled,a[href],summary):active) { opacity:.76; }
}
.app-brand-logo { display:block; flex:none; width:64px; height:36px; margin-inline:-8px; object-fit:contain; }
@media (max-width: 450px) {
  .app-brand-logo { width:52px; height:32px; }
  .app-brand { gap:8px; font-size:15px; }
  .app-view :deep(.world-appbar .theme-tools) { padding:2px 0; }
  .app-view :deep(.world-appbar .theme-tools button) { min-width:41px; padding-inline:7px; }
  .app-view :deep(.world-appbar .app-header-action) { padding-inline:0.65rem; }
}
@media (max-width:379px) {
  .app-brand { flex-basis:100%; }
  .app-view :deep(.world-appbar .theme-tools) { margin-left:0; }
  .app-view :deep(.world-appbar .app-header-action) { margin-left:auto; }
}
</style>
