<script setup lang="ts">
import OsTabs from "./OsTabs.vue";
import OsGlass from "./OsGlass.vue";
import ThemeControl from "./ThemeControl.vue";
defineProps<{ name:string; mark:string; theme:"light"|"dark"; modelValue:string; tabs:{value:string;label:string}[] }>();
const emit = defineEmits<{ "update:modelValue":[value:string]; theme:[value:"light"|"dark"]; close:[] }>();
</script>
<template>
  <div class="app-view">
    <OsTabs :model-value="modelValue" :items="tabs" :label="name + ' 导航'" header @update:model-value="emit('update:modelValue',$event)">
      <template #rail-start><div class="brand app-brand"><span aria-hidden="true">{{ mark }}</span><strong>{{ name }}</strong></div></template>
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
