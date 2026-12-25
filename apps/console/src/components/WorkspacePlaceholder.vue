<script setup lang="ts">
import { t } from "../services/language";
import PageHeading from "./PageHeading.vue";
import OsGlass from "./OsGlass.vue";
defineProps<{ title:string; description:string; error?:string; checking:boolean }>();
defineEmits<{ retry:[] }>();
</script>
<template>
  <PageHeading class="page-heading"><div><h1>{{ title }}</h1><p>{{ description }}</p></div></PageHeading>
  <div class="workspace-placeholder" :aria-busy="checking">
    <OsGlass class="card wide">
      <p role="status">{{ checking ? t('正在更新页面…', 'Updating page…') : error }}</p>
      <button v-if="!checking" type="button" class="pill" @click="$emit('retry')">{{ t('重新连接', 'Reconnect') }}</button>
      <div v-else class="workspace-placeholder__lines" aria-hidden="true"><span></span><span></span><span></span></div>
    </OsGlass>
  </div>
</template>
