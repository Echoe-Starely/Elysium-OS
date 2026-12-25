<script setup lang="ts">
import { t } from "../services/language";
import { onBeforeUnmount, onMounted, ref, watch } from "vue";
import { bindSelectionIndicator } from "@elysium/ui";
import { timing } from "../integrations/elysium-ui/appearance";
import OsGlass from "./OsGlass.vue";

const props = defineProps<{ items:{id:string;label:string;icon:string}[]; active:string; placement:"left"|"top" }>();
const emit = defineEmits<{ navigate:[value:string] }>();
const root = ref<HTMLElement>();
const indicator = ref<HTMLElement>();
let selection: ReturnType<typeof bindSelectionIndicator> | undefined;
const configuration = () => ({
  target:root.value?.querySelector<HTMLElement>('button[aria-current="page"]') ?? null,
  timing:timing(240),
  reducedMotion:"system" as const,
});
onMounted(() => {
  selection = bindSelectionIndicator({root:root.value!,indicator:indicator.value!},configuration());
});
watch(() => props.active, () => selection?.update(configuration()), {flush:"post"});
watch(() => [props.placement, props.items], () => selection?.refresh(), {flush:"post"});
onBeforeUnmount(() => selection?.dispose());
</script>

<template>
  <nav ref="root" class="primary-navigation" :aria-label="t('主导航', 'Main navigation')">
    <span ref="indicator" class="primary-selection" aria-hidden="true">
      <OsGlass
        as="span"
        class="primary-selection__glass"
        tint="color-mix(in srgb,var(--os-text) 12%,var(--os-highlight))"
        :opacity="42"
      />
    </span>
    <button v-for="item in items" :key="item.id" type="button" :aria-current="active === item.id ? 'page' : undefined" @click="emit('navigate',item.id)">
      <svg viewBox="0 0 20 20" aria-hidden="true"><path :d="item.icon" /></svg>{{ item.label }}
    </button>
  </nav>
</template>
