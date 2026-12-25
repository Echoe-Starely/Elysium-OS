<script setup lang="ts">
import { t } from "../services/language";
import { onBeforeUnmount, onMounted, ref, watch } from "vue";
import { bindSelectionIndicator, type ElysiumChangeDetail } from "@elysium/ui";
import { timing } from "../integrations/elysium-ui/appearance";
import OsGlass from "./OsGlass.vue";
const props = defineProps<{ theme: "light" | "dark"; iconOnly?: boolean }>();
const sun = "M14 10a4 4 0 1 0-8 0 4 4 0 1 0 8 0ZM10 1v2m0 14v2M1 10h2m14 0h2M3.636 3.636 5.05 5.05m9.9 9.9 1.414 1.414M3.636 16.364l1.414-1.414m9.9-9.9 1.414-1.414";
const moon = "M10 2C5.58172 2 2 5.58172 2 10s3.58172 8 8 8 8-3.58172 8-8c-1.1.6-2.8.85-4.5.25C9.9 9 8.8 5.3 10 2Z";
const emit = defineEmits<{ theme: [value: "light" | "dark"] }>();
const options = ref<HTMLElement>();
const indicator = ref<HTMLElement>();
let selection: ReturnType<typeof bindSelectionIndicator> | undefined;
const selectionConfig = () => ({
  target: options.value?.querySelector<HTMLElement>(`button[value="${props.theme}"]`) ?? null,
  timing: timing(240),
  reducedMotion: "system" as const,
});
onMounted(() => {
  if (options.value && indicator.value) {
    selection = bindSelectionIndicator({ root: options.value, indicator: indicator.value }, selectionConfig());
  }
});
watch(() => props.theme, () => selection?.update(selectionConfig()), { flush: "post" });
onBeforeUnmount(() => selection?.dispose());

function select(event: CustomEvent<ElysiumChangeDetail>) {
  if (event.detail.value === "light" || event.detail.value === "dark") emit("theme", event.detail.value);
}
</script>

<template>
  <div class="theme-tools" :class="{ 'theme-tools--icons':iconOnly }">
    <OsGlass as="div" class="theme-switcher" :tint="iconOnly ? '#171020' : undefined" :opacity="iconOnly ? 48 : undefined">
      <eu-segmented ref="options" :aria-label="t('主题', 'Theme')" :value="theme" @eu-change="select">
        <span v-if="!iconOnly" ref="indicator" class="theme-switcher__selection" aria-hidden="true">
          <OsGlass as="span" class="theme-switcher__selection-glass" tint="var(--os-control-tint)" />
        </span>
        <button value="light" type="button" :aria-label="iconOnly ? t('浅色模式', 'Light theme') : undefined" :title="iconOnly ? t('浅色模式', 'Light theme') : undefined"><svg v-if="iconOnly" viewBox="0 0 20 20" aria-hidden="true"><path :d="sun" /></svg><template v-else>{{ t('浅色', 'Light') }}</template></button>
        <button value="dark" type="button" :aria-label="iconOnly ? t('深色模式', 'Dark theme') : undefined" :title="iconOnly ? t('深色模式', 'Dark theme') : undefined"><svg v-if="iconOnly" viewBox="0 0 20 20" aria-hidden="true"><path :d="moon" transform="translate(.5 -.5)" /></svg><template v-else>{{ t('深色', 'Dark') }}</template></button>
      </eu-segmented>
      <button v-if="iconOnly" type="button" class="theme-switcher__compact" :aria-label="theme === 'dark' ? t('切换为浅色模式', 'Switch to light theme') : t('切换为深色模式', 'Switch to dark theme')" @click="emit('theme',theme === 'dark' ? 'light' : 'dark')"><svg viewBox="0 0 20 20" aria-hidden="true"><path :d="theme === 'dark' ? moon : sun" :transform="theme === 'dark' ? 'translate(.5 -.5)' : undefined" /></svg></button>
    </OsGlass>
  </div>
</template>
