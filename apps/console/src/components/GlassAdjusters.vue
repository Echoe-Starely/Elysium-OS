<script setup lang="ts">
import { t } from "../services/language";
import { computed } from "vue";
import OsGlass from "./OsGlass.vue";
import { filledRail } from "../integrations/elysium-ui/rail";
import { DEFAULT_GLASS_OPACITY, type GlassTheme, type LiquidGlassPreferences } from "../services/glassPreferences";

const props = withDefaults(defineProps<{ theme?: GlassTheme; defaultOpacity?: number }>(), { defaultOpacity: DEFAULT_GLASS_OPACITY });
const glass = defineModel<LiquidGlassPreferences>({ required: true });
const fields = [
  { key: "refraction", get label() { return t('折射强度', 'Refraction'); }, max: 48, unit: "" },
  { key: "blur", get label() { return t('模糊度', 'Blur'); }, max: 32, unit: " px" },
  { key: "opacity", get label() { return t('不透明度', 'Opacity'); }, max: 100, unit: "%" },
] as const;
const visibleFields = computed(() => props.theme ? fields : fields.slice(0, 2));
const values = computed(() => ({
  refraction: glass.value.refraction,
  blur: glass.value.blur,
  opacity: (props.theme && glass.value.opacity?.[props.theme]) ?? props.defaultOpacity,
}));

function update(key: (typeof fields)[number]["key"], event: Event) {
  const value = (event.target as HTMLInputElement).valueAsNumber;
  if (key !== "opacity") {
    glass.value = { ...glass.value, [key]: value };
  } else if (props.theme) {
    glass.value = { ...glass.value, opacity: { ...glass.value.opacity, [props.theme]: value } };
  }
}
</script>

<template>
  <label v-for="field in visibleFields" :key="field.key" class="field range-field">
    <span class="range-label">{{ field.label }} <output>{{ values[field.key] }}{{ field.unit }}</output></span>
    <span class="range-control" :style="{ '--range-progress': values[field.key] / field.max }">
      <OsGlass v-show="values[field.key] > 0" as="span" class="range-rail range-rail--filled" aria-hidden="true" v-bind="filledRail" />
      <OsGlass v-show="values[field.key] < field.max" as="span" class="range-rail range-rail--remaining" aria-hidden="true"
        tint="var(--range-rail-tint)" :opacity="18" :blur="2" :optical="false" />
      <input type="range" :aria-label="field.label" min="0" :max="field.max" :value="values[field.key]"
        @input="update(field.key, $event)">
    </span>
  </label>
</template>
