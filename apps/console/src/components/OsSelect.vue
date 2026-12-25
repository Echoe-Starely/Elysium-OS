<script setup lang="ts">
import { t } from "../services/language";
import { computed, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { bindSelect, bindSelectTransition, type ElysiumSelectOption } from "@elysium/ui";
import OsGlass from "./OsGlass.vue";
import { timing } from "../integrations/elysium-ui/appearance";

const props = defineProps<{ label: string; modelValue: string; options: Omit<ElysiumSelectOption,"disabled">[]; disabled?: boolean }>();
const emit = defineEmits<{ "update:modelValue": [value: string] }>();
const root = ref<HTMLElement>(), control = ref<HTMLElement>(), trigger = ref<HTMLButtonElement>(), popup = ref<HTMLElement>(), listbox = ref<HTMLElement>();
function layout(event: Event) {
  if (event.target !== root.value) return;
  const height = control.value!.getBoundingClientRect().height;
  popup.value!.style.setProperty("--os-select-control-height", `${height}px`);
}
const display = computed(() => props.options.find(option=>option.value===props.modelValue)?.label ?? (props.modelValue || t('请选择', 'Choose an option')));
const configuration = () => ({label:props.label,value:props.modelValue,options:props.options.map(option=>({...option,disabled:false})),disabled:!!props.disabled,editable:false,omitSelected:true,geometry:{gap:0,inset:12,maxHeight:280,measureListbox:true},typeaheadMilliseconds:650});
let select: ReturnType<typeof bindSelect> | undefined, motion: ReturnType<typeof bindSelectTransition> | undefined;

onMounted(() => {
  const elements = {root:root.value!,control:control.value!,trigger:trigger.value!,popup:popup.value!,listbox:listbox.value!};
  motion = bindSelectTransition(elements, {
    expandTiming: timing(240), collapseTiming: timing(160), reducedMotion: 'system', animateControlEdge: false,
  });
  select = bindSelect(elements,configuration());
});
watch(configuration, config=>select?.update(config),{flush:'post'});
onBeforeUnmount(() => { motion?.dispose(); select?.dispose(); });
</script>

<template>
  <div ref="root" class="os-select" @eu-select-layout="layout" @eu-select-change="emit('update:modelValue',$event.detail.value)">
    <span class="os-select__label">{{ label }}</span>
    <div ref="control" class="os-select__control">
      <OsGlass as="div" class="os-select__material" tint="var(--os-control-tint)" />
      <button ref="trigger" class="os-select__value" :disabled="disabled" type="button">
        <span>{{ display }}</span><span class="os-select__arrow" aria-hidden="true"></span>
      </button>
    </div>
    <div ref="popup" class="os-select__popup" hidden>
      <!-- The top layer paints one outline across the control and clipped options. -->
      <OsGlass as="div" class="os-select__material os-select__joined" tint="var(--os-control-tint)" />
      <div class="os-select__value os-select__preview" aria-hidden="true">
        <span>{{ display }}</span><span class="os-select__arrow"></span>
      </div>
      <div class="os-select__clip"><div ref="listbox" class="os-select__options"></div></div>
    </div>
  </div>
</template>
