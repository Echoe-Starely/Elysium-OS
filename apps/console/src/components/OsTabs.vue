<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref, useId, watch } from "vue";
import { bindSelectionIndicator, bindTabs, type ElysiumChangeDetail } from "@elysium/ui";
import { timing } from "../integrations/elysium-ui/appearance";
import OsGlass from "./OsGlass.vue";
import InstalledIcon from "./InstalledIcon.vue";
import BrandLogo from "./BrandLogo.vue";

const props = defineProps<{ items: {value: string; label: string; mark?: string}[]; modelValue: string; presentedValue?: string; label: string; dock?: boolean; theme?:"light"|"dark"; header?: boolean; placeOnFirstLayout?: boolean }>();
const emit = defineEmits<{ "update:modelValue": [value: string] }>();
const id = useId(), root = ref<HTMLElement>(), tablist = ref<HTMLElement>(), indicator = ref<HTMLElement>();
let tabs: ReturnType<typeof bindTabs> | undefined, selection: ReturnType<typeof bindSelectionIndicator> | undefined;
let firstLayout: ResizeObserver | undefined;
const buttonId = (value: string) => `${id}-${value}-tab`;
const panelId = (value: string) => `${id}-${value}-panel`;
const get = (id: string) => root.value!.ownerDocument.getElementById(id)!;
const config = () => ({
  items: props.items.map(({value}) => ({value, tab: get(buttonId(value)) as HTMLButtonElement, panel: get(panelId(value)), disabled:false})),
  value:props.modelValue, label:props.label, orientation:"horizontal" as const, activation:"automatic" as const, direction:"ltr" as const,
});
function indicatorConfig(value: string, source: ElysiumChangeDetail['source']) {
  return { target: get(buttonId(value)), timing: timing(240), reducedMotion: source === 'keyboard' ? 'reduce' as const : 'system' as const };
}
function changed(event: CustomEvent<ElysiumChangeDetail>) {
  if (event.target !== root.value) return;
  const next = indicatorConfig(event.detail.value,event.detail.source);
  const list = tablist.value;
  if (props.header && list && list.scrollWidth > list.clientWidth) {
    next.target.scrollIntoView({ block:"nearest", inline:"nearest" });
  }
  selection?.update(next);
  emit("update:modelValue", event.detail.value);
}
function bindIndicator() {
  selection = bindSelectionIndicator({root:tablist.value!,indicator:indicator.value!},indicatorConfig(props.modelValue,'programmatic'));
}
onMounted(() => {
  tabs = bindTabs({root:root.value!,tablist:tablist.value!},config());
  if (!props.placeOnFirstLayout) return bindIndicator();
  // ResizeObserver delivers after layout and before paint. Tabs and keyboard
  // semantics are already bound, so the first visible indicator uses the current tab.
  firstLayout = new ResizeObserver(([entry]) => {
    if (!firstLayout || !entry.contentRect.width || !entry.contentRect.height) return;
    firstLayout.disconnect();
    firstLayout = undefined;
    bindIndicator();
  });
  firstLayout.observe(tablist.value!);
});
watch(() => [props.items,props.modelValue], () => {
  tabs?.update(config());
  selection?.update(indicatorConfig(props.modelValue,'programmatic'));
}, {flush:'post'});
onBeforeUnmount(() => {
  firstLayout?.disconnect();
  firstLayout = undefined;
  selection?.dispose();
  tabs?.dispose();
});
</script>

<template>
  <div ref="root" :class="{ 'os-tabs--dock':dock && items.length > 1 }" @eu-tab-change="changed">
    <component :is="dock || header ? OsGlass : 'div'" v-show="items.length > 1" :data-workspace-navigation="header ? '' : undefined" :class="{ 'os-tabs__dock':dock, 'os-card world-appbar':header }" v-bind="dock || header ? {as:header ? 'header' : 'div',optical:true} : {}">
      <slot name="rail-start" />
      <div ref="tablist" class="os-tabs__list" :class="{ 'os-tabs__list--dock':dock }">
        <span ref="indicator" class="os-tabs__selection" aria-hidden="true">
          <OsGlass v-if="(dock || header) && items.length > 1" as="span" class="os-tabs__selection-glass"
            tint="var(--os-tab-selection-tint,var(--os-control-tint))" />
        </span>
        <button v-for="item in items" :id="buttonId(item.value)" :key="item.value" type="button"><BrandLogo v-if="dock && item.value === 'console'" /><InstalledIcon v-else-if="dock && theme" :id="item.value" :theme="theme" restore class="dock-logo" /><span v-else-if="item.mark" class="app-letter" aria-hidden="true">{{ item.mark }}</span>{{ item.label }}</button>
      </div>
      <slot name="rail-end" />
    </component>
    <slot name="before-panels" />
    <div v-for="item in items" :id="panelId(item.value)" :key="item.value" class="os-tabs__panel" :hidden="modelValue !== item.value"
      :data-workspace-panel="dock ? item.value : undefined" :data-presented="presentedValue !== undefined && presentedValue !== modelValue ? presentedValue === item.value : undefined">
      <slot :name="item.value" />
    </div>
  </div>
</template>

<style scoped>
.dock-logo { flex:none; width:38px; height:26px; margin-inline:-6px; }
</style>
