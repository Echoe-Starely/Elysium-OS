<script setup lang="ts">
import { onBeforeUnmount, ref } from "vue";
import type { ElysiumDialogElement } from "@elysium/ui";
import OsGlass from "./OsGlass.vue";

defineOptions({ inheritAttrs: false });
defineProps<{ width: string; stack?: boolean }>();
const emit = defineEmits<{ close: [] }>();
const controller = ref<ElysiumDialogElement>();
const native = ref<HTMLDialogElement>();

function showModal() { controller.value?.show(); }
function close() { controller.value?.close(); }
onBeforeUnmount(close);
defineExpose({ showModal, close, get open() { return !!native.value?.open; } });
</script>

<template>
  <eu-dialog ref="controller" class="os-dialog" @eu-close="emit('close')">
    <dialog ref="native" v-bind="$attrs">
      <OsGlass as="div" :opacity="78" :blur="17">
        <div class="os-dialog__body" :class="{ 'os-dialog__body--stack': stack }">
          <slot />
        </div>
      </OsGlass>
    </dialog>
  </eu-dialog>
</template>

<style scoped>
.os-dialog { display: contents; }
.os-dialog > dialog {
  margin: auto;
  inline-size: min(v-bind(width), calc(100% - 24px));
  max-inline-size: none;
  max-block-size: none;
  padding: 0;
  border: 0;
  overflow: visible;
  color: var(--os-text);
  background: transparent;
}
.os-dialog > dialog::backdrop { background: #0006; }
.os-dialog__body {
  max-block-size: calc(100dvh - 32px);
  padding: clamp(14px, 3vw, 24px);
  border-radius: inherit;
  overflow: auto;
  overscroll-behavior: contain;
  overflow-wrap: anywhere;
  text-align: start;
}
.os-dialog__body--stack { display: flex; flex-direction: column; gap: 12px; }
@media (max-height: 520px) {
  .os-dialog__body--stack { display: grid; grid-template-columns: minmax(0, 1fr); grid-auto-rows: max-content; }
}
</style>
