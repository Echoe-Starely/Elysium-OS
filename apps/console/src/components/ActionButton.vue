<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref, watch } from "vue";
import { bindAsyncAction } from "@elysium/ui";
import OsGlass from "./OsGlass.vue";
const props = defineProps<{ action: () => unknown; disabled?: boolean; glass?: boolean; plain?: boolean }>();
const button = ref<HTMLButtonElement | InstanceType<typeof OsGlass>>();
let binding: ReturnType<typeof bindAsyncAction<void>> | undefined;
const config = () => ({ disabled: !!props.disabled, action: async () => { await props.action(); } });
function sync() { if (binding && binding.state !== "pending") binding.update(config()); }
onMounted(() => {
  const target = button.value!;
  binding = bindAsyncAction(target instanceof HTMLButtonElement ? target : target.$el, config());
});
watch(() => props.disabled, sync);
onBeforeUnmount(() => binding?.dispose());
</script>

<template>
  <component :is="glass ? OsGlass : 'button'" :as="glass ? 'button' : undefined" ref="button" type="button" :class="{ pill: !plain }" @eu-action-state.self="sync">
    <span v-if="glass"><slot /></span><slot v-else />
  </component>
</template>
