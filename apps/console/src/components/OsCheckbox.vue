<script setup lang="ts">
import { computed, inject, onBeforeUnmount, onMounted, onUpdated, ref } from "vue";
import { bindCheckbox } from "@elysium/ui";
import { consoleGlassPreferences } from "../integrations/elysium-ui/appearance";
import OsGlass from "./OsGlass.vue";

const root = ref<HTMLElement>();
const preferences = inject(consoleGlassPreferences);
const blur = computed(() => Math.min(2, preferences?.value.blur ?? 2));

// Separately installed apps can run on a host predating bindCheckbox.
// There the native :checked selector alone controls the mounted mark.
const lazy = typeof bindCheckbox === "function";
const showMark = ref(!lazy);
let input: HTMLInputElement | null = null;
let binding: ReturnType<typeof bindCheckbox> | undefined;

function sync() {
  if (!lazy) return;
  const current = root.value!.querySelector<HTMLInputElement>(":scope > input[type=checkbox]");
  if (current === input) {
    binding?.refresh();
    return;
  }
  binding?.dispose();
  input = current;
  binding = input ? bindCheckbox(input, state => { showMark.value = state !== "unchecked"; }) : undefined;
}
onMounted(sync);
onUpdated(sync);
onBeforeUnmount(() => binding?.dispose());
</script>

<template>
  <span ref="root" class="os-checkbox">
    <slot />
    <OsGlass as="span" class="os-checkbox__box" aria-hidden="true" :blur="blur" :opacity="24" :optical="false">
      <svg v-if="showMark" class="os-checkbox__mark" viewBox="0 0 18 18" fill="none" stroke="currentColor"
        stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <path class="check-tick" d="M4.5 9.25 7.5 12.25 13.5 5.75" />
        <path class="check-mixed" d="M4.5 9h9" />
      </svg>
    </OsGlass>
  </span>
</template>

<style>
/* Ship these styles with the independently replaceable app, including on older hosts. */
label:has(> .os-checkbox) {
  display:flex; align-items:center; gap:10px; min-height:44px; min-width:0;
  overflow-wrap:anywhere;
}
label:has(> .os-checkbox > input:enabled), .os-checkbox > input:enabled { cursor:pointer; }
.os-checkbox { display:grid; position:relative; flex:none; width:18px; height:18px; }
.os-checkbox > * { grid-area:1/1; width:100%; height:100%; pointer-events:none; }
.os-checkbox > input[type=checkbox] { margin:0; width:100%; height:100%; pointer-events:auto; }
.os-checkbox > input:focus-visible { outline:2px solid var(--os-muted); outline-offset:3px; }

@media (forced-colors:none) {
  .os-checkbox > input { appearance:none; padding:0; background:none; border:0; border-radius:5px; }
  .os-checkbox > .os-checkbox__box {
    border-radius:5px; color:color-mix(in srgb,var(--os-muted) 88%,var(--os-solid));
  }
  .os-checkbox__box > .os-glass__lens { box-shadow:0 1px 3px var(--os-shadow); }
  .os-checkbox__box .os-glass__surface { border:1px solid color-mix(in srgb,var(--os-muted) 75%,transparent); }
  label:hover > .os-checkbox > input:enabled + .os-checkbox__box .os-glass__surface,
  .os-checkbox__box[data-eu-material=opaque] .os-glass__surface { border-color:var(--os-muted); }
  .os-checkbox__box[data-eu-material=opaque] > .os-glass__lens { box-shadow:none; }
  .os-checkbox > input:disabled + .os-checkbox__box { opacity:.55; }
  .os-checkbox__mark { display:block; width:100%; height:100%; }
  .os-checkbox__box[data-eu-material=glass] .os-checkbox__mark { filter:drop-shadow(0 .5px 0 var(--os-edge)); }
  .os-checkbox__mark path { display:none; }
  .os-checkbox > input:checked:not(:indeterminate) + .os-checkbox__box .check-tick,
  .os-checkbox > input:indeterminate + .os-checkbox__box .check-mixed { display:block; }
}
@media (forced-colors:active) {
  .os-checkbox > .os-checkbox__box { display:none; }
  .os-checkbox > input:focus-visible { outline-color:Highlight; }
}
</style>
