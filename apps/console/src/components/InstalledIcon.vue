<script setup lang="ts">
import { computed, ref } from "vue";
import type { RunningApp } from "../services/applicationPlatform";
const props = defineProps<{ id:string; theme:"dark"|"light"; entry?:RunningApp; restore?:boolean }>();
const failed = ref("");
const url = computed(() => {
  const { entry, id, theme, restore } = props;
  if (!/^[a-z][a-z0-9-]{0,38}[a-z0-9]$/.test(id)) return "";
  const variants = entry?.icons;
  if (!restore && (!entry || entry.id !== id || !variants?.length)) return "";
  const variant = restore || variants?.includes(theme) ? theme : variants?.[0];
  if (variant !== "light" && variant !== "dark") return "";
  const revision = entry ? "&v=" + encodeURIComponent(entry.sha256) : "";
  return "/api/v1/apps/" + id + "/icon?theme=" + variant + revision;
});
function unavailable(event:Event) {
  failed.value = (event.currentTarget as HTMLImageElement).getAttribute("src") || "";
}
</script>

<template>
  <div class="package-logo" aria-hidden="true">
    <img v-if="url && url !== failed" :key="url" :src="url" alt="" draggable="false" @error="unavailable" />
    <svg v-else viewBox="0 0 32 32" fill="none" stroke="currentColor" stroke-width="1.8">
      <rect x="3" y="3" width="26" height="26" rx="8"/>
      <rect v-for="(pos,i) in [[9,9],[18,9],[9,18],[18,18]]" :key="i" :x="pos[0]" :y="pos[1]" width="5" height="5" rx="1.4" fill="currentColor" stroke="none" />
    </svg>
  </div>
</template>
<style scoped>
.package-logo { display:grid; grid-template:minmax(0,1fr) / minmax(0,1fr); place-items:center; color:var(--os-muted); }
.package-logo img { display:block; min-inline-size:0; min-block-size:0; inline-size:100%; block-size:100%; object-fit:contain; }
.package-logo svg { inline-size:auto; block-size:77%; max-inline-size:100%; }
</style>
