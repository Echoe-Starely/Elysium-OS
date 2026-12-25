<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from "vue";
import { bindNotice } from "@elysium/ui";
import { timing } from "../integrations/elysium-ui/appearance";
import OsGlass from "./OsGlass.vue";

const root = ref<HTMLElement>(), content = ref<HTMLElement>(), dismiss = ref<HTMLButtonElement>();
const message = ref("");
let notice:ReturnType<typeof bindNotice> | undefined;
function position() {
  const anchors = root.value?.parentElement?.querySelectorAll<HTMLElement>(".console-toolbar, .console-layout--top > .navigation, .world-appbar");
  const bottoms = Array.from(anchors ?? []).map(element => element.getBoundingClientRect())
    .filter(rect => rect.height > 0 && rect.bottom > 0 && rect.top < window.innerHeight).map(rect => rect.bottom);
  if (root.value) root.value.style.top = `${Math.max(76, ...bottoms.map(bottom => bottom + 12))}px`;
}
onMounted(() => {
  notice = bindNotice({root:root.value!, content:content.value!, dismiss:dismiss.value!}, {
    duration:3000,
    enter:{keyframes:[{opacity:0,transform:"translateY(-8px)"},{opacity:1,transform:"translateY(0)"}],timing:timing(240),reducedMotion:"system"},
    exit:{keyframes:[{opacity:1,transform:"translateY(0)"},{opacity:0,transform:"translateY(-4px)"}],timing:timing(160),reducedMotion:"system"},
  });
  window.addEventListener("resize", position, {passive:true});
});
onBeforeUnmount(() => { window.removeEventListener("resize", position); notice?.dispose(); });
defineExpose({show(value:string) { message.value = value; position(); notice?.show(); }});
</script>

<template>
  <!-- Remains within the theme/material scope; native Popover supplies the top layer. -->
  <div ref="root" class="os-notice" hidden>
    <div ref="content">
      <OsGlass as="div" class="os-notice__card">
        <svg class="os-notice__icon" viewBox="0 0 20 20" aria-hidden="true"><circle cx="10" cy="10" r="8" /><path d="m6 10 2.5 2.5L14 7" /></svg>
        <span role="status" aria-live="polite" aria-atomic="true">{{ message }}</span>
        <button ref="dismiss" class="os-notice__dismiss" type="button" aria-label="关闭提示"><svg viewBox="0 0 20 20" aria-hidden="true"><path d="m6 6 8 8M14 6l-8 8" /></svg></button>
      </OsGlass>
    </div>
  </div>
</template>
