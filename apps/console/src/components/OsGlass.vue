<script setup lang="ts">
import { computed, inject, onBeforeUnmount, onMounted, ref, useId, watch } from "vue";
import { bindGlassMaterial, bindGlassRefraction, type ElysiumGlassBinding } from "@elysium/ui";
import { consoleGlassPreferences, timing } from "../integrations/elysium-ui/appearance";
import { observeGlassBox } from "../integrations/elysium-ui/observeGlassBox";
import { edgeTexture } from "../integrations/elysium-ui/edgeTexture";
import standardGlassMapURL from "../styles/glass-standard-map.png?inline";

const props = withDefaults(defineProps<{
  as?: string;
  optical?: boolean;
  wallpaper?: boolean;
  suspendRefraction?: boolean;
  blur?: number;
  opacity?: number;
  displacement?: number;
  tint?: string;
}>(), {
  as: "section",
  optical: true,
});

const preferences = inject(consoleGlassPreferences);
const blur = computed(() => props.blur ?? preferences?.value.blur ?? 8);
const opacity = computed(() => {
  const fixed = props.opacity ?? preferences?.value.opacity;
  return fixed === undefined ? "var(--os-surface-opacity,var(--os-glass-opacity,44%))" : `${fixed}%`;
});
const strength = computed(() => props.displacement ?? preferences?.value.displacement ?? 20);
const root = ref<HTMLElement>();
const surface = ref<HTMLElement>();
const lens = ref<HTMLElement>();
const light = ref<HTMLElement>();
const innerEdge = ref<HTMLElement>();
const outerEdge = ref<HTMLElement>();
const filter = ref<SVGFilterElement>();
const map = ref<SVGFEImageElement>();
const displacement = ref<SVGFEDisplacementMapElement>();
const filterId = `os-glass-${useId()}`;

let material: ElysiumGlassBinding | undefined;
let refraction: ReturnType<typeof bindGlassRefraction> | undefined;
let supportsRefraction = false;
let observedBox: ReturnType<typeof observeGlassBox> | undefined;
let appliedGeometry = "";
let appliedScale: number | undefined;
const media = ["(forced-colors: active)", "(prefers-reduced-transparency: reduce)", "(prefers-reduced-motion: reduce)"].map(query => matchMedia(query));

const displacementFilter = () => !props.suspendRefraction && refraction?.enabled ? `url(#${filterId})` : "";
const configuration = () => ({
  surface: {
    background: `color-mix(in srgb,${props.tint ?? "var(--os-surface-tint,var(--os-tint))"} ${opacity.value},transparent)`,
    "backdrop-filter": props.wallpaper ? "none" : `blur(${blur.value}px) ${displacementFilter()}`.trim(),
  },
  lens: {
    "border-radius": "inherit", overflow: "clip",
    "--os-glass-wallpaper-refraction": displacementFilter() || "none",
    // Taper the wider glow once the tint is almost opaque.
    "--os-glass-wide-glow": `clamp(60%,calc(100% - (${opacity.value} - 88%) * 10 / 3),100%)`,
    "--os-glass-sheen": refraction?.enabled ? `${Math.min(48, strength.value) * .12}%` : "0%",
  },
  fallback: {
    surface: { background: "var(--os-solid)" },
    lens: { "border-radius": "inherit", overflow: "clip" },
  },
  edge: {
    outerShadow: "0 0 1.8px .65px var(--os-glass-shade,rgb(50 32 28 / 32%)), 0 2px 3px -1px rgb(50 32 28 / 19%)",
    innerShadow: [
      "inset -.55px -.9px 2.2px .3px var(--os-glass-glint,rgb(255 232 203 / 66%))",
      "inset 0 0 3.3px .75px color-mix(in srgb,rgb(253 229 215 / 53%) var(--os-glass-wide-glow),transparent)",
    ].join(","),
    maskImage: [
      "radial-gradient(ellipse 48% 75% at 94% 93%,#000 5%,#000e 42%,transparent)",
      "radial-gradient(ellipse 25% 39% at 3% 6%,#0009,transparent)",
      "radial-gradient(ellipse 21% 15% at 47% 0%,#0007,transparent)",
      "linear-gradient(#0004,#0006)",
    ].join(","),
    opacity: .82 + Math.min(48, Math.max(0, strength.value)) / 280,
  },
  lighting: { idleX: 0.25, idleY: 0.2 },
  press: { scale: 1, timing: timing(0), reducedMotion: "reduce" as const },
});

function clearRefraction() {
  refraction?.dispose();
  refraction = undefined;
  appliedGeometry = "";
  appliedScale = undefined;
}

function updateRefraction(width: number, height: number, corner: string) {
  const element = root.value, graph = filter.value, image = map.value, bend = displacement.value;
  if (!element || !graph || !image || !bend || !width || !height) return;
  const radius = Math.min(parseFloat(corner) * (corner.endsWith("%") ? Math.min(width, height) / 100 : 1), width / 2, height / 2);
  const scale = Math.min(48, strength.value);
  const geometry = [width, height, radius].join("/");
  if (appliedGeometry === geometry && appliedScale === scale) return;
  const standard = new URLSearchParams(element.ownerDocument.location?.search).get("glass") === "standard";
  const url = standard ? standardGlassMapURL : edgeTexture(width, height, radius);
  if (!url) {
    clearRefraction();
    material?.update(configuration());
    return;
  }
  if (appliedGeometry !== geometry) {
    for (const node of [graph, image]) {
      node.setAttribute("width", String(width));
      node.setAttribute("height", String(height));
    }
  }
  const next = {
    mapURL: url,
    scale: standard ? -scale : scale,
    xChannel: "R" as const,
    yChannel: standard ? "B" as const : "G" as const,
    enabled: true,
  };
  if (refraction) refraction.update(next);
  else refraction = bindGlassRefraction({ root: element, filter: graph, map: image, displacement: bend }, next);
  // A resize changes the displacement map, but the material only depends on
  // the filter being enabled and the selected strength.
  if (appliedScale !== scale) material?.update(configuration());
  appliedGeometry = geometry;
  appliedScale = scale;
}

function refreshObservation() {
  if (!props.suspendRefraction && supportsRefraction && root.value && filter.value &&
      map.value && displacement.value && strength.value > 0 && !media.some(query => query.matches)) {
    // Apply the strength and edge lighting together in the pre-paint delivery.
    // Hidden cards get their latest settings when they regain a measurable box.
    // Invalidate even if a suspended filter resumes at its previous strength.
    appliedScale = undefined;
    if (observedBox) observedBox.refresh();
    else observedBox = observeGlassBox(root.value, updateRefraction);
    return;
  }
  observedBox?.dispose();
  observedBox = undefined;
  if (!props.suspendRefraction) clearRefraction();
  material?.update(configuration());
}

onMounted(() => {
  // Keep the plain blur path in engines that can parse SVG references without applying backdrop displacement.
  supportsRefraction = navigator.userAgent.includes("Chrome/") && CSS.supports("backdrop-filter", `blur(0px) url(#${filterId})`);
  material = bindGlassMaterial({
    root: root.value!, surface: surface.value!, lens: lens.value!, light: light.value!,
    edge: { inner: innerEdge.value!, outer: outerEdge.value! },
  }, configuration());
  if (supportsRefraction) {
    for (const query of media) query.addEventListener("change", refreshObservation);
    refreshObservation();
  }
});

watch([() => props.optical, () => props.suspendRefraction, strength], refreshObservation, { flush: "post" });
watch([blur, opacity, () => props.tint], () => material?.update(configuration()));

onBeforeUnmount(() => {
  observedBox?.dispose();
  for (const query of media) query.removeEventListener("change", refreshObservation);
  clearRefraction();
  material?.dispose();
});
</script>

<template>
  <component :is="as" ref="root" class="os-glass" :class="{ 'os-glass--optical': optical }">
    <div ref="outerEdge" class="os-glass__rim" aria-hidden="true"></div>
    <div ref="lens" class="os-glass__lens" aria-hidden="true">
      <div v-if="wallpaper" class="os-glass__wallpaper"></div>
      <div ref="surface" class="os-glass__surface"></div>
      <div ref="light" class="os-glass__light"></div>
      <div ref="innerEdge" class="os-glass__edge"></div>
      <svg v-if="optical" class="os-glass__filters" aria-hidden="true">
        <defs>
          <filter :id="filterId" ref="filter" x="0" y="0" filterUnits="userSpaceOnUse" primitiveUnits="userSpaceOnUse" color-interpolation-filters="sRGB">
            <feImage ref="map" x="0" y="0" preserveAspectRatio="none" result="edge-map" />
            <feDisplacementMap ref="displacement" in="SourceGraphic" in2="edge-map" />
          </filter>
        </defs>
      </svg>
    </div>
    <slot />
  </component>
</template>
