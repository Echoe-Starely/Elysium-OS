import type { ElysiumMotionConfiguration, ElysiumThemeConfiguration } from "@elysium/ui";
import type { InjectionKey, Ref } from "vue";
import { DEFAULT_GLASS_OPACITY, type LiquidGlassPreferences } from "../../services/glassPreferences";

export const consoleGlassPreferences: InjectionKey<Ref<{blur: number; opacity?: number; displacement: number}>> = Symbol("consoleGlassPreferences");

const light: ElysiumThemeConfiguration["light"] = {
  "--os-canvas": "#eeeeee", "--os-shape": "#d5d5d5", "--os-highlight": "#ffffff",
  "--os-text": "#161616", "--os-muted": "#353535", "--os-solid": "#f5f5f5",
  "--os-tint": "#ffffff", "--os-edge": "#ffffffce", "--os-divider": "#00000020",
  "--os-selection": "#ffffffa8", "--os-shadow": "#00000014", "--os-blue": "#2c62d5",
};
const dark: typeof light = {
  "--os-canvas": "#171717", "--os-shape": "#323232", "--os-highlight": "#232323",
  "--os-text": "#f6f6f6", "--os-muted": "#e0e0e0", "--os-solid": "#242424",
  "--os-tint": "#161616", "--os-edge": "#ffffff39", "--os-divider": "#ffffff28",
  "--os-selection": "#ffffff25", "--os-shadow": "#00000038", "--os-blue": "#8daeff",
};

export function consoleTheme(mode: ElysiumThemeConfiguration["mode"], opacity?: LiquidGlassPreferences["opacity"]): ElysiumThemeConfiguration {
  const lightPalette = { ...light, "--os-glass-opacity": `${opacity?.light ?? DEFAULT_GLASS_OPACITY}%` };
  return {
    mode, variables: {},
    light: lightPalette,
    dark: { ...dark, "--os-glass-opacity": `${opacity?.dark ?? DEFAULT_GLASS_OPACITY}%` },
    required: Object.keys(lightPalette),
  };
}

export function timing(duration: number): ElysiumMotionConfiguration["timing"] {
  return { duration, delay: 0, easing: "cubic-bezier(.23,1,.32,1)", iterations: 1, direction: "normal", fill: "both" };
}
