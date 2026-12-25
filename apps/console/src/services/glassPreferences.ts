export type GlassTheme = "light" | "dark";
type GlassOpacity = Partial<Record<GlassTheme, number>>;

export const DEFAULT_GLASS_OPACITY = 58;

export interface LiquidGlassPreferences {
  refraction: number;
  blur: number;
  opacity?: GlassOpacity;
}

export const GLASS_PREFERENCES_KEY = "elysium-os.interface.glass.v1";

function bounded(value: unknown, fallback: number, maximum: number): number {
  return typeof value === "number" && Number.isFinite(value)
    ? Math.min(maximum, Math.max(0, value))
    : fallback;
}

function normalize(value: unknown): LiquidGlassPreferences {
  const saved = value && typeof value === "object" ? value as Record<string, unknown> : {};
  const opacity: GlassOpacity = {};
  if (saved.opacity && typeof saved.opacity === "object") {
    const input = saved.opacity as Record<string, unknown>;
    for (const theme of ["light", "dark"] as const) {
      const value = input[theme];
      if (typeof value === "number" && Number.isFinite(value)) opacity[theme] = bounded(value, DEFAULT_GLASS_OPACITY, 100);
    }
  }
  return {
    refraction: bounded(saved.refraction, 20, 48),
    blur: bounded(saved.blur ?? saved.liquidBlur, 8, 32),
    ...(Object.keys(opacity).length ? { opacity } : {}),
  };
}

export function readGlassPreferences(storage?: Pick<Storage, "getItem">): LiquidGlassPreferences {
  try {
    return normalize(JSON.parse((storage ?? window.localStorage).getItem(GLASS_PREFERENCES_KEY) ?? "null"));
  } catch {
    return normalize(undefined);
  }
}

export function writeGlassPreferences(value: LiquidGlassPreferences, storage?: Pick<Storage, "setItem">): boolean {
  try {
    (storage ?? window.localStorage).setItem(GLASS_PREFERENCES_KEY, JSON.stringify(normalize(value)));
    return true;
  } catch {
    return false;
  }
}
