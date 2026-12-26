// Injected by the app build, scoped to this ES module. Older hosts can render
// these images without knowing how to read kit icons.
declare const ElysiumIcons: readonly [string, string];

export function nativeLogo(id: string) {
  const source = (theme: "light" | "dark") => typeof ElysiumIcons === "undefined"
    ? "/api/v1/apps/" + encodeURIComponent(id) + "/icon?theme=" + theme
    : "data:image/png;base64," + ElysiumIcons[theme === "light" ? 0 : 1];
  return { light: source("light"), dark: source("dark") };
}
