export type NavigationPlacement = "left" | "top";

export const interfaceLocale = "zh-CN";
export const interfaceTimeZone = "Asia/Shanghai";

const NAVIGATION_PLACEMENT_KEY = "elysium-os.interface.navigation-placement.v1";

function isNavigationPlacement(value: string | null): value is NavigationPlacement {
  return value === "left" || value === "top";
}
export function readNavigationPlacement(storage: Pick<Storage, "getItem"> = window.localStorage): NavigationPlacement {
  try {
    const storedValue = storage.getItem(NAVIGATION_PLACEMENT_KEY);
    return isNavigationPlacement(storedValue) ? storedValue : "left";
  } catch {
    return "left";
  }
}

export function writeNavigationPlacement(
  placement: NavigationPlacement,
  storage: Pick<Storage, "setItem"> = window.localStorage,
): void {
  try {
    storage.setItem(NAVIGATION_PLACEMENT_KEY, placement);
  } catch {
    // The preference remains active for this page even if browser storage is unavailable.
  }
}
