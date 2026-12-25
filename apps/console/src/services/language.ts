import { ref, watch } from "vue";
import type { SystemLanguage } from "@elysium/os-contracts";

const key = "elysium-os.interface.language";
function readLanguage(): SystemLanguage {
  try { return localStorage.getItem(key) === "en-US" ? "en-US" : "zh-CN"; }
  catch { return "zh-CN"; }
}
export const language = ref<SystemLanguage>(readLanguage());
export function rememberLanguage(value: SystemLanguage) {
  try { localStorage.setItem(key, value); return true; }
  catch { return false; }
}

export function t(zh: string, en: string): string {
  return language.value === "en-US" ? en : zh;
}
if (typeof document !== "undefined") {
  watch(language, value => { document.documentElement.lang = value; }, { immediate: true });
}
