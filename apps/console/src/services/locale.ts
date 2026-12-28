import { computed, ref } from "vue";
import { GatewayHttpError } from "./authGateway";
import { requestSystemLocale, SYSTEM_TIME_ZONES, type SystemLocale, type SystemLocaleChange } from "./localeGateway";

import { language, rememberLanguage, t } from "./language";
export { language, t } from "./language";

const zoneKey = "elysium-os.interface.timeZone";
function read(key: string) {
  try { return localStorage.getItem(key); } catch { return null; }
}
function write(key: string, value: string | null) {
  try {
    if (value) localStorage.setItem(key, value);
    else localStorage.removeItem(key);
    return true;
  } catch { return false; }
}

export const localeState = ref<"idle" | "reading" | "device" | "browser" | "failed">("idle");
const savedZone = ref<string | null>(null);
const observedZone = ref<string>();
export const timeZone = computed(() => savedZone.value || observedZone.value || null);
export function observeDeviceZone(value?: string) {
  const zone = value?.trim();
  observedZone.value = zone === "CST-8" ? "Asia/Shanghai" :
    zone && /^(Etc\/)?(GMT|UTC)0?$/.test(zone) ? "UTC" : zone;
}

function dateTimeFormatter(locale: string, zone: string | null) {
  const options: Intl.DateTimeFormatOptions = { dateStyle: "medium", timeStyle: "medium" };
  try {
    if (zone) return { locale, zone, format: new Intl.DateTimeFormat(locale, { ...options, timeZone: zone }).format, suffix: "" };
  } catch { /* Older firmware may report a POSIX rule instead of an IANA name. */ }
  return { locale, zone, format: new Intl.DateTimeFormat(locale, { ...options, timeZone: "UTC" }).format, suffix: " UTC" };
}

// One entry covers an entire event list without retaining past device settings.
let lastFormatter: ReturnType<typeof dateTimeFormatter> | undefined;
export function formatDateTime(value: Date | number | string, zone = timeZone.value) {
  const at = new Date(value);
  if (!Number.isFinite(at.getTime())) return "—";
  const locale = language.value;
  if (lastFormatter?.locale !== locale || lastFormatter.zone !== zone) {
    lastFormatter = dateTimeFormatter(locale, zone);
  }
  return lastFormatter.format(at) + lastFormatter.suffix;
}

const cities: Record<typeof SYSTEM_TIME_ZONES[number], string> = {
  UTC: "协调世界时", "Pacific/Honolulu": "檀香山", "America/Anchorage": "安克雷奇",
  "America/Los_Angeles": "洛杉矶", "America/Phoenix": "菲尼克斯", "America/Denver": "丹佛",
  "America/Chicago": "芝加哥", "America/Mexico_City": "墨西哥城", "America/New_York": "纽约",
  "America/Toronto": "多伦多", "America/Bogota": "波哥大", "America/Sao_Paulo": "圣保罗",
  "Europe/London": "伦敦", "Europe/Paris": "巴黎", "Europe/Berlin": "柏林", "Europe/Rome": "罗马",
  "Europe/Madrid": "马德里", "Europe/Helsinki": "赫尔辛基", "Africa/Johannesburg": "约翰内斯堡",
  "Europe/Moscow": "莫斯科", "Europe/Istanbul": "伊斯坦布尔", "Asia/Dubai": "迪拜", "Asia/Karachi": "卡拉奇",
  "Asia/Kolkata": "加尔各答", "Asia/Kathmandu": "加德满都", "Asia/Dhaka": "达卡", "Asia/Bangkok": "曼谷",
  "Asia/Jakarta": "雅加达", "Asia/Shanghai": "北京、上海", "Asia/Hong_Kong": "香港", "Asia/Taipei": "台北",
  "Asia/Singapore": "新加坡", "Asia/Kuala_Lumpur": "吉隆坡", "Asia/Manila": "马尼拉", "Australia/Perth": "珀斯",
  "Asia/Tokyo": "东京", "Asia/Seoul": "首尔", "Australia/Adelaide": "阿德莱德", "Australia/Brisbane": "布里斯班",
  "Australia/Sydney": "悉尼", "Australia/Melbourne": "墨尔本", "Pacific/Auckland": "奥克兰",
};
export function zoneLabel(zone: string | null, at = new Date()) {
  if (!zone) return t("暂未获取", "Unavailable");
  const known = SYSTEM_TIME_ZONES.find(item => item === zone);
  if (!known) return zone;
  const city = t(cities[known], known === "UTC" ? "Universal time" :
    known === "Asia/Shanghai" ? "Beijing, Shanghai" : known.split("/").at(-1)!.replaceAll("_", " "));
  try {
    const fmt = new Intl.DateTimeFormat("en-US", { timeZone: known, timeZoneName: "longOffset" });
    const offset = fmt.formatToParts(at).find(part => part.type === "timeZoneName")?.value;
    return city + " · " + (offset?.replace("GMT", "UTC") || zone);
  } catch { return city + " · " + zone; }
}

let revision = 0;
function accept(value: SystemLocale) {
  language.value = value.language;
  savedZone.value = value.timeZone;
  rememberLanguage(value.language);
}
export function resetLocale() {
  revision++;
  localeState.value = "idle";
  savedZone.value = null;
  observedZone.value = undefined;
}
export async function loadLocale() {
  const active = ++revision;
  localeState.value = "reading";
  try {
    const state = await requestSystemLocale();
    if (revision !== active) return;
    accept(state);
    localeState.value = "device";
  } catch (error) {
    if (revision !== active) return;
    if (error instanceof GatewayHttpError && error.status === 404) {
      const stored = read(zoneKey);
      savedZone.value = SYSTEM_TIME_ZONES.find(item => item === stored) ?? null;
      localeState.value = "browser";
    } else localeState.value = "failed";
  }
}

export async function saveLocale(change: SystemLocaleChange, csrf?: string | null) {
  if (localeState.value === "browser") {
    if (change.timeZone && !write(zoneKey, change.timeZone)) throw new Error("Storage unavailable");
    if (change.language && !rememberLanguage(change.language)) throw new Error("Storage unavailable");
    if (change.language) language.value = change.language;
    if (change.timeZone) savedZone.value = change.timeZone;
    return;
  }
  if (localeState.value !== "device" || !csrf) throw new Error("Locale unavailable");
  const active = revision;
  const state = await requestSystemLocale(change, csrf);
  if (active !== revision) return;
  accept(state);
  if ((change.timeZone && state.timeZone !== change.timeZone) || (change.language && state.language !== change.language)) {
    throw new Error("Unexpected locale readback");
  }
}
