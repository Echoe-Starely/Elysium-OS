// Must match the device's offline POSIX rule table in system_locale_http.rs.
export const SYSTEM_TIME_ZONES = [
  "UTC",
  "Pacific/Honolulu",
  "America/Anchorage",
  "America/Los_Angeles",
  "America/Phoenix",
  "America/Denver",
  "America/Chicago",
  "America/Mexico_City",
  "America/New_York",
  "America/Toronto",
  "America/Bogota",
  "America/Sao_Paulo",
  "Europe/London",
  "Europe/Paris",
  "Europe/Berlin",
  "Europe/Rome",
  "Europe/Madrid",
  "Europe/Helsinki",
  "Africa/Johannesburg",
  "Europe/Moscow",
  "Europe/Istanbul",
  "Asia/Dubai",
  "Asia/Karachi",
  "Asia/Kolkata",
  "Asia/Kathmandu",
  "Asia/Dhaka",
  "Asia/Bangkok",
  "Asia/Jakarta",
  "Asia/Shanghai",
  "Asia/Hong_Kong",
  "Asia/Taipei",
  "Asia/Singapore",
  "Asia/Kuala_Lumpur",
  "Asia/Manila",
  "Australia/Perth",
  "Asia/Tokyo",
  "Asia/Seoul",
  "Australia/Adelaide",
  "Australia/Brisbane",
  "Australia/Sydney",
  "Australia/Melbourne",
  "Pacific/Auckland",
] as const;

export type SystemLanguage = "zh-CN" | "en-US";
export interface SystemLocale {
  language: SystemLanguage;
  /** Unrecognized device rules are preserved until a supported zone is chosen. */
  timeZone: string | null;
}

export interface SystemLocaleChange {
  language?: SystemLanguage;
  timeZone?: string;
}

export function isSystemLocale(value: unknown): value is SystemLocale {
  return value !== null && typeof value === "object"
    && "language" in value && (value.language === "zh-CN" || value.language === "en-US")
    && "timeZone" in value && (value.timeZone === null ||
      (typeof value.timeZone === "string" && /^[A-Za-z0-9_+-]+(?:\/[A-Za-z0-9_+-]+){0,3}$/.test(value.timeZone)
        && value.timeZone.length <= 96));
}
