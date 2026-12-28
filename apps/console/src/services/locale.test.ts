import { afterEach, expect, it, vi } from "vitest";
import { formatDateTime, language, observeDeviceZone, resetLocale } from "./locale";

const before = new Date("2026-03-08T06:59:59Z");
const after = new Date("2026-03-08T07:00:00Z");

function expected(at: Date, timeZone: string) {
  return new Intl.DateTimeFormat(language.value, { dateStyle: "medium", timeStyle: "medium", timeZone }).format(at);
}

afterEach(() => {
  vi.restoreAllMocks();
  language.value = "zh-CN";
  resetLocale();
});

it("reuses one formatter across timestamps, including a daylight saving change", () => {
  const zone = "America/New_York";
  const labels = [expected(before, zone), expected(after, zone)];
  const constructor = vi.spyOn(Intl, "DateTimeFormat");
  for (let i = 0; i < 200; i++) {
    expect(formatDateTime(i % 2 ? after : before, zone)).toBe(labels[i % 2]);
  }
  expect(constructor).toHaveBeenCalledTimes(1);
});

it("tracks device and display settings without caching a formatted date", () => {
  observeDeviceZone("CST-8");
  expect(formatDateTime(before.toISOString())).toBe(expected(before, "Asia/Shanghai"));
  language.value = "en-US";
  expect(formatDateTime(before.getTime())).toBe(expected(before, "Asia/Shanghai"));
  expect(formatDateTime(after, "Asia/Kathmandu")).toBe(expected(after, "Asia/Kathmandu"));
  observeDeviceZone("GMT0");
  expect(formatDateTime(before)).toBe(expected(before, "UTC"));
});

it("only appends the UTC fallback marker for unspecified or unsupported zones", () => {
  const utc = expected(after, "UTC");
  for (const zone of [null, "", "bad/zone", "bad/zone"]) {
    expect(formatDateTime(after, zone)).toBe(utc + " UTC");
  }
  expect(formatDateTime(after, "UTC")).toBe(utc);
  expect(formatDateTime("invalid")).toBe("—");
});
