import { isSystemLocale, type SystemLocale, type SystemLocaleChange } from "@elysium/os-contracts";
import { GatewayHttpError } from "./authGateway";

export { SYSTEM_TIME_ZONES, type SystemLanguage, type SystemLocale, type SystemLocaleChange } from "@elysium/os-contracts";

export async function requestSystemLocale(change?: SystemLocaleChange, csrf?: string | null): Promise<SystemLocale> {
  const headers = new Headers({ Accept: "application/json" });
  if (change) {
    if (!csrf) throw new GatewayHttpError("Missing session token", 401, "authentication_required");
    headers.set("Content-Type", "application/json");
    headers.set("X-Elysium-CSRF", csrf);
  }
  const response = await fetch("/api/v1/system/locale", {
    method: change ? "POST" : "GET", headers, credentials: "same-origin", cache: "no-store",
    body: change ? JSON.stringify(change) : undefined, signal: AbortSignal.timeout(15_000),
  });
  const result: unknown = await response.json().catch(() => null);
  if (!response.ok) {
    const code = result && typeof result === "object" && "error" in result && typeof result.error === "string"
      ? result.error : null;
    throw new GatewayHttpError("Device locale request failed", response.status, code);
  }
  if (!isSystemLocale(result)) throw new GatewayHttpError("Invalid device locale", 502, "invalid_locale_response");
  return result;
}
