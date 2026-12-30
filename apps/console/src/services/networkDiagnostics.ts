import { GatewayHttpError } from "./authGateway";
import { t } from "./language";

const outcomes = ["ok", "failed", "timeout", "unavailable"] as const;
type Result = typeof outcomes[number];
export type WebResult = Result | "tlsError";
export type NetworkDiagnosis = {
  schemaVersion: 1;
  source: "openwrt";
  observedAtEpochSeconds: number;
  dns: Result;
} & (
  | { internet: "ok"; endpoint: "dns.alidns.com" | "cloudflare-dns.com"; latencyMs: number }
  | { internet: Exclude<WebResult, "ok">; endpoint: null; latencyMs: null }
);

export function isNetworkDiagnosis(value: unknown): value is NetworkDiagnosis {
  if (!value || typeof value !== "object") return false;
  const data = value as Record<string, unknown>;
  if (Object.keys(data).length !== 7 || data.schemaVersion !== 1 || data.source !== "openwrt"
    || typeof data.observedAtEpochSeconds !== "number" || !Number.isSafeInteger(data.observedAtEpochSeconds)
    || data.observedAtEpochSeconds <= 0 || data.observedAtEpochSeconds > 253402300799
    || !outcomes.includes(data.dns as Result)) return false;
  return data.internet === "ok"
    ? (data.endpoint === "dns.alidns.com" || data.endpoint === "cloudflare-dns.com")
      && typeof data.latencyMs === "number" && Number.isInteger(data.latencyMs) && data.latencyMs >= 0 && data.latencyMs <= 3000
    : (data.internet === "tlsError" || outcomes.includes(data.internet as Result))
      && data.endpoint === null && data.latencyMs === null;
}

export async function diagnoseNetwork(token: string, signal: AbortSignal): Promise<NetworkDiagnosis> {
  const response = await fetch("/api/v1/network/diagnostics", {
    method: "POST", credentials: "same-origin", cache: "no-store", signal,
    headers: { Accept: "application/json", "X-Elysium-CSRF": token },
  });
  if (!response.ok) throw new GatewayHttpError("Network diagnostics", response.status, null);
  const result: unknown = await response.json();
  if (!isNetworkDiagnosis(result)) throw new Error("Invalid diagnostic result");
  return result;
}

export function outcomeText(value: WebResult | undefined, dns = false) {
  switch (value) {
    case "ok": return dns ? t("可解析", "Resolved") : t("可访问", "Reachable");
    case "timeout": return t("检测超时", "Timed out");
    case "failed": return dns ? t("解析失败", "Lookup failed") : t("连接失败", "Connection failed");
    case "tlsError": return t("TLS 验证失败", "TLS check failed");
    case "unavailable": return t("检测不可用", "Unavailable");
    default: return t("未检测", "Not tested");
  }
}

export function diagnosticHint(result: NetworkDiagnosis) {
  if (result.internet === "tlsError") return t("请检查设备时间和证书。", "Check the device clock and certificates.");
  if (result.internet === "unavailable") return t("HTTPS 检测工具不可用。", "HTTPS checker unavailable.");
  if (result.internet !== "ok") return t("检测站点未响应，请核对外网连接和线路策略。", "Check the WAN connection and routing rules for the test sites.");
  if (result.dns !== "ok") return t("外网可达，请检查本机 DNS 和上游解析设置。", "HTTPS worked. Check the router and upstream DNS settings.");
  return "";
}
