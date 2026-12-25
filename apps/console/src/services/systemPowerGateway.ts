import { t } from "./language";
import { isSystemPowerSnapshot, type AuthSession, type SystemPowerAction, type SystemPowerTask } from "@elysium/os-contracts";
import { GatewayHttpError } from "./authGateway";

export function canManageSystemPower(session?: AuthSession): boolean {
  return session?.authenticated === true && !!session.csrfToken
    && session.capabilities.includes("system.update.write");
}

type PowerFetcher = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;
export class HttpSystemPowerGateway {
  constructor(private readonly fetcher: PowerFetcher = (input, init) => fetch(input, init),
    private readonly endpoint = "/api/v1/system/power") {}
  async submit(action: SystemPowerAction, csrfToken: string): Promise<SystemPowerTask> {
    if (!["restart", "shutdown"].includes(action) || !csrfToken) throw new Error(t('无效的电源操作', 'Invalid power command'));
    const response = await this.fetcher(this.endpoint, { method: "POST", credentials: "same-origin",
      headers: { Accept: "application/json", "Content-Type": "application/json", "X-Elysium-CSRF": csrfToken },
      body: JSON.stringify({ action }), signal: AbortSignal.timeout(10_000) });
    const task = await this.read(response);
    if (response.status !== 202 || task?.action !== action || task.state !== "accepted") {
      throw new Error(t('设备未返回电源操作受理回执，请检查设备状态。', 'No confirmation received. Check device status.'));
    }
    return task;
  }
  async readTask(): Promise<SystemPowerTask | null> {
    return this.read(await this.fetcher(this.endpoint, { method: "GET", credentials: "same-origin",
      headers: { Accept: "application/json" }, cache: "no-store", signal: AbortSignal.timeout(3500) }));
  }
  private async read(response: Response): Promise<SystemPowerTask | null> {
    const payload: unknown = await response.json();
    if (!response.ok) {
      const code = payload && typeof payload === "object" && "error" in payload && typeof payload.error === "string"
        ? payload.error : null;
      throw new GatewayHttpError(t('设备未受理电源操作', 'Power request declined'), response.status, code);
    }
    if (!isSystemPowerSnapshot(payload)) throw new Error(t('设备电源操作回执格式不兼容', 'Invalid power request receipt'));
    return payload.task;
  }
}
export function systemPowerErrorMessage(error: unknown): string {
  if (error instanceof GatewayHttpError) {
    if (error.code === "system_mutation_busy" || error.code === "system_power_busy") return t('设备正在处理升级、设置或另一项电源操作，请稍后重试。', 'Another operation is in progress. Try again later.');
    if (error.status === 401 || error.status === 403) return t('登录或管理权限已失效，请重新登录后重试。', 'Session or permissions expired. Sign in again.');
    if (error.code === "live_source_required") return t('开发预览不能操作设备电源。', 'Power controls are unavailable in preview.');
  }
  return t('未确认电源请求已受理，请检查设备状态后重试。', 'Request unconfirmed. Check the device and retry.');
}
export const systemPowerGateway = new HttpSystemPowerGateway();
