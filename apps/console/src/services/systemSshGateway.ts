import { t } from "./language";
import { isSystemSshStatus, type SystemSshChange, type SystemSshStatus } from "@elysium/os-contracts";

const endpoint = "/api/v1/system/ssh";

export async function requestSystemSsh(change?: SystemSshChange, csrf?: string): Promise<SystemSshStatus> {
  const headers = new Headers({ Accept: "application/json" });
  if (change) {
    if (!csrf) throw new Error(t('登录已过期，请重新登录。', 'Session expired. Sign in again.'));
    headers.set("Content-Type", "application/json");
    headers.set("X-Elysium-CSRF", csrf);
  }
  const response = await fetch(endpoint, {
    method: change ? "POST" : "GET", headers, credentials: "same-origin", cache: "no-store",
    body: change ? JSON.stringify(change) : undefined, signal: AbortSignal.timeout(15_000),
  });
  if (!response.ok) {
    switch (response.status) {
      case 400: case 422:
        throw new Error(t('设备未能应用 SSH 登录设置，请刷新状态。', 'SSH settings could not be applied. Refresh the status.'));
      case 401: throw new Error(t('登录已过期，请重新登录。', 'Session expired. Sign in again.'));
      case 403: throw new Error(t('当前会话无权管理 SSH，请使用管理员账号重新登录。', 'Sign in as an administrator to manage SSH.'));
      case 409: {
        const problem = await response.json().catch(() => null);
        if (problem?.error === "ssh_configuration_conflict") throw new Error(t('设备已有自定义 SSH 配置。请先在本机终端核对配置。', 'Custom SSH settings detected. Check them in the local terminal first.'));
        throw new Error(t('设备正在处理其他操作，请等待系统升级或磁盘维护结束后重试。', 'Wait for system updates or disk maintenance to finish and retry.'));
      }
      case 404: throw new Error(t('当前固件尚未提供 SSH 设置。', 'SSH settings are unavailable in this firmware.'));
      default: throw new Error(t('未能确认设备的 SSH 状态，请刷新状态。', 'Could not confirm SSH status. Refresh to retry.'));
    }
  }
  const status: unknown = await response.json();
  if (!isSystemSshStatus(status)) throw new Error(t('设备返回的 SSH 状态格式异常，请刷新状态。', 'Invalid SSH status. Refresh to retry.'));
  return status;
}
