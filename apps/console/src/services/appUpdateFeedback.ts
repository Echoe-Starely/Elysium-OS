import type { AppUpdateAction } from "./appUpdateGateway";
import { GatewayHttpError } from "./authGateway";
import { t } from "./language";

export function updateFailure(action: AppUpdateAction | "cancel", cause: unknown) {
  let code = "";
  if (cause instanceof GatewayHttpError) {
    code = cause.code ?? "";
    // The release host can refuse a request independently of the user's router permissions.
    if (action === "cancel") {
      if (cause.status === 403 && !["job_missing", "cancel_too_late", "invalid_cancel"].includes(code)) code = "permission";
    } else if (!code.startsWith("source_")) {
      if (cause.status === 403) code = "permission";
      if (cause.status === 404) code = "unsupported";
    }
  }
  return { action, code };
}

export function failureMessage({ action, code }: ReturnType<typeof updateFailure>, label: string) {
  if (code === "unsupported") return t("当前系统未提供应用更新。", "App updates are unavailable on this OS.");
  if (code === "permission") return action === "read"
    ? t("没有读取应用版本的权限。", "Permission to read app versions is required.")
    : t("需要系统更新权限。", "System update permission is required.");
  if (code === "pending_restart") return t("上次更新尚待重启。请重新读取版本。", "A previous update needs a restart. Reload the installed version.");
  if (code === "check_in_progress") return t(`${label} 正在检查更新，请稍后重试。`, `An update check for ${label} is in progress. Try again later.`);
  if (code === "install_interrupted") return t("安装中断，结果尚未确认。请先重新读取已安装的版本。", "Installation was interrupted. Reload the installed version before trying again.");
  if (code === "queue_unavailable") return t("更新队列暂不可用，请稍后重试。", "The update queue is unavailable. Try again later.");
  if (code === "job_missing") return t("未找到之前的更新任务，请重新读取版本。", "Previous update task not found. Reload the version.");
  if (code === "app_busy") return t("更新服务正忙，请稍后重试。", "The update service is busy. Try again later.");
  if (code === "system_mutation_busy") return t("系统正忙，请稍后重试。", "The system is busy. Try again later.");
  if (code === "cancel_too_late") return t("安装已经开始，不能再取消更新。", "Installation has started and can no longer be cancelled.");
  if (code === "invalid_cancel") return t("无法识别这次取消请求，请刷新状态后重试。", "This cancellation request could not be verified. Refresh and try again.");
  if (code === "world_proxy_unavailable") return t("World 代理未运行或无法连接。请先启动并连接 World，再检查或更新应用。", "World proxy is not running or cannot be reached. Start and connect World before checking or updating apps.");
  if (action === "read") return t("无法读取已安装的版本，请重试。", "Could not read the installed version. Try again.");
  if (action === "cancel") return t("未能取消更新，请稍后重试。", "Could not cancel the update. Try again later.");

  const check = action === "check";
  const prefix = check ? t("检查失败。", "Update check failed. ") : t("未能安装。", "Could not install the update. ");
  switch (code) {
    case "source_unavailable": return prefix + (check
      ? t("暂时无法获取更新信息，请稍后重试。", "Update information is temporarily unavailable. Try again later.")
      : t("暂时无法获取更新信息或安装包。", "Update information or the package is temporarily unavailable."));
    case "source_timeout": return prefix + t("请求更新源超时，请稍后重试。", "The request to the update server timed out. Try again later.");
    case "source_dns": return prefix + t("World 代理无法解析更新源域名。", "World proxy could not resolve the update server’s domain name.");
    case "source_connect": return prefix + t("通过 World 代理连接更新源失败或中断。", "The connection to the update server through World proxy failed or was interrupted.");
    case "source_tls": return prefix + t("无法通过 World 代理与更新源建立安全连接。", "Could not establish a secure connection to the update server through World proxy.");
    case "source_limited": return prefix + t("更新源限制了请求频率，请稍后重试。", "The update server is rate limiting requests. Try again later.");
    case "source_denied": return prefix + t("更新源拒绝了请求。", "The update server denied the request.");
    case "source_server": return prefix + t("更新源服务异常，请稍后重试。", "The update server returned an error. Try again later.");
    case "source_redirect": return prefix + t("更新文件的下载地址异常。", "The update download address is invalid.");
    case "invalid_signature": return prefix + t("更新签名校验失败。", "Update signature verification failed.");
    case "invalid_release": return prefix + t("更新信息未通过校验。", "Update information failed verification.");
    case "incompatible_os": return t("最新版本与当前系统不兼容。", "The latest release is incompatible with this OS.");
  }
  if (check) return t("本次未能完成检查，请重试。", "Could not complete this update check. Try again.");

  // Only an explicit installation result can confirm activation or recovery.
  switch (code) {
    case "release_changed": return t("版本已变化，请重新检查。", "The release changed. Check again.");
    case "download_failed": return t("更新包下载失败，未安装。", "The package download failed. No update installed.");
    case "invalid_payload": return t("更新包校验失败，未安装。", "Package verification failed. No update installed.");
    case "insufficient_space": return t("系统分区空间不足。", "Not enough space on the system partition.");
    case "activation_failed": return t(`${label} 服务未能正常启动，已恢复旧版本。`, `${label} could not start. The previous version was restored.`);
    case "service_restore_failed": return t(`已恢复原版本，尚未确认 ${label} 服务是否恢复。请重新读取状态。`, `The previous version was restored. Reload to check whether the ${label} service has recovered.`);
    case "rollback_failed": return t(`${label} 更新失败。回退时未能确认版本或服务状态，请重新读取。`, `${label} update failed. The version or service status could not be verified during rollback. Reload to check both.`);
    case "install_failed": return t("未能完成安装，请重新读取版本。", "Installation failed. Reload the installed version.");
    default: return t("安装结果未确认，请重新读取版本。", "Installation not confirmed. Reload the installed version.");
  }
}
