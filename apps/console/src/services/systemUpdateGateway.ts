import { t } from "./language";
import {
  isStagedSystemUpdate,
  isAvailableSystemUpdate,
  isSystemUpdateSnapshot,
  isSystemUpdateTask,
  isSystemReleaseSnapshot,
  type AuthSession,
  type SystemDownloadRoute,
  type SystemReleaseSnapshot,
  type AvailableSystemUpdate,
  type SystemUpdateAction,
  type SystemUpdateTask,
  type StagedSystemUpdate,
  type SystemUpdateSnapshot,
} from "@elysium/os-contracts";
import { GatewayHttpError } from "./authGateway";

export function canManageSystemUpdate(session?: AuthSession, status?: SystemUpdateSnapshot): boolean {
  return session?.authenticated === true && !!session.csrfToken
    && session.capabilities.includes("system.update.write")
    && status?.available === true;
}

export function systemUpdateDownloadProgress(task?: SystemUpdateTask | null) {
  if (task?.action !== "download" || task.state !== "running"
    || task.downloadedBytes === undefined || task.totalBytes === undefined) return;
  return {
    received: task.downloadedBytes,
    total: task.totalBytes,
    percent: Math.floor(100 * task.downloadedBytes / task.totalBytes),
  };
}

function updateBlocker(code: string | null) {
  switch (code) {
    case "system_update_task_busy": return t('另一项更新操作正在进行。请稍后刷新状态。', 'Another update operation is in progress. Refresh the status shortly.');
    case "update_storage_unavailable": return t('暂时无法读取更新包。请检查数据分区是否可用，再刷新状态。', 'Cannot read the package. Check the data partition and refresh the status.');
    case "staged_update_changed": return t('待安装的更新包已变更或被移除。请刷新状态并核对版本。', 'The staged package changed or was removed. Refresh the status and check the version.');
    case "network_update_pending": return t('网络配置尚未确认。请先在「网络」完成或撤销更改。', 'Confirm or undo the pending changes in Network first.');
    case "update_transfer_failed": return t('当前线路下载失败，请重试或手动切换线路。', 'Download failed on this route. Retry or choose another route.');
  }
}

export function systemTaskError(task: SystemUpdateTask): string {
  const blocker = updateBlocker(task.error);
  if (blocker) return blocker;
  switch (task.error) {
    case "update_storage_full": return t('空间不足。请检查系统和应用分区，并为更新包和安装副本留出空间。', 'Check system and app space. Allow room for the download and the installation copy.');
    case "application_state_invalid": return t('应用安装记录不完整。请先修复内置应用，再重试升级。', 'Repair incomplete built-in apps before retrying the update.');
    case "invalid_update_bundle": return task.action === "install"
      ? t('更新包校验失败。请移除后重新下载或上传。', 'Package verification failed. Remove the package, then download or upload it again.')
      : t('更新包校验失败，请重新检查更新。', 'Verification failed. Check for updates again.');
    case "update_upload_interrupted": return t('下载中断，请检查网络后重试。', 'Download interrupted. Check your connection and retry.');
    case "submission_not_delivered": return t('设备没有收到完整请求，请重试。', 'The request did not reach the device. Try again.');
    default: return task.action === "install"
      ? t('设备拒绝了安装请求。请刷新状态，核对待安装版本和设备状态后重试。', 'The router refused installation. Refresh the status and check the staged version before trying again.')
      : task.action === "download"
      ? t('下载未完成，请检查网络和 GitHub 发布文件后重试。', 'Check your network and the GitHub release, then retry the download.')
      : t('升级操作未完成，请刷新状态后重试。', 'Update incomplete. Refresh the status and try again.');
  }
}

export function installSubmissionError(error: unknown): string {
  if (error instanceof GatewayHttpError) {
    return t('安装请求被拒绝。', 'Installation request rejected. ') + systemUpdateErrorMessage(error);
  }
  return t('未收到安装回执。请先刷新状态，确认设备是否已开始升级，避免重复安装。', 'No installation receipt. Refresh the status and check whether the update has started before retrying.');
}

export function systemUpdateErrorMessage(error: unknown): string {
  if (error instanceof GatewayHttpError) {
    const blocker = updateBlocker(error.code);
    if (blocker) return blocker;
    const messages: Record<string, string> = {
      update_storage_full: t('应用分区空间不足，请为更新包和安装副本留出空间。', 'Not enough free space to stage the image.'),
      system_update_task_unavailable: t('升级服务暂时不可用。请稍后刷新状态并重试。', 'The update service is unavailable. Refresh the status and retry shortly.'),
      invalid_system_update_action: t('升级请求无效。请重新加载页面并核对版本。', 'Invalid update request. Reload the page and check the version.'),
      invalid_update_bundle: t('镜像校验被拒绝，请核对签名、平台及更新编号；更新编号必须高于当前版本。', 'Verification failed. Check the signature, platform and version. The update must be newer than the installed version.'),
      download_state_changed: t('下载状态已改变，请确认当前进度。', 'Download status changed. Check the current progress.'),
      update_upload_busy: t('设备正在处理另一项镜像操作，请稍后重试。', 'Another image operation is in progress. Try again later.'),
      update_upload_exists: t('设备已暂存一个更新包。请先安装或移除更新包。', 'Install or remove the staged package first.'),
      update_upload_interrupted: t('镜像传输中断，请保持局域网连接后重试。', 'Transfer interrupted. Check your LAN connection and retry.'),
      authentication_required: t('登录状态已失效，请重新登录。', 'Session expired. Sign in again.'),
      capability_required: t('当前账号没有系统升级权限。', 'This account cannot update the system.'),
      csrf_rejected: t('会话验证已失效，请刷新页面后重试。', 'Session expired. Refresh the page and try again.'),
      origin_rejected: t('请从设备的管理地址打开系统升级页面。', 'Open the update page at the router management address.'),
    };
    return messages[error.code ?? ""] ?? t(`系统升级请求失败（HTTP ${error.status}，${error.code ?? "unknown_error"}）。`, `Update request failed (HTTP ${error.status}, ${error.code ?? 'unknown_error'}).`);
  }
  return t('镜像传输或响应读取失败，请检查局域网连接。', 'Image transfer failed. Check your LAN connection.');
}

export type DownloadControl = "pauseDownload" | "resumeDownload" | "cancelDownload" | "switchToWorld" | "switchToDirect";

export function downloadEta(seconds: number | null): string {
  if (seconds === null) return "—";
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor(seconds / 60) % 60;
  if (hours) return t(`${hours} 小时 ${minutes} 分`, `${hours} h ${minutes} min`);
  if (minutes) return t(`${minutes} 分 ${seconds % 60} 秒`, `${minutes} min ${seconds % 60} s`);
  return t(`${seconds} 秒`, `${seconds} s`);
}

type UpdateFetcher = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;
export interface SystemUpdateGateway {
  readStatus(): Promise<SystemUpdateSnapshot>;
  readRelease(route?: SystemDownloadRoute): Promise<SystemReleaseSnapshot>;
  upload(file: Blob, csrfToken: string, signal?: AbortSignal): Promise<StagedSystemUpdate>;
  discardUpload(csrfToken: string): Promise<void>;
  readStagedUpload(): Promise<AvailableSystemUpdate | null>;
  readTask(): Promise<SystemUpdateTask | null>;
  controlDownload(action: DownloadControl, task: SystemUpdateTask, csrfToken: string): Promise<SystemUpdateTask>;
  submitAction(action: SystemUpdateAction, manifestSha256: string, csrfToken: string, route?: SystemDownloadRoute): Promise<SystemUpdateTask>;
}
export class HttpSystemUpdateGateway implements SystemUpdateGateway {
  constructor(
    private readonly fetcher: UpdateFetcher = (input, init) => fetch(input, init),
    private readonly endpoint = "/api/v1/system/update/status",
    private readonly uploadEndpoint = "/api/v1/system/update/upload",
    private readonly taskEndpoint = "/api/v1/system/update/task",
    private readonly releaseEndpoint = "/api/v1/system/update/release",
  ) {}
  async readRelease(route: SystemDownloadRoute = "world"): Promise<SystemReleaseSnapshot> {
    const payload = await this.readCollection(`${this.releaseEndpoint}?route=${route}`, 45_000);
    if (!isSystemReleaseSnapshot(payload)) throw new Error(t('系统版本信息格式不兼容', 'Invalid system version information'));
    return payload;
  }
  async readStatus(): Promise<SystemUpdateSnapshot> {
    const response = await this.fetcher(this.endpoint, {
      method: "GET", headers: { Accept: "application/json" },
      cache: "no-store",
      credentials: "same-origin", signal: AbortSignal.timeout(3_500),
    });
    const payload = await this.readJson(response);
    if (!isSystemUpdateSnapshot(payload)) throw new Error(t('系统更新状态格式不兼容', 'Invalid update status'));
    return payload;
  }
  async upload(file: Blob, csrfToken: string, signal?: AbortSignal): Promise<StagedSystemUpdate> {
    const timeout = AbortSignal.timeout(360_000);
    const response = await this.fetcher(this.uploadEndpoint, {
      method: "POST",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/octet-stream",
        "X-Elysium-CSRF": csrfToken,
      },
      credentials: "same-origin",
      signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
      body: file,
    });
    const payload = await this.readJson(response);
    if (response.status !== 201 || !isStagedSystemUpdate(payload) || payload.bytes !== file.size) {
      throw new Error(t('系统更新包暂存结果格式不兼容', 'Invalid staging result'));
    }
    return payload;
  }
  async discardUpload(csrfToken: string): Promise<void> {
    const response = await this.fetcher(this.uploadEndpoint, {
      method: "DELETE",
      headers: { Accept: "application/json", "X-Elysium-CSRF": csrfToken },
      credentials: "same-origin",
      signal: AbortSignal.timeout(3_500),
    });
    const payload = await this.readJson(response);
    if (response.status !== 200 || typeof payload !== "object" || payload === null
      || !("schemaVersion" in payload) || payload.schemaVersion !== 1
      || !("status" in payload) || payload.status !== "discarded") {
      throw new Error(t('系统更新包移除结果格式不兼容', 'Invalid image removal result'));
    }
  }
  async readStagedUpload(): Promise<AvailableSystemUpdate | null> {
    const payload = await this.readCollection(this.uploadEndpoint);
    if (!("upload" in payload) || (payload.upload !== null && !isAvailableSystemUpdate(payload.upload))) {
      throw new Error(t('系统更新包状态格式不兼容', 'Invalid staged update status'));
    }
    return payload.upload;
  }
  async readTask(): Promise<SystemUpdateTask | null> {
    const payload = await this.readCollection(this.taskEndpoint);
    if (!("task" in payload) || (payload.task !== null && !isSystemUpdateTask(payload.task))) {
      throw new Error(t('系统更新任务状态格式不兼容', 'Invalid update task status'));
    }
    return payload.task;
  }
  async controlDownload(action: DownloadControl, task: SystemUpdateTask, csrfToken: string): Promise<SystemUpdateTask> {
    const response = await this.fetcher(this.taskEndpoint, {
      method: "POST",
      headers: { Accept: "application/json", "Content-Type": "application/json", "X-Elysium-CSRF": csrfToken },
      credentials: "same-origin",
      signal: AbortSignal.timeout(3_500),
      body: JSON.stringify({ action, taskId: task.id, manifestSha256: task.manifestSha256 }),
    });
    const payload = await this.readJson(response);
    if (response.status !== 200 || !this.isEnvelope(payload) || !isSystemUpdateTask(payload.task)
      || payload.task.id !== task.id || payload.task.manifestSha256 !== task.manifestSha256
      || payload.task.action !== "download" || payload.task.state !== "running" || !payload.task.transfer
      || (action === "switchToWorld" && payload.task.transfer.route !== "world")
      || (action === "switchToDirect" && payload.task.transfer.route !== "direct")) {
      throw new Error(t('无法确认下载状态，请刷新后重试。', 'Could not confirm download status. Refresh and try again.'));
    }
    return payload.task;
  }
  async submitAction(action: SystemUpdateAction, manifestSha256: string, csrfToken: string, route: SystemDownloadRoute = "world"): Promise<SystemUpdateTask> {
    const response = await this.fetcher(this.taskEndpoint, {
      method: "POST",
      headers: { Accept: "application/json", "Content-Type": "application/json", "X-Elysium-CSRF": csrfToken },
      credentials: "same-origin",
      signal: AbortSignal.timeout(3_500),
      body: JSON.stringify({ action, manifestSha256, route: action === "download" ? route : undefined }),
    });
    const payload = await this.readJson(response);
    if (response.status !== 202 || !this.isEnvelope(payload) || !isSystemUpdateTask(payload.task)
      || payload.task.action !== action || payload.task.manifestSha256 !== manifestSha256
      || payload.task.state !== "accepted") {
      throw new Error(t('系统更新任务回执格式不兼容', 'Invalid update task receipt'));
    }
    return payload.task;
  }
  private async readCollection(endpoint: string, timeout = 3_500): Promise<Record<string, unknown>> {
    const response = await this.fetcher(endpoint, {
      method: "GET", headers: { Accept: "application/json" },
      cache: "no-store",
      credentials: "same-origin", signal: AbortSignal.timeout(timeout),
    });
    const payload = await this.readJson(response);
    if (!this.isEnvelope(payload)) throw new Error(t('系统更新响应格式不兼容', 'Invalid update response'));
    return payload;
  }
  private isEnvelope(payload: unknown): payload is Record<string, unknown> {
    return typeof payload === "object" && payload !== null && "schemaVersion" in payload && payload.schemaVersion === 1;
  }
  private async readJson(response: Response): Promise<unknown> {
    if (!response.ok) {
      let message = t('系统更新状态返回 HTTP ', 'Update service returned HTTP ') + response.status;
      let code: string | null = null;
      try {
        const body = await response.json() as { message?: unknown; error?: unknown };
        if (typeof body.message === "string") message = body.message;
        if (typeof body.error === "string") code = body.error;
      } catch { /* Keep the HTTP status when an error response is not JSON. */ }
      throw new GatewayHttpError(message, response.status, code);
    }
    return response.json();
  }
}
export const systemUpdateGateway: SystemUpdateGateway = new HttpSystemUpdateGateway();
