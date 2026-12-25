import { isStorageCapacityIntent, isStorageCapacitySnapshot, type AuthSession, type StorageCapacitySnapshot, type StorageCapacityTask } from "@elysium/os-contracts";
import { GatewayHttpError } from "./authGateway";

export function canExpandApplications(session?: AuthSession): boolean {
  return session?.authenticated === true && !!session.csrfToken && session.capabilities.includes("system.update.write");
}
export const capacityTaskActive = (task?: StorageCapacityTask | null) => task?.state === "accepted" || task?.state === "running";
type CapacityFetcher = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;
export class HttpStorageCapacityGateway {
  constructor(private readonly fetcher: CapacityFetcher = (input, init) => fetch(input, init)) {}
  read(signal?: AbortSignal): Promise<StorageCapacitySnapshot> { return this.request(undefined, undefined, signal); }
  expand(planId: string, csrfToken: string, signal?: AbortSignal, targetPartitionBytes?: number): Promise<StorageCapacitySnapshot> {
    const target = targetPartitionBytes === undefined ? {} : { targetPartitionBytes };
    if (!csrfToken || !isStorageCapacityIntent({action:"expandApplications",planId,...target})) return Promise.reject(new Error("无效的容量操作"));
    return this.request(planId, csrfToken, signal, targetPartitionBytes);
  }
  private async request(planId?: string, token?: string, signal?: AbortSignal, targetPartitionBytes?: number): Promise<StorageCapacitySnapshot> {
    const response = await this.fetcher("/api/v1/storage/capacity", {
      method:planId ? "POST" : "GET", credentials:"same-origin", cache:"no-store",
      headers: {Accept:"application/json", ...(planId ? {"Content-Type":"application/json", "X-Elysium-CSRF":token!} : {})},
      ...(planId ? {body:JSON.stringify({action:"expandApplications",planId,targetPartitionBytes})} : {}),
      signal: signal ? AbortSignal.any([signal,AbortSignal.timeout(10_000)]) : AbortSignal.timeout(10_000),
    });
    const value:unknown = await response.json().catch(()=>null);
    if (!response.ok) {
      const code = value && typeof value === "object" && "error" in value && typeof value.error === "string" ? value.error : null;
      throw new GatewayHttpError("容量信息暂时无法确认", response.status, code);
    }
    if (!isStorageCapacitySnapshot(value)) throw new Error("容量信息格式不兼容");
    if (planId && (response.status !== 202 || value.task?.planId !== planId || value.task.action !== "expandApplications" || value.task.state !== "accepted"
      || (targetPartitionBytes !== undefined && value.task.targetPartitionBytes !== targetPartitionBytes)))
      throw new Error("未确认扩展请求已受理，请重新检查容量");
    return value;
  }
}
export function storageCapacityMessage(task: StorageCapacityTask | null): string {
  if (!task) return "";
  if (task.state === "accepted") return "扩展请求已受理，正在准备。";
  if (task.state === "running") return "正在扩展应用空间，请保持设备通电。";
  if (task.state === "succeeded") return "应用空间已扩展，容量已由设备确认。";
  if (task.state === "rebootRequired") return "磁盘空间已调整，需要重启设备后继续确认应用容量。";
  if (task.error === "filesystem_growth_pending") return "磁盘空间已调整，应用文件空间尚未扩展完成。请重新检查容量后继续。";
  if (task.error === "authorization_expired") return "管理权限已失效，扩展未完成。请重新登录后检查容量。";
  if (task.error === "capacity_plan_changed_or_busy") return "设备状态已变化或正忙，扩展未完成。请重新检查容量。";
  if (task.error === "submission_not_delivered") return "扩展请求未完整送达，请重新检查容量后重试。";
  return "设备未能完成扩展，请检查容量与设备日志。";
}
export function storageCapacityErrorMessage(error: unknown): string {
  if (error instanceof GatewayHttpError) {
    if (error.status === 401 || error.status === 403) return "需要系统维护权限，请重新登录后检查容量。";
    if (error.status === 409) return "容量或设备状态已变化，请核对最新容量后再操作；不会自动再次扩展。";
    if (error.status === 503) return "暂时无法取得应用空间的在线扩展计划。";
  }
  return "暂时无法确认扩展结果，正在检查设备状态；请勿重复提交。";
}
export const storageCapacityGateway = new HttpStorageCapacityGateway();
