import {
  isStorageCategorySnapshot, isStorageDirectoryPage, isStorageDisksSnapshot, isStorageFileUploadReceipt, isStoragePoolSnapshot, isStorageUsageSnapshot,
  type StorageCategorySnapshot, type StorageDirectoryPage, type StorageDisksSnapshot, type StoragePoolSnapshot, type StorageUsageSnapshot,
} from "@elysium/os-contracts";
import { GatewayHttpError } from "./authGateway";
import { storageFileToken } from "./storageFileActions";

export class HttpStorageGateway {
  constructor(
    private readonly fetcher: typeof fetch = (input, init) => fetch(input, init),
    private readonly endpoint = "/api/v1/storage/pool",
  ) {}

  async readPool(): Promise<StoragePoolSnapshot> {
    const response = await this.fetcher(this.endpoint, {
      method: "GET", credentials: "same-origin", cache: "no-store",
      headers: { Accept: "application/json" }, signal: AbortSignal.timeout(3_500),
    });
    const payload: unknown = await response.json();
    if (!response.ok) throw new GatewayHttpError("共享空间暂时无法读取", response.status, null);
    if (!isStoragePoolSnapshot(payload)) throw new Error("共享空间信息格式不兼容");
    return payload;
  }

  async readUsage(signal: AbortSignal): Promise<StorageUsageSnapshot> {
    const response = await this.fetcher("/api/v1/storage/usage", {
      method: "GET", credentials: "same-origin", cache: "no-store",
      headers: { Accept: "application/json" }, signal: AbortSignal.any([signal, AbortSignal.timeout(3_500)]),
    });
    if (!response.ok) throw new GatewayHttpError("数据占用明细暂时无法读取", response.status, null);
    const result: unknown = await response.json();
    if (!isStorageUsageSnapshot(result)) throw new Error("设备返回了不兼容的用量明细");
    return result;
  }

  async readUsageCategories(signal: AbortSignal): Promise<StorageCategorySnapshot> {
    const response = await this.fetcher("/api/v1/storage/usage/categories", {
      method: "GET", credentials: "same-origin", cache: "no-store",
      headers: { Accept: "application/json" }, signal: AbortSignal.any([signal, AbortSignal.timeout(3_500)]),
    });
    if (!response.ok) throw new GatewayHttpError("分类用量暂时无法读取", response.status, null);
    const result: unknown = await response.json();
    if (!isStorageCategorySnapshot(result)) throw new Error("设备返回了不兼容的分类用量");
    return result;
  }

  async readFiles(directory?: string, cursor?: string, signal?: AbortSignal): Promise<StorageDirectoryPage> {
    const query = new URLSearchParams();
    if (directory) query.set("directory",directory);
    if (cursor) query.set("cursor",cursor);
    const timeout = AbortSignal.timeout(5000);
    const response = await this.fetcher(`/api/v1/storage/files/page${query.size ? `?${query}` : ""}`, {
      credentials:"same-origin",cache:"no-store",headers:{Accept:"application/json"},signal:signal ? AbortSignal.any([signal,timeout]) : timeout,
    });
    if (!response.ok) throw new GatewayHttpError("文件列表暂时无法读取",response.status,null);
    const result: unknown = await response.json();
    if (!isStorageDirectoryPage(result)) throw new Error("设备返回了不兼容的文件列表");
    return result;
  }

  async readDisks(): Promise<StorageDisksSnapshot> {
    const response = await this.fetcher("/api/v1/storage/disks", {
      method: "GET", credentials: "same-origin", cache: "no-store",
      headers: { Accept: "application/json" }, signal: AbortSignal.timeout(3_500),
    });
    if (!response.ok) throw new GatewayHttpError("磁盘信息暂时无法读取", response.status, null);
    const result: unknown = await response.json();
    if (!isStorageDisksSnapshot(result)) throw new Error("设备返回了不兼容的磁盘信息");
    return result;
  }

  async uploadFile(file: File, directory: readonly string[], csrf: string, signal?: AbortSignal): Promise<void> {
    if (!csrf) throw new Error("请重新登录后上传。");
    if (file.size > 1024 ** 3) throw new Error("单个文件最大为 1 GiB。");
    const token = storageFileToken([...directory, file.name]);
    const response = await this.fetcher(`/api/v1/storage/files/upload?file=${token}`, {
      method: "POST", credentials: "same-origin", signal,
      headers: { Accept: "application/json", "Content-Type": "application/octet-stream", "X-Elysium-CSRF": csrf },
      body: file,
    });
    const payload = await response.json().catch(() => null);
    if (!response.ok) {
      const code = typeof payload?.error === "string" ? payload.error : null;
      const messages: Record<string, string> = {
        storage_file_exists: "此目录已有同名文件，请核对已上传的文件。",
        storage_files_full: "应用与文件空间不足，请释放或扩展空间后重试。",
        storage_upload_reserve_protected: "上传后将低于设备保留空间，请释放或扩展应用空间后重试。",
        storage_upload_space_reserved: "其他操作已预留空间，请稍后重试或扩展应用空间。",
        storage_upload_busy: "设备已有上传任务，请稍后重试。",
        system_mutation_busy: "系统正在维护，请稍后重试。",
        storage_file_too_large: "单个文件最大为 1 GiB。",
        storage_directory_absent: "目标目录已变更，请重新打开目录。",
        storage_upload_interrupted: "上传中断，请重新选择文件。",
      };
      const fallback = [401, 403].includes(response.status) ? "请重新登录并确认有文件上传权限。"
        : response.status === 507 ? "存储空间不足，请检查应用与文件空间。"
        : "上传失败，请重新打开目录后重试。";
      throw new GatewayHttpError(messages[code ?? ""] ?? fallback, response.status, code);
    }
    if (!isStorageFileUploadReceipt(payload) || payload.bytes !== file.size || payload.file !== token) {
      throw new Error("无法确认上传结果，请重新打开目录核对文件。");
    }
  }

}

export function systemStorageAllocation(snapshot?: StorageDisksSnapshot) {
  if (!snapshot?.complete) return;
  const disks = snapshot.disks.filter(disk => disk.systemDisk);
  if (disks.length !== 1) return;
  const parts = disks[0]!.partitions;
  if (![3, 4].includes(parts.length) || parts.some((part, index) => part.number !== index + 1
    || index > 0 && parts[index - 1]!.startBytes + parts[index - 1]!.capacityBytes > part.startBytes)) return;
  const boot = parts[0]!;
  const roots = parts.slice(1, -1);
  if (boot.role !== "systemReserved" || parts.at(-1)?.role !== "data"
    || roots.filter(part => part.role === "system").length !== 1
    || roots.filter(part => part.role === "systemReserved").length !== roots.length - 1) return;
  const systemBytes = roots.reduce((total, part) => total + part.capacityBytes, 0);
  if (!Number.isSafeInteger(systemBytes)) return;
  return { systemBytes, bootBytes: boot.capacityBytes, layoutMode: roots.length === 1 ? "single" as const : "ab" as const };
}

export function storageDownloadUrl(file: string): string {
  return `/api/v1/storage/files/download?${new URLSearchParams({file})}`;
}
