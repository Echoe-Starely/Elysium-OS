import { isStorageFilesystemPreview, type StoragePartition } from "@elysium/os-contracts";
import { GatewayHttpError } from "./authGateway";

export async function inspectStoragePartition(partition: StoragePartition, signal: AbortSignal) {
  const query = new URLSearchParams({ partition: partition.id });
  const response = await fetch(`/api/v1/storage/disks/filesystem?${query}`, {
    method: "GET", credentials: "same-origin", cache: "no-store",
    headers: { Accept: "application/json" },
    signal: AbortSignal.any([signal, AbortSignal.timeout(5000)]),
  });
  if (!response.ok) {
    const body = await response.json().catch(() => null);
    const code = typeof body?.error === "string" ? body.error : null;
    const messages: Record<string, string> = {
      storage_partition_absent: "分区已断开，请刷新磁盘列表。",
      storage_partition_changed: "分区已变化，请刷新磁盘列表。",
      storage_partition_protected: "分区正在使用，请刷新磁盘列表。",
      storage_filesystem_geometry_invalid: "分区的容量信息异常。",
      storage_filesystem_preview_busy: "设备正在检查另一个分区，请稍后重试。",
    };
    throw new GatewayHttpError(messages[code ?? ""] ?? "暂时无法读取卷状态，请重试。", response.status, code);
  }
  const value: unknown = await response.json();
  if (!isStorageFilesystemPreview(value) || value.partitionId !== partition.id || value.partitionBytes !== partition.capacityBytes)
    throw new Error("分区信息已变化，请刷新磁盘列表。");
  return value;
}
