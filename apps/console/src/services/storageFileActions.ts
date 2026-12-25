import {
  isStorageDirectoryCreationReceipt, isStorageFileMoveReceipt, isStorageRecycleListing, isStorageRecycleReceipt,
  isStorageRemovalReceipt, isStorageRestoreReceipt, type StorageFileEntry, type StorageRecycledEntry,
} from "@elysium/os-contracts";
import { GatewayHttpError } from "./authGateway";

export function storageFileToken(parts: readonly string[]): string {
  const encoder = new TextEncoder();
  if (!parts.length || parts.some(name => !name || name === "." || name === ".."
    || /[\\/\p{Cc}]/u.test(name) || encoder.encode(name).length > 255)) throw new Error("文件名或目录名无效。");
  const bytes = encoder.encode(parts.join("/"));
  if (bytes.length > 1024) throw new Error("目标路径过长。");
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

const refusal: Record<string, string> = {
  storage_entry_exists: "目标位置已有同名文件或文件夹。",
  storage_entry_absent: "找不到该项目或原文件夹，请刷新后再试。",
  storage_directory_absent: "目标文件夹已变更，请返回上一级。",
  storage_files_busy: "文件操作正在进行，请稍后再试。",
  system_mutation_busy: "设备正在维护，请稍后再试。",
  storage_recycle_full: "最近删除的项目已满，请先清理。",
  storage_recycle_not_restorable: "此项目正在彻底删除，无法恢复。",
  storage_recycle_removal_limit: "目录超出一次清理的范围，请先恢复，再分批整理。",
};

export class StorageFileActions {
  constructor(private readonly fetcher: typeof fetch = (input, init) => fetch(input, init)) {}

  private async request(route: string, signal: AbortSignal, write?: { csrf: string; body?: object }, expectedStatus = 200): Promise<unknown> {
    if (write && !write.csrf) throw new Error("请使用有文件管理权限的账号登录。");
    const headers = new Headers({ Accept: "application/json" });
    if (write) headers.set("X-Elysium-CSRF", write.csrf);
    if (write?.body) headers.set("Content-Type", "application/json");
    const response = await this.fetcher("/api/v1/storage/files/" + route, {
      method: write ? "POST" : "GET", headers, credentials: "same-origin", cache: "no-store",
      body: write?.body && JSON.stringify(write.body), signal: AbortSignal.any([signal, AbortSignal.timeout(12000)]),
    });
    const answer = await response.json().catch(() => null);
    if (!response.ok) {
      const code = typeof answer?.error === "string" ? answer.error : null;
      throw new GatewayHttpError(refusal[code ?? ""] ?? "设备未能完成请求，请刷新后核对。", response.status, code);
    }
    if (response.status !== expectedStatus) throw unexpectedReceipt();
    return answer;
  }

  async create(parts: readonly string[], csrf: string, signal: AbortSignal) {
    const directory = storageFileToken(parts);
    const result = await this.request("directories?directory=" + directory, signal, { csrf }, 201);
    if (!isStorageDirectoryCreationReceipt(result) || result.directory !== directory) throw unexpectedReceipt();
  }

  async move(item: StorageFileEntry, parts: readonly string[], csrf: string, signal: AbortSignal) {
    const source = item.file ?? item.directory, destination = storageFileToken(parts);
    if (source === destination) throw new Error("该项目已在目标位置。");
    const result = await this.request("move", signal, { csrf, body: { source, destination } });
    if (!isStorageFileMoveReceipt(result) || result.source !== source || result.destination !== destination) throw unexpectedReceipt();
  }

  async remove(item: StorageFileEntry, csrf: string, signal: AbortSignal) {
    const entry = item.file ?? item.directory;
    const result = await this.request("recycle", signal, { csrf, body: { entry } });
    if (!isStorageRecycleReceipt(result) || result.entry.original !== entry || result.entry.kind !== item.kind) throw unexpectedReceipt();
  }

  async deleted(signal: AbortSignal) {
    const [recoverable, removing] = await Promise.all(["recycle", "recycle/removal"].map(route => this.request(route, signal)));
    if (!isStorageRecycleListing(recoverable) || !isStorageRecycleListing(removing)) throw new Error("设备返回了不兼容的删除记录。");
    const entries = new Map(recoverable.entries.map(entry => [entry.id, { ...entry, removing: false }]));
    for (const entry of removing.entries) entries.set(entry.id, { ...entry, removing: true });
    return [...entries.values()].sort((a, b) => b.recycledAtEpochSeconds - a.recycledAtEpochSeconds);
  }

  async restore(item: StorageRecycledEntry, csrf: string, signal: AbortSignal) {
    const result = await this.request("recycle/restore", signal, { csrf, body: { id: item.id } });
    if (!isStorageRestoreReceipt(result) || result.id !== item.id || result.entry !== item.original) throw unexpectedReceipt();
  }

  async erase(item: StorageRecycledEntry, csrf: string, signal: AbortSignal) {
    const result = await this.request("recycle/removal", signal, { csrf, body: { id: item.id, confirm: true } });
    if (!isStorageRemovalReceipt(result) || result.id !== item.id) throw unexpectedReceipt();
  }
}

function unexpectedReceipt() { return new Error("操作结果无法确认，请刷新后核对。"); }
