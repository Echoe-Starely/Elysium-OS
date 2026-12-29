import { onBeforeUnmount, ref } from "vue";
import { t } from "./language";

const legacyKey = "elysium-console-custom-background";
const storeName = "appearance";
const entry = "background";

// One local record, committed before its URL is shown. A null record explicitly
// selects the default even when an old browser preference cannot be removed.
function storedBackground(write?: Blob | null): Promise<Blob | null | undefined> {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open("elysium-console-appearance", 1);
    let blocked = false;
    open.onblocked = () => { blocked = true; reject(new Error("Database blocked")); };
    open.onupgradeneeded = () => open.result.createObjectStore(storeName);
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const db = open.result;
      try {
        if (blocked) return;
        const tx = db.transaction(storeName, write === undefined ? "readonly" : "readwrite");
        const store = tx.objectStore(storeName);
        const operation = write === undefined ? store.get(entry) : store.put(write, entry);
        tx.onabort = () => reject(tx.error);
        tx.oncomplete = () => resolve(write === undefined ? operation.result : write);
      } catch (error) {
        reject(error);
      } finally {
        db.close();
      }
    };
  });
}

export async function wallpaperBlob(file: Blob): Promise<Blob> {
  // Identify the original bytes even if the picker supplies an empty MIME
  // type. Never turn the whole file into a string or flatten a GIF/WebP.
  const header = new Uint8Array(await file.slice(0, 12).arrayBuffer());
  const ascii = String.fromCharCode(...header);
  let type: string;
  if (ascii.startsWith("\x89PNG\r\n\x1a\n")) type = "image/png";
  else if (ascii.startsWith("\xff\xd8\xff")) type = "image/jpeg";
  else if (ascii.startsWith("GIF87a") || ascii.startsWith("GIF89a")) type = "image/gif";
  else if (ascii.startsWith("RIFF") && ascii.endsWith("WEBP") && header.length === 12) type = "image/webp";
  else throw new Error("Unsupported image");
  return file.slice(0, file.size, type);
}

async function restore(): Promise<Blob | null> {
  const saved = await storedBackground().catch(() => undefined);
  if (saved !== undefined) return saved;
  let old: string | null;
  try { old = localStorage.getItem(legacyKey); } catch { return null; }
  if (!old || !/^data:image\/(?:png|jpeg|webp|gif);base64,/.test(old)) return null;
  // Keep older installations readable until the user changes the setting.
  return (await fetch(old)).blob();
}

export function useCustomBackground() {
  const background = ref("");
  const backgroundError = ref("");
  const backgroundLoading = ref(false);
  let disposed = false;
  async function apply(input: File | null | undefined) {
    if (backgroundLoading.value || disposed) return;
    backgroundLoading.value = true;
    backgroundError.value = "";
    let next = "";
    let saving = false;
    try {
      const source = input === undefined ? await restore() : input;
      const blob = source && await wallpaperBlob(source);
      if (blob) {
        next = URL.createObjectURL(blob);
        const image = new Image();
        image.src = next;
        await image.decode();
      }
      if (disposed) return;
      if (input !== undefined) {
        saving = true;
        await storedBackground(blob);
        try { localStorage.removeItem(legacyKey); } catch { /* IndexedDB takes precedence. */ }
      }
      if (disposed) return;
      const previous = background.value;
      background.value = next;
      next = "";
      if (previous) URL.revokeObjectURL(previous);
    } catch {
      backgroundError.value = saving
        ? t("背景未更改。请检查浏览器可用空间和网站存储权限。", "Background unchanged. Check browser storage space and site permissions.")
        : t("无法读取背景，请选择有效的 PNG、JPEG、WebP 或 GIF 图片。", "Choose a valid PNG, JPEG, WebP or GIF image.");
    } finally {
      if (next) URL.revokeObjectURL(next);
      backgroundLoading.value = false;
    }
  }
  void apply(undefined);
  onBeforeUnmount(() => {
    disposed = true;
    if (background.value) URL.revokeObjectURL(background.value);
  });
  return { background, backgroundError, backgroundLoading, changeBackground: (file: File | null) => apply(file) };
}
