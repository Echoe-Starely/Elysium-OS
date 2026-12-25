type UploadKind = "background" | "systemUpdate";

type LocalPickerOptions = {
  id: string;
  startIn: "pictures" | "downloads";
  types: { description: string; accept: Record<string, string[]> }[];
};

type FilePickerWindow = Window & {
  showOpenFilePicker?: (options: LocalPickerOptions) => Promise<{ getFile(): Promise<File> }[]>;
};

const options: Record<UploadKind, LocalPickerOptions> = {
  background: {
    id: "elysium-background-image",
    startIn: "pictures",
    types: [{
      description: "背景图片",
      accept: { "image/png": [".png"], "image/jpeg": [".jpg", ".jpeg"], "image/webp": [".webp"], "image/gif": [".gif"] },
    }],
  },
  systemUpdate: {
    id: "elysium-system-update",
    startIn: "downloads",
    types: [{ description: "Elysium OS 系统镜像", accept: { "application/octet-stream": [".img", ".elyupd"] } }],
  },
};

export async function pickLocalUpload(kind: UploadKind, fallback: HTMLInputElement): Promise<File | undefined> {
  const browser: FilePickerWindow = window;
  if (!browser.isSecureContext || !browser.showOpenFilePicker) {
    fallback.click();
    return;
  }

  let handles;
  try {
    handles = await browser.showOpenFilePicker(options[kind]);
  } catch (error) {
    if (error instanceof DOMException) {
      if (error.name === "AbortError") return;
      if (error.name === "SecurityError" && browser.navigator.userActivation?.isActive) {
        fallback.click();
        return;
      }
    }
    throw error;
  }
  return handles[0]?.getFile();
}
