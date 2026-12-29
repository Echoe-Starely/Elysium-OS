import { expect, it } from "vitest";
import { wallpaperBlob } from "./customBackground";

it("keeps source bytes over 4 MiB without encoding or transcoding", async () => {
  const bytes = new Uint8Array(5 * 1024 * 1024);
  bytes.set([0x89, 80, 78, 71, 13, 10, 26, 10]);
  bytes[bytes.length - 1] = 42;
  const blob = await wallpaperBlob(new Blob([bytes]));
  expect(blob.type).toBe("image/png");
  expect(blob.size).toBe(bytes.length);
  expect(new Uint8Array(await blob.slice(-1).arrayBuffer())[0]).toBe(42);
});

it("preserves animation formats and ignores an incorrect filename or MIME hint", async () => {
  for (const [signature, expected] of [["GIF89a", "image/gif"], ["GIF87a", "image/gif"], ["RIFF0000WEBP", "image/webp"]] as const) {
    const input = new Blob([signature], {type: "image/jpeg"});
    const blob = await wallpaperBlob(input);
    expect(blob.type).toBe(expected);
    expect(await blob.text()).toBe(signature);
  }
  await expect(wallpaperBlob(new Blob(["not an image"], {type:"image/png"}))).rejects.toThrow();
});
