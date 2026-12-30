import { h, type SetupContext } from "vue";
import { renderToString } from "vue/server-renderer";
import { expect, it, vi } from "vitest";
import type { MeasuredStorageUsage } from "../services/storageObservations";
import { language } from "../services/language";
import StorageUsageDetails from "./StorageUsageDetails.vue";

vi.mock("./OsGlass.vue", () => ({ default: (_: unknown, { slots }: SetupContext) => slots.default?.() }));
vi.mock("./ActionButton.vue", () => ({ default: () => null }));

function usage(allocatedBytes: number, complete: boolean): MeasuredStorageUsage {
  const empty = { complete: true, allocatedBytes: 0 };
  return {
    schemaVersion: 1, cacheSeconds: 10, state: complete ? "complete" : "limited",
    report: {
      pool: {
        schemaVersion: 1, source: "openwrt", readOnly: true, observedAtEpochSeconds: 1,
        capacityBytes: 2 ** 30, usedBytes: allocatedBytes, availableBytes: 2 ** 30 - allocatedBytes,
        reservedBytes: 0, quotaSupported: false, resizeSupported: false,
      },
      categories: {
        cache: { allocatedBytes, complete }, applications: empty, containers: empty,
        logs: empty, userFiles: empty, updates: empty,
      },
      unattributedBytes: 0,
    },
  };
}

it("shows the scope of every storage category and identifies the Chat component directory", async () => {
  const html = await renderToString(h(StorageUsageDetails, { initialObservation: usage(910_012_416, true) }));
  expect(html).not.toContain("<details");
  expect(html.match(/class="usage-scope"/g)).toHaveLength(8);
  expect(html).toContain("Chat 组件");
  expect(html).toContain("QQ 和浏览器");
  expect(html).toContain("867.9 MiB");
  expect(html).toContain("0 B");
});

it("does not report a partial measurement as the full component size", async () => {
  const previous = language.value;
  try {
    language.value = "en-US";
    const html = await renderToString(h(StorageUsageDetails, { initialObservation: usage(4096, false) }));
    expect(html).toContain("Chat components");
    expect(html).toContain("At least 4 KiB");
    expect(html).toContain("Other &amp; uncounted");
  } finally {
    language.value = previous;
  }
});
