import { h } from "vue";
import { renderToString } from "vue/server-renderer";
import { expect, it } from "vitest";
import PartitionAllocation from "./PartitionAllocation.vue";

const GiB = 1024 ** 3;
const current = { systemBytes: 2 * GiB, applicationsBytes: 6 * GiB, unallocatedBytes: 2 * GiB };

it("renders independent current and draft bars, excluding reserved capacity from the proportions", async () => {
  const draft = { ...current, applicationsBytes: 7 * GiB, unallocatedBytes: GiB };
  const render = (sizes: typeof current, label: string) => renderToString(
    h(PartitionAllocation, { sizes, capacity: 11 * GiB }, { default: () => label }),
  );
  const preview = await render(draft, "Draft");
  const overview = await render(current, "Current");
  expect(preview).toContain("Draft");
  expect(preview).toContain("7.0 GiB");
  expect(preview).toContain("width:70%");
  expect(overview).toContain("Current");
  expect(overview).toContain("11.0 GiB");
  expect(overview).toContain("width:60%");
  expect(overview).not.toContain("7.0 GiB");
});

it("keeps an explicit zero unallocated amount after assigning all space", async () => {
  const sizes = { ...current, applicationsBytes: 8 * GiB, unallocatedBytes: 0 };
  const html = await renderToString(h(PartitionAllocation, { sizes, compact: true }));
  expect(html).toContain("0.0 GiB");
  expect(html).toContain("width:0%");
  expect(html).toContain("width:80%");
});
