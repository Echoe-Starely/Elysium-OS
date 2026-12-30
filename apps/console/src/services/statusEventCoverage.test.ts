import { expect, it } from "vitest";
import { isSystemStatusSnapshot } from "@elysium/os-contracts";
import { systemStatusFixture } from "../fixtures/systemSnapshot";

const coverage = {
  logLines: 150,
  parsedLines: 149,
  logWindowFull: false,
  managementAvailable: true,
  managementTruncated: false,
  displayTruncated: false,
};
const sample = {
  ...systemStatusFixture, source: "openwrt",
  eventsAvailable: true,
  events: [{ ...systemStatusFixture.events[0], occurrences: 149 }],
};

it("accepts older reports and bounded coverage with or without a readable log", () => {
  expect(isSystemStatusSnapshot(systemStatusFixture)).toBe(true);
  expect(isSystemStatusSnapshot(sample)).toBe(true);
  expect(isSystemStatusSnapshot({ ...sample, eventCoverage: coverage })).toBe(true);
  expect(isSystemStatusSnapshot({ ...sample, eventCoverage: {
    ...coverage, logLines: 2_000, logWindowFull: true, managementTruncated: true,
  } })).toBe(true);
  expect(isSystemStatusSnapshot({
    ...sample, eventsAvailable: false, events: [],
    eventCoverage: { ...coverage, logLines: 0, parsedLines: 0 },
  })).toBe(true);
});

it("rejects invalid counts, contradictory availability and undeclared detail fields", () => {
  for (const invalid of [
    { logLines: -1 }, { logLines: 2_001 }, { parsedLines: 151 }, { parsedLines: 1.5 },
    { logWindowFull: true }, { displayTruncated: "false" }, { managementAvailable: undefined },
    { managementAvailable: false, managementTruncated: true }, { raw: "sensitive content" },
  ]) {
    expect(isSystemStatusSnapshot({ ...sample, eventCoverage: { ...coverage, ...invalid } })).toBe(false);
  }
  expect(isSystemStatusSnapshot({ ...sample, eventCoverage: coverage, eventsAvailable: false })).toBe(false);
  expect(isSystemStatusSnapshot({ ...sample, eventCoverage: coverage, eventsAvailable: undefined })).toBe(false);
});
