import { expect, it } from "vitest";
import { networkPortInventoryFixture } from "../fixtures/networkPortInventory";
import { systemSnapshotFixture } from "../fixtures/systemSnapshot";
import { portOverview } from "./networkPortDisplay";

const hardware = networkPortInventoryFixture.ports;
const readings = systemSnapshotFixture.ports;

it("pairs each physical port by kernel name even when inventory and readings arrive in different orders", () => {
  const wan = portOverview(hardware[0]!, [...readings].reverse());
  expect(wan.link).toBe("up");
  expect(wan.speed).toBe("2.5 Gbps · 全双工");
  expect(wan.facts.flatMap(fact => fact.values)).toEqual([
    "wan · eth0", "192.0.2.2/24", "2001:db8:1::2/64", "2001:db8:1200::/56",
  ]);
  expect(wan.counters.map(fact => fact.values[0])).toEqual(["68.6 MiB", "3.1 MiB"]);
});

it("identifies shared LAN addresses even on disconnected ports without inventing link speeds", () => {
  const lan = portOverview(hardware[3]!, readings);
  expect(lan.link).toBe("down");
  expect(lan.speed).toBeUndefined();
  expect(lan.facts.flatMap(fact => fact.values)).toEqual([
    "lan · br-lan", "192.168.1.1/24", "2001:db8:1200::1/64", "fd42:1200::1/64",
  ]);
  expect(lan.counters.map(fact => fact.values[0])).toEqual(["0 B", "0 B"]);
});

it("hides stale addresses after role changes and keeps missing samples separate from zero", () => {
  const previous = hardware[0]!;
  const reassigned = portOverview({ ...previous, currentRole: "LAN" }, readings);
  expect(reassigned.facts.flatMap(fact => fact.values)).toEqual(["未读取", "未读取", "未读取"]);
  expect(portOverview({ ...previous, currentRole: "UNASSIGNED" }, readings).facts).toEqual([]);
  expect(portOverview(previous)).toMatchObject({ link: "unknown", counters: [] });
});
