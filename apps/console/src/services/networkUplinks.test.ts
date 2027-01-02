import { expect, it } from "vitest";
import {
  isUplinkRuntimeSnapshot, type PortRole, type UplinkRuntimeLine, type UplinkRuntimeSnapshot,
} from "@elysium/os-contracts";
import { networkPortInventoryFixture } from "../fixtures/networkPortInventory";
import { HttpNetworkGateway } from "./networkGateway";
import {
  activeUplinks, addSession, applyUplinkPlan, checkTopology, clearCredentials, createUplinkDraft, recheckTopology, setPriority, uplinkPlan,
} from "./networkUplinks";

const [first, second] = networkPortInventoryFixture.ports.map(item => item.hardwareId);
function line(id: string, index: number): UplinkRuntimeLine {
  return {
    stableHardwareId: id, kernelName: id === second ? "eth1" : "eth0",
    interfaceName: index ? "ely_w00" + (index + 1) : "wan",
    connection: "pppoe", state: "online", reason: "none", physicalLink: "connected",
    health: "online", ipv4Address: "192.0.2." + (index + 1), uptimeSeconds: 150, canReconnect: true,
    automaticReconnect: { enabled: true, state: "notNeeded", attempts: 0, nextAttemptAt: null },
  };
}
function setup(ids = [first], mode = "failover") {
  const ports = structuredClone(networkPortInventoryFixture.ports);
  if (ids.includes(second)) ports[1].currentRole = "WAN";
  const roles: Record<string, PortRole> = Object.fromEntries(ports.map(item => [item.hardwareId, item.currentRole]));
  const snapshot: UplinkRuntimeSnapshot = {
    schemaVersion: 1, source: "simulation", observedAtEpochSeconds: 100, uplinks: ids.map(line),
    policy: ids.length < 2 ? undefined : mode === "failover"
      ? { mode: "failover", orderedStableHardwareIds: [...ids] }
      : { mode: "loadBalance", uplinks: ids.map((stableHardwareId, i) => ({ stableHardwareId, weight: 3 - i })) },
  };
  const draft = createUplinkDraft(ports, snapshot);
  const plan = () => uplinkPlan(ports, roles, draft);
  const requests: { url: string; body: Record<string, unknown> }[] = [];
  const gateway = new HttpNetworkGateway(async (input, options) => {
    expect(options?.headers).toMatchObject({ "X-Elysium-CSRF": "test" });
    requests.push({ url: String(input), body: JSON.parse(String(options?.body)) });
    return Response.json({ schemaVersion: 1, source: "device", change: null });
  }, () => "test");
  return { ports, snapshot, roles, draft, plan, requests, apply: () => applyUplinkPlan(gateway, plan()) };
}

it("requires the complete original WAN snapshot before accepting any follow-up readings", () => {
  const { ports, snapshot } = setup([first, first + "#2"]);
  const missing = createUplinkDraft(ports);
  expect(checkTopology(missing, ports, snapshot)).toBe("unavailable");
  expect(createUplinkDraft(ports, { ...snapshot, policy: null }).originalTopology).toBeNull();
  expect(createUplinkDraft(ports, setup([first, second]).snapshot).originalTopology).toBeNull();
  expect(checkTopology(createUplinkDraft(ports, snapshot), ports, snapshot)).toBe("ready");
});

it("keeps a draft intact through a link failure, changed IP address and reordered observations", () => {
  const { ports, snapshot, draft, roles } = setup([first, second]);
  const port = draft.ports[second];
  port.credentials = { username: "sample", password: "test-password" };
  Object.assign(snapshot.uplinks[0], { health: "offline", state: "offline", uptimeSeconds: null, ipv4Address: null });
  snapshot.uplinks.reverse();
  expect(checkTopology(draft, ports, snapshot)).toBe("ready");
  expect(uplinkPlan(ports, roles, draft).rows[1].connection).toMatchObject({ type: "pppoe", ...port.credentials });
});

it("detects external changes to sessions, interfaces, protocols, roles, order and weights", () => {
  const { ports, snapshot, draft } = setup([first, second]);
  const changed = (change: Partial<UplinkRuntimeLine>) => ({
    ...snapshot, uplinks: [{ ...snapshot.uplinks[0], ...change }, snapshot.uplinks[1]],
  });
  expect(checkTopology(draft, ports, changed({ interfaceName: "new_wan" }))).toBe("stale");
  expect(checkTopology(draft, ports, changed({ connection: "dhcp" }))).toBe("stale");
  expect(checkTopology(draft, ports, setup([first, second, first + "#2"]).snapshot)).toBe("stale");
  expect(checkTopology(draft, ports, setup([second, first]).snapshot)).toBe("stale");
  const balanced = setup([first, second], "loadBalance");
  expect(checkTopology(draft, ports, balanced.snapshot)).toBe("stale");
  if (balanced.snapshot.policy?.mode === "loadBalance") balanced.snapshot.policy.uplinks[0].weight = 7;
  expect(checkTopology(balanced.draft, ports, balanced.snapshot)).toBe("stale");
  ports[2].currentRole = "UNASSIGNED";
  expect(checkTopology(draft, ports, snapshot)).toBe("stale");
});

it("catches a session added between polling and final confirmation, including a failed preflight read", async () => {
  const { ports, draft } = setup();
  const readInventory = async () => ({ ...networkPortInventoryFixture, ports });
  expect(await recheckTopology({ readInventory, readUplinks: async () => setup([first, first + "#2"]).snapshot }, draft)).toBe("stale");
  expect(await recheckTopology({ readInventory, readUplinks: async () => { throw new Error("offline"); } }, draft)).toBe("unavailable");
});

it("gives the final permit check fresh connection data even when the topology is unchanged", async () => {
  const { ports, snapshot, draft } = setup();
  const readInventory = async () => ({ ...networkPortInventoryFixture, ports });
  const changed = { ...snapshot, uplinks: [{ ...snapshot.uplinks[0], ipv4Address: "192.0.2.66" }] };
  let latest: UplinkRuntimeSnapshot | undefined;
  expect(await recheckTopology({ readInventory, readUplinks: async () => changed }, draft,
    reading => { latest = reading; })).toBe("ready");
  expect(latest).toEqual(changed);
});

it("requires removing legacy secondary sessions without editing the active connections", async () => {
  const { draft, plan, apply, requests } = setup([first, first + "#2", second, second + "#2"]);
  expect(plan().savedSessions).toBe(true);
  draft.ports[first].credentials = { username: "new", password: "test" };
  await expect(apply()).rejects.toThrow(/移除所有副拨/);
  clearCredentials(draft);
  draft.ports[first].extra = [];
  await expect(apply()).rejects.toThrow(/移除所有副拨/);
  draft.ports[second].extra = [];
  await apply();
  expect(requests).toHaveLength(1);
  expect(plan().rows.map(row => row.connection?.type)).toEqual(["existingInterface", "existingInterface"]);
});

it("retains ordinary single-line saves without adding a policy", async () => {
  const { plan, draft, requests, apply } = setup();
  expect(plan()).toMatchObject({ changed: false, policy: null });
  draft.ports[first].kind = "dhcp";
  await apply();
  expect(requests[0]).toEqual({
    url: "/api/v1/network/change/connection",
    body: { profile: { stableHardwareId: first, connection: { type: "dhcp" } } },
  });
});

it("does not rewrite the current PPPoE interface for an unrelated LAN role change", async () => {
  const { roles, requests, apply } = setup();
  roles[second] = "UNASSIGNED";
  await apply();
  expect(requests[0].url).toBe("/api/v1/network/change");
  expect(requests[0].body).not.toHaveProperty("profile");
});

it("keeps an existing PPPoE interface when a second WAN is enabled, without needing saved credentials", async () => {
  const { roles, draft, requests, plan, apply } = setup();
  roles[second] = "WAN";
  draft.ports[second].kind = "pppoe";
  expect(plan().issue).toContain("端口 2");
  await expect(apply()).rejects.toThrow();
  draft.ports[second].credentials = { username: "sample", password: "example" };
  draft.order = setPriority(plan().order, second, 0);
  await apply();
  expect(requests).toHaveLength(1);
  expect(requests[0]).toMatchObject({
    url: "/api/v1/network/change/uplinks",
    body: {
      policy: { mode: "failover", orderedStableHardwareIds: [second, first] },
      connections: [
        { stableHardwareId: first, connection: { type: "existingInterface", interfaceName: "wan" } },
        { stableHardwareId: second, connection: { type: "pppoe", username: "sample", password: "example" } },
      ],
    },
  });
  clearCredentials(draft);
  expect(draft.ports[second].credentials).toEqual({ username: "", password: "" });
});

it("preserves existing weights until changed and rejects unsafe LAN or weight drafts before a request", async () => {
  const { draft, roles, requests, plan, apply } = setup([first, second], "loadBalance");
  expect(plan().changed).toBe(false);
  expect(draft.ports[first].weight).toBe("3");
  for (const bad of ["0", "-1", "1.2", "101", "2e1", ""]) {
    draft.ports[second].weight = bad;
    await expect(apply()).rejects.toThrow(/100/);
  }
  draft.ports[second].weight = "100";
  await apply();
  expect(requests[0].body.policy).toEqual({
    mode: "loadBalance", uplinks: [{ stableHardwareId: first, weight: 3 }, { stableHardwareId: second, weight: 100 }],
  });
  expect(JSON.stringify(requests[0].body)).not.toContain("password");
  for (const id of Object.keys(roles)) roles[id] = "WAN";
  await expect(apply()).rejects.toThrow(/内网/);
  expect(requests).toHaveLength(1);
});

it("stages only the verified second session on a saved login without adding a physical port", async () => {
  const { draft, requests, plan, apply } = setup();
  const port = draft.ports[first];
  addSession(port, 0);
  expect(port.extra).toHaveLength(0);
  port.credentials = { username: "another", password: "example" };
  addSession(port, 42);
  expect(port.extra).toHaveLength(0);
  clearCredentials(draft);
  addSession(port, 42);
  addSession(port, 43);
  expect(plan().addition?.probeId).toBe(42);
  expect(port.extra).toHaveLength(1);
  await apply();
  expect(requests[0].body.roles).toHaveLength(4);
  expect(requests[0].body.connections).toMatchObject([
    { stableHardwareId: first, connection: { type: "existingInterface" } },
    { stableHardwareId: first + "#2", connection: { type: "reusePppoe" } },
  ]);
  expect(JSON.stringify(requests[0].body)).not.toContain("probeId");
  port.credentials.username = "edited";
  await expect(apply()).rejects.toThrow(/检测/);
  expect(requests).toHaveLength(1);
});

it("reads extra sessions back by stable ID and drops back to single WAN through the roles endpoint", async () => {
  const { draft, requests, plan, apply } = setup([first, first + "#4"]);
  expect(plan().changed).toBe(false);
  expect(plan().rows[1].connection).toEqual({ type: "existingInterface", interfaceName: "ely_w002" });
  draft.ports[first].extra = [];
  expect(plan()).toMatchObject({ changed: true, policy: null });
  await apply();
  expect(requests[0]).toMatchObject({
    url: "/api/v1/network/change",
    body: { profile: { stableHardwareId: first, connection: { type: "existingInterface", interfaceName: "wan" } } },
  });
});

it("chooses the current healthy line using the saved order, independently of the editor", () => {
  const { snapshot, draft, plan } = setup([second, first]);
  expect(plan().changed).toBe(false);
  draft.order = setPriority(plan().order, first, 0);
  expect(plan().changed).toBe(true);
  expect([...activeUplinks(snapshot)]).toEqual([second]);
  snapshot.uplinks[0].health = "offline";
  expect([...activeUplinks(snapshot)]).toEqual([first]);
  snapshot.uplinks[0].health = "online";
  expect([...activeUplinks(snapshot)]).toEqual([second]);
  expect([...activeUplinks(setup([first, second], "loadBalance").snapshot)]).toEqual([first, second]);
});

it("validates optional saved policies and prevents accidental credential disclosure in status", () => {
  const { snapshot } = setup([first, second]);
  expect(isUplinkRuntimeSnapshot(snapshot)).toBe(true);
  expect(isUplinkRuntimeSnapshot(setup().snapshot)).toBe(true);
  expect(isUplinkRuntimeSnapshot(setup([first, second], "loadBalance").snapshot)).toBe(true);
  for (const bad of [
    { mode: "failover", orderedStableHardwareIds: [first, first] },
    { mode: "failover", orderedStableHardwareIds: [second] },
    { mode: "loadBalance", uplinks: [{ stableHardwareId: first, weight: 1 }, { stableHardwareId: second, weight: 101 }] },
    { ...snapshot.policy, password: "sample" },
  ]) expect(isUplinkRuntimeSnapshot({ ...snapshot, policy: bad })).toBe(false);
  expect(isUplinkRuntimeSnapshot({ ...snapshot, uplinks: snapshot.uplinks.map(row => ({ ...row, username: "sample" })) })).toBe(false);
});

it("does not submit a partial plan when the second line still needs an address", async () => {
  const { roles, draft, apply, plan } = setup();
  roles[second] = "WAN";
  draft.ports[second].kind = "staticIpv4";
  expect(plan().issue).toContain("端口 2");
  draft.ports[second].fixed = { address: "192.0.2.5", netmask: "255.255.255.0", gateway: "192.0.2.1", dnsServers: "192.0.2.3,192.0.2.4" };
  expect(plan().rows[1].connection).toMatchObject({ type: "staticIpv4", dnsServers: ["192.0.2.3", "192.0.2.4"] });
  await apply();
});
