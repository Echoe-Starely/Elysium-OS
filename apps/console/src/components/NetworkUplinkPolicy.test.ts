import { h } from "vue";
import { renderToString } from "vue/server-renderer";
import { afterEach, expect, it, vi } from "vitest";
import { networkPortInventoryFixture } from "../fixtures/networkPortInventory";
import { addSession, createUplinkDraft, uplinkPlan } from "../services/networkUplinks";
import { DevelopmentFallbackNetworkGateway, HttpNetworkGateway } from "../services/networkGateway";
import NetworkDialSessions from "./NetworkDialSessions.vue";
import NetworkUplinkPolicy from "./NetworkUplinkPolicy.vue";

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

it("keeps the single-line PPPoE controls folded by default", async () => {
  const { ports } = networkPortInventoryFixture;
  const draft = createUplinkDraft(ports);
  const port = draft.ports[ports[0].hardwareId];
  port.kind = "pppoe";
  const html = await renderToString(h(NetworkDialSessions, { port, disabled: false, canTest: true }));
  expect(html).toContain("单线多拨");
  expect(html).toContain('aria-expanded="false"');
  expect(html).not.toContain("添加第二路拨号");
  expect(html).not.toContain("线路策略");
});

it("shows policy-specific controls and active links after a development gateway round-trip", async () => {
  vi.stubGlobal("matchMedia", () => ({ matches: false }));
  const warning = vi.spyOn(console, "warn").mockImplementation(() => {});
  const gateway = new DevelopmentFallbackNetworkGateway(new HttpNetworkGateway(async () => new Response(null, { status: 404 })));
  const { ports } = await gateway.readInventory();
  expect(warning).toHaveBeenCalledOnce();
  const roles = Object.fromEntries(ports.map(port => [port.hardwareId, port.currentRole]));
  const id = ports[0].hardwareId;
  await gateway.applyConnection({ stableHardwareId: id, connection: {
    type: "pppoe", username: "example", password: "example-value",
  } });
  const draft = createUplinkDraft(ports, await gateway.readUplinks());
  addSession(draft.ports[id], 42);
  const plan = uplinkPlan(ports, roles, draft);
  await gateway.applyUplinks(plan.assignments, plan.policy!, plan.rows.map(row => ({ stableHardwareId: row.id, connection: row.connection! })));
  const runtime = await gateway.readUplinks();
  expect(runtime.uplinks.map(line => line.connection)).toEqual(["pppoe", "pppoe"]);
  expect(JSON.stringify(runtime)).not.toContain("example");
  const saved = createUplinkDraft(ports, runtime);
  const render = () => renderToString(h(NetworkUplinkPolicy, {
    plan: uplinkPlan(ports, roles, saved), draft: saved, runtime, disabled: false,
  }));
  const active = await render();
  expect(active).toContain("主备切换");
  expect(active).toContain("使用中");
  expect(active).toContain("待命");
  expect(active).not.toContain("权重");
  saved.mode = "loadBalance";
  const preview = await render();
  expect(preview).toContain("负载均衡");
  expect(preview).toContain("权重");
  expect(preview).not.toContain("优先顺序");
  expect(preview).toContain("待命");
});
