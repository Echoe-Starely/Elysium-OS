// Run with the patched source directory emitted by production/build-console.mjs.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";

const source = path.resolve(process.argv[2]);
const require = createRequire(path.join(path.resolve(process.argv[3] ?? source), "package.json"));
const ts = require("typescript");
const { parse, compileScript } = require("@vue/compiler-sfc");
const { renderToString } = require("@vue/server-renderer");

function evaluateTrustedSource(input) {
  const { outputText } = ts.transpileModule(input, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  });
  const exports = {};
  new Function("exports", "require", outputText)(exports, require);
  return exports;
}

const contracts = fs.readFileSync(path.join(source, "packages/contracts/src/world.ts"), "utf8");
const { isWorldStatus, isWorldLogs } = evaluateTrustedSource(contracts);
const status = { schemaVersion: 1, enabled: true, active: true, safeMode: false, profile: "home", mode: "rule",
  diagnostics: { version: 1, instance: "test", failures: [], preconnect: {
    enabled: true, available: false, started: 1, ready: 1, claimed: 1, hit: 1, miss: 1,
    expired: 0, stale: 0, prepareTimeout: 0, prepareError: 0,
  } } };
assert(isWorldStatus(status), "old status without a history must remain readable");
const row = { connectionId: "13", route: "trojan", landing: true, ageMs: 65000, totalUs: 7214,
  standby: "hit", standbyReason: "renewed", result: "ok", resetPhase: "relay", resetAgeMs: 2000 };
const miss = { connectionId: "14", route: "hy2", landing: true, ageMs: 9000, totalUs: 100000,
  standby: "miss", standbyReason: "preparing", result: "timeout" };
status.diagnostics.recentDials = [row, miss];
assert(isWorldStatus(status), "new records and older records without reset metadata can coexist");
for (const change of [{ connectionId: "token.example" }, { ageMs: -2 }, { route: ["trojan"] },
  { standby: "bogus" }, { resetAgeMs: undefined }, { resetPhase: "unknown" }]) {
  assert(!isWorldStatus({ ...status, diagnostics: { ...status.diagnostics, recentDials: [{...row, ...change}] } }));
}
assert(!isWorldStatus({ ...status, diagnostics: { ...status.diagnostics, recentDials: Array(65).fill(row) } }));

const front = "n0000000000000001";
const landing = "n0000000000000002";
const policy = { ingress: "transparentTcp", count: 17 };
const pathEvent = { id: "3", connectionId: row.connectionId, kind: "tcp-reset", phase: "relay",
  ingress: "transparentTcp", reason: "connection-reset", ageMs: 2000, path: { kind: "chain", front, landing } };
function diagnosticInput(fields) {
  return { ...status, diagnostics: { ...status.diagnostics, ...fields } };
}
assert(isWorldStatus({ ...diagnosticInput({ policyRejects: [policy], recentPathEvents: [pathEvent] }),
  diagnosticNodeLabels: { [front]: "Japan | 07", [landing]: "webshare-东京静态ip" } }));
for (const invalid of [{ id: "host.example" }, { connectionId: "private" }, { ageMs: -2 },
  { kind: "unknown" }, { ingress: "other" }, { path: { kind: "other" } },
  { path: { kind: "chain", front: "127.0.0.1", landing } }]) {
  assert(!isWorldStatus(diagnosticInput({ recentPathEvents: [{ ...pathEvent, ...invalid }] })));
}
assert(!isWorldStatus(diagnosticInput({ recentPathEvents: Array(65).fill(pathEvent) })));
for (const invalid of [[policy, policy], [{ ingress: "other", count: 10 }], [{ ...policy, count: -1 }]]) {
  assert(!isWorldStatus(diagnosticInput({ policyRejects: invalid })));
}
for (const invalid of [{ "host.example": "Japan" }, { [front]: "https://private.example" }]) {
  assert(!isWorldStatus({ ...status, diagnosticNodeLabels: invalid }));
}
const oldLog = { schemaVersion: 1, world: [], core: [], kernel: null };
const window = { ...policy, firstSeen: "10:00:00", lastSeen: "10:01:00" };
assert(isWorldLogs(oldLog));
assert(isWorldLogs({ ...oldLog, policyRejects: [window] }));
assert(!isWorldLogs({ ...oldLog, policyRejects: [policy] }));
assert(!isWorldLogs({ ...oldLog, policyRejects: [window, window] }));

const filename = path.join(source, "apps/console/src/components/WorldRecentDials.vue");
const { descriptor, errors } = parse(fs.readFileSync(filename, "utf8"), { filename });
assert.deepEqual(errors, []);
const compiled = compileScript(descriptor, { id: "recent-dials", inlineTemplate: true });
const { default: component } = evaluateTrustedSource(compiled.content);
const unknown = { ...miss, connectionId: "15", standbyReason: "private.test", host: "private.test" };
const view = component.setup({ dials: [row, miss, unknown] }, { expose() {} });
const collapsed = view({}, []);
assert.doesNotMatch(await renderToString(collapsed), /<tbody>/);
collapsed.props.onToggle({ currentTarget: { open: true } });
const html = await renderToString(view({}, []));
for (const label of ["2 秒前", "Trojan", "经落地", "命中", "续建连接", "7 ms", "转发时重置", "未命中", "正在准备", "超时"]) {
  assert(html.includes(label), "missing displayed value: " + label);
}
assert(!html.includes("private.test"), "do not display unknown private values in diagnostics");
assert.equal((html.match(/转发时重置/g) ?? []).length, 1);
console.log("Recent TCP diagnostics: old and new contracts, reset association, privacy and rendered disclosure passed.");
