// Run with an authenticated Playwright page on the subscriptions view of a
// disposable, loopback-forwarded router VM. Install an inactive Local-Provider
// YAML first, with one HTTP provider served by the VM's local fixture server.
// Standalone: node world_inactive_provider_panel.mjs <playwright/index.mjs> [channel]
// Supply {origin,cookies} from the test VM's authenticated session over stdin.
import assert from "node:assert/strict";
import path from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { pathToFileURL } from "node:url";

export async function testInactiveProviderRefresh(page) {
  assert.equal(new URL(page.url()).hostname, "127.0.0.1");
  const localProfile = "Local-Provider";
  const read = async (path) => {
    const response = await page.request.get(new URL("/api/v1/world/" + path, page.url()).href);
    assert.equal(response.status(), 200);
    return response.json();
  };
  async function profiles() {
    const { profiles } = await read("sources");
    assert.equal(profiles.find(item => item.name === localProfile)?.active, false,
      "the Local-Provider fixture must exist and be inactive");
    return profiles.find(item => item.active)?.name ?? null;
  }
  const activeBefore = await profiles();
  await page.getByRole("button", { name: "编辑 " + localProfile, exact: true }).click();
  const update = page.getByRole("button", { name: "更新节点列表", exact: true });
  const posted = page.waitForResponse(response => {
    const request = response.request();
    return new URL(response.url()).pathname === "/api/v1/world/task"
      && request.method() === "POST"
      && request.postDataJSON()?.action === "refreshResources"
      && request.postDataJSON().source === localProfile;
  }, { timeout: 20000 });
  await update.click();
  const submitted = await posted;
  assert.ok(submitted.ok(), "panel refresh was not accepted");
  let { task } = await submitted.json();
  const taskId = task.id;
  const deadline = Date.now() + 65000;
  while (task.state !== "succeeded" && task.state !== "failed" && Date.now() < deadline) {
    await sleep(250);
    ({ task } = await read("task"));
    assert.equal(task.id, taskId, "a different operation replaced the test refresh");
  }
  assert.equal(task.state, "succeeded");
  const receipt = task.receipt?.refresh;
  assert.ok(receipt, "missing provider receipt");
  assert.equal(receipt.refreshError, undefined, "offline core stdout was not decoded");
  assert.equal(receipt.providersChecked, 1);
  assert.deepEqual(receipt.providersFailed, []);
  assert.deepEqual(receipt.providerErrors, {});
  assert.equal(typeof receipt.providersChanged, "boolean");
  assert.equal(await profiles(), activeBefore, "inactive refresh switched the active profile");
  return { profile: localProfile, entry: "subscriptions panel", providersChecked: 1,
    providersChanged: receipt.providersChanged, providersFailed: 0, activeSelectionPreserved: true };
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const { chromium } = await import(pathToFileURL(path.resolve(process.argv[2])).href);
  const input = [];
  for await (const chunk of process.stdin) input.push(chunk);
  const auth = JSON.parse(Buffer.concat(input).toString("utf8").replace(/^\uFEFF/, ""));
  assert.match(auth.origin, /^http:\/\/127\.0\.0\.1:\d+$/);
  const browser = await chromium.launch({ channel: process.argv[3] || "chromium", headless: true,
    args: ["--no-proxy-server", "--disable-background-networking"] });
  try {
    const context = await browser.newContext();
    await context.addCookies(auth.cookies);
    await context.addInitScript(() => {
      sessionStorage.setItem("elysium-os.workspace.v1", JSON.stringify({ version: 1,
        application: "world", opened: ["world"], systemTab: "general", scrollY: 0 }));
      sessionStorage.setItem("elysium-os.workspace-tabs.v1", JSON.stringify({ world: "subscriptions" }));
    });
    const page = await context.newPage();
    await page.goto(auth.origin);
    await page.getByRole("heading", { name: "订阅", exact: true }).waitFor();
    console.log(JSON.stringify(await testInactiveProviderRefresh(page)));
  } finally {
    await browser.close();
  }
}
