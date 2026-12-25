// Run against a disposable router VM with {origin,cookies} on stdin.
// Seed two HTTP providers in the VM. "WD group" contains Japan 07 and an A/B
// marker. "Other group" preserves its A marker when the second feed returns 403.
// Set the fixture response outside the browser, then compare each snapshot with
// an independent request through World to identify the actual endpoint.
// node world_provider_save_panel.mjs PROFILE ACTION PLAYWRIGHT_MODULE RESULT.json
import assert from "node:assert/strict";
import { writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const [profile, action, driver, output] = process.argv.slice(2);
assert.match(profile, /^save-qa-[a-z0-9]+$/);
assert(["refresh", "edit", "inactive-edit", "comment", "inspect", "activate", "direct", "rule"].includes(action));
const chunks = [];
for await (const chunk of process.stdin) chunks.push(chunk);
const auth = JSON.parse(Buffer.concat(chunks).toString("utf8").replace(/^\uFEFF/, ""));
assert.match(auth.origin, /^http:\/\/127\.0\.0\.1:\d+$/);
const { chromium } = await import(pathToFileURL(resolve(driver)).href);
const browser = await chromium.launch({ channel: "msedge", headless: true,
  args: ["--no-proxy-server", "--disable-background-networking"] });
try {
  const context = await browser.newContext({ reducedMotion: "reduce" });
  await context.addCookies(auth.cookies);
  await context.addInitScript(() => {
    sessionStorage.setItem("elysium-os.workspace.v1", JSON.stringify({
      version: 1, application: "world", opened: ["world"], systemTab: "general", scrollY: 0,
    }));
    sessionStorage.setItem("elysium-os.workspace-tabs.v1", JSON.stringify({ world: "subscriptions" }));
  });
  const page = await context.newPage();
  page.setDefaultTimeout(20000);
  const writes = [];
  await page.route("**/*", route => {
    const req = route.request(), url = new URL(req.url());
    if (url.origin !== auth.origin) return route.abort();
    if (req.method() === "POST") writes.push(url.pathname);
    return route.continue();
  });
  async function snapshot() {
    const resp = await context.request.get(auth.origin + "/api/v1/world/dashboard");
    assert(resp.ok());
    const data = await resp.json();
    assert(data.active && ["rule", "direct"].includes(data.mode));
    const group = name => data.groups.find(g => g.name === name);
    const members = name => group(name).all.map(n => n.name);
    return { activeProfile: data.profile, mode: data.mode, selected: group("WD group").now,
      wd: members("WD group"), other: members("Other group") };
  }
  await page.goto(auth.origin);
  const tab = page.getByRole("tabpanel", { name: "订阅", exact: true });
  await page.getByRole("tab", { name: "订阅", exact: true }).click();
  await tab.getByRole("button", { name: "编辑 " + profile, exact: true }).click();
  const detail = tab.locator(".world-source-detail");
  await detail.getByRole("heading", { name: profile, exact: true }).waitFor();
  const before = await snapshot();
  let message = "";
  if (action === "direct" || action === "rule") {
    assert.notEqual(before.mode, action);
    await page.getByRole("tab", { name: "主页", exact: true }).click();
    const home = page.getByRole("tabpanel", { name: "主页", exact: true });
    await home.getByRole("button", { name: action === "direct" ? "直连" : "规则", exact: true }).click();
    const feedback = home.locator(".world-feedback:visible").filter({ hasText: "已切换代理模式" });
    await feedback.waitFor();
    message = await feedback.innerText();
  } else if (action !== "inspect") {
    if (action === "refresh") {
      await detail.getByRole("button", { name: "更新节点列表", exact: true }).click();
    } else if (action === "activate") {
      assert.notEqual(before.activeProfile, profile);
      await detail.getByRole("button", { name: "启用配置", exact: true }).click();
    } else {
      if (action === "inactive-edit") assert.notEqual(before.activeProfile, profile);
      const editor = detail.locator("textarea.world-yaml-editor");
      const source = await editor.inputValue();
      const name = action === "inactive-edit" ? "inactive" : "unrelated";
      const next = action === "comment" ? "# edited in the panel\n" + source :
        source.replace(/^rules:\s*$/m, "rules:\n  - DOMAIN," + name + ".example.test,REJECT");
      assert.notEqual(next, source);
      await editor.fill(next);
      await detail.getByRole("button", { name: "保存配置", exact: true }).click();
    }
    const feedback = tab.locator(".world-feedback:visible").filter({
      hasText: action === "refresh" ? /检查时间/ : action === "activate" ? /已切换配置/ : /配置已保存/,
    }).last();
    await feedback.waitFor({ timeout: 100000 });
    message = await feedback.innerText();
    if (action === "refresh") assert(message.includes("403") && message.includes("mitce"));
    if (["edit", "inactive-edit", "comment"].includes(action)) {
      assert.equal(writes.filter(path => path === "/api/v1/world/import").length, 1);
      assert(!writes.includes("/api/v1/world/task"), "A YAML save must not request a provider refresh");
    }
  }
  const after = await snapshot();
  assert.equal(after.activeProfile, action === "inactive-edit" ? before.activeProfile : profile);
  assert.equal(after.mode, action === "direct" ? "direct" : "rule");
  const result = { action, profile, browserVersion: browser.version(), writes, before, after, message };
  await writeFile(output, JSON.stringify(result, null, 2) + "\n");
} finally {
  await browser.close();
}
