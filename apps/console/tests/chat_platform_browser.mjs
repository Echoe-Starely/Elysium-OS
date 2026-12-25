// node chat_platform_browser.mjs <isolated console dist> <playwright/index.mjs> [channel] [--preview]
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { execFileSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const [dist, driver, channel = "msedge", mode] = process.argv.slice(2);
const { chromium } = await import(pathToFileURL(path.resolve(driver)).href);
const workerStatus = JSON.parse(execFileSync(process.env.PYTHON || (process.platform === "win32" ? "python" : "python3"),
  ["-B", fileURLToPath(new URL("./platform_status_fixture.py", import.meta.url))], { encoding: "utf8", timeout: 30000 }));
assert.equal(workerStatus.recentItems[0].deliveryState, "delivered");
const origin = "http://127.0.0.1:41976";
const browser = await chromium.launch({ channel, headless: mode !== "--preview", args: ["--no-proxy-server", "--disable-background-networking", "--disable-sync"] });
try {
  const page = await browser.newPage({ viewport: { width: 1100, height: 880 }, reducedMotion: "reduce" });
  page.setDefaultTimeout(8000);
  const image = await page.evaluate(() => {
    const canvas = document.createElement("canvas"); canvas.width = 960; canvas.height = 720;
    return canvas.toDataURL("image/png");
  });
  const qq = "900", main = "100", calls = [], errors = [], blocked = [];
  const chat = {
    schemaVersion: 1, source: "openwrt", serviceStatus: "ready", serviceMessage: null,
    online: true, connected: true, enabled: false, thinking: false, login: null, updatedAtEpochSeconds: 1,
    qq: { phase: "online", accountId: qq, accountName: "离线机器人" },
    model: { provider: "custom", baseUrl: "https://example.invalid", model: "offline", apiKeyConfigured: true, verified: false },
    persona: { name: "", summary: "", voice: "", boundaries: "" }, contacts: { groups: "", friends: main },
    rules: { trigger: "manual", wakeWords: "", groupReplies: false, privateReplies: false, memory: false,
      splitReplies: false, quietHours: true, quietStart: "22:00", quietEnd: "07:00", dailyLimit: 2,
      behavior: { smartGroup: false, continuousReply: false, followUp: false, proactiveGroups: false, proactiveFriends: false,
        botName: "", closeFriendQq: main, closeFriendAccountId: qq, reasoning: "auto", splitMode: "lines", topicMessageCount: 1,
        proactiveMinutes: 0, interjectChance: 0, interjectInterval: 0, cooldownSeconds: 0, replyDelaySeconds: 0, replyChars: 60,
        partChars: 60, maxParts: 1, partIntervalMs: 500 } },
    directory: [{ kind: "private", id: main, name: "主号" }], messages: [], logs: [],
    usage: { received: 0, sent: 0, tokens: 0, lastActivityEpochSeconds: null },
  };
  const states = Object.fromEntries(["x", "bilibili"].map(p => [p, { enabled: false, loggedIn: false, queued: 0,
    reconciling: 1, failed: 0, recentItems: [], actions: [] }]));
  const seen = new Set();
  let frameId = 0, badFrame = false, actionTries = 0, denied = false, replay = false;
  page.on("pageerror", err => errors.push(err.message));
  await page.addInitScript(() => {
    sessionStorage.setItem("elysium-os.workspace.v1", JSON.stringify({ version: 1, application: "chat", opened: ["chat"], systemTab: "general", scrollY: 0 }));
    sessionStorage.setItem("elysium-os.workspace-tabs.v1", JSON.stringify({ chat: "account" }));
  });
  await page.context().route("**/*", async route => {
    const request = route.request(), url = new URL(request.url());
    if (url.origin !== origin) { blocked.push(url.origin); return route.abort(); }
    if (url.pathname === "/api/v1/auth/session") return route.fulfill({ json: { schemaVersion: 1, enabled: true, authenticated: true,
      username: "fixture", capabilities: ["system.read", "network.read", "network.write"], csrfToken: "offline-session", expiresAt: null } });
    if (url.pathname === "/api/v1/chat") return route.fulfill({ json: chat });
    if (url.pathname === "/api/v1/chat/platform") {
      assert.equal(request.method(), "POST");
      assert.equal(request.headers()["x-elysium-csrf"], "offline-session");
      const data = request.postDataJSON();
      assert.equal(data.accountId, qq); assert.equal(data.expectedMainQq, undefined);
      calls.push(data);
      const state = states[data.platform];
      if (denied) return route.fulfill({ status: 403, json: { error: "target_not_allowed", message: "该主号已撤销授权。" } });
      if (replay && data.platform === "x" && data.op === "status") return route.fulfill({ json: workerStatus });
      if (data.op === "login") {
        const pending = !seen.has(data.platform); seen.add(data.platform); state.loggedIn = !pending;
        return route.fulfill({ json: { ...state, phase: pending ? "authorization_pending" : "authorized" } });
      }
      if (data.op === "loginFrame" || data.op === "loginInput") {
        if (data.op === "loginInput") assert.equal(data.input.frameId, frameId.toString(16).padStart(32, "0"));
        return route.fulfill({ json: { frameId: (++frameId).toString(16).padStart(32, "0"), width: 960, height: 720,
          image: badFrame ? "https://outside.invalid/login.png" : image } });
      }
      if (data.op === "subscribe") {
        Object.assign(state, { enabled: true, interest: data.interest, dailyQuota: data.dailyQuota,
          intervalSeconds: data.intervalSeconds, mainUid: data.mainUid || "", autoAction: data.autoAction,
          recentItems: [{ itemId: "BVoffline", title: "本地样例", author: "作者", deliveryState: "reconciling", feedback: "", url: "https://outside.invalid/unsafe" }] });
      } else if (data.op === "feedback") {
        state.recentItems[0].feedback = data.decision;
      } else if (data.op === "action") {
        if (++actionTries === 1) return route.abort();
        if (actionTries === 2) return route.fulfill({ json: state });
        state.actions = [{ requestId: data.requestId, itemId: data.itemId, action: data.action, state: "queued", lastError: "" }];
      } else if (data.op === "pause") state.enabled = false;
      else assert.equal(data.op, "status");
      return route.fulfill({ json: state });
    }
    if (url.pathname.startsWith("/api/")) return route.fulfill({ status: 503, json: { error: "offline_fixture" } });
    const file = url.pathname === "/" ? "index.html" : url.pathname.slice(1);
    if (!/^(index\.html|assets\/[\w.-]+)$/.test(file)) return route.fulfill({ status: 404, body: "" });
    const types = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css" };
    return route.fulfill({ contentType: types[path.extname(file)], body: await readFile(path.join(dist, file)) });
  });
  await page.goto(origin);
  await page.getByRole("heading", { name: "QQ 登录" }).waitFor();
  if (mode === "--preview") {
    console.log("本地 r1242 控制台已就绪。关闭预览页即可退出。");
    await page.waitForEvent("close", { timeout: 0 });
  } else {
    const panel = name => page.locator("details").filter({ has: page.locator("summary", { hasText: name }) });
    async function openPanel(name) {
      const card = panel(name); await card.locator("summary").click();
      await card.getByText("等待网页登录", { exact: true }).waitFor();
      return card;
    }
    async function click(card, name) { await card.getByRole("button", { name, exact: true }).click(); }
    const x = await openPanel("X 关注动态");
    await click(x, "打开网页登录");
    let view = x.getByRole("img", { name: "X 关注动态 登录画面" }); await view.waitFor();
    const bounds = await view.boundingBox(); await view.click({ position: { x: bounds.width / 2, y: bounds.height / 2 } });
    await view.waitFor();
    const point = calls.find(c => c.input?.type === "click").input;
    assert.ok(Math.abs(point.x - 480) <= 2 && Math.abs(point.y - 360) <= 2);
    await x.getByLabel("向当前焦点输入").fill("fixture-text"); await click(x, "输入到网页登录页"); await view.waitFor();
    await click(x, "发送按键"); await view.waitFor(); await click(x, "向下滚动"); await view.waitFor();
    assert.deepEqual(calls.filter(c => c.op === "loginInput").map(c => c.input.type), ["click", "text", "key", "scroll"]);
    assert.equal(await x.getByLabel("向当前焦点输入").inputValue(), "");
    badFrame = true; await click(x, "刷新画面"); await x.getByRole("alert").waitFor(); assert.equal(await view.count(), 0);
    badFrame = false; await click(x, "检查登录结果"); await x.getByLabel("兴趣偏好").fill("天文");
    await click(x, "开始订阅");
    await x.getByText("请在模型账户中完成验证，以开始发现和总结内容。").waitFor();
    await x.getByText(/免打扰时段 22:00–07:00/).waitFor();
    await click(x, "暂停订阅");
    assert.equal(calls.find(c => c.op === "subscribe").mainUid, undefined);
    assert.equal(calls.find(c => c.op === "subscribe").autoAction, undefined);
    const bili = await openPanel("哔哩哔哩视频");
    await click(bili, "打开网页登录"); await bili.getByRole("img").waitFor(); await click(bili, "检查登录结果");
    const auto = bili.getByLabel("筛选视频后的自动操作");
    assert.equal(await auto.inputValue(), "none");
    await click(bili, "开始订阅");
    assert.equal(calls.find(c => c.platform === "bilibili" && c.op === "subscribe").autoAction, "none");
    const save = bili.getByRole("button", { name: "保存订阅设置" });
    for (const mode of ["comment", "share"]) {
      await auto.selectOption(mode); assert.ok(await save.isDisabled());
      await bili.getByRole("checkbox").check(); await save.click();
      assert.equal(calls.filter(c => c.op === "subscribe").at(-1).autoAction, mode);
    }
    await auto.selectOption("mention");
    assert.ok(await save.isDisabled());
    await bili.getByRole("checkbox").check(); assert.ok(await save.isDisabled());
    await bili.getByLabel("B 站主号 UID").fill("12345");
    assert.equal(await bili.getByRole("checkbox").isChecked(), false);
    await bili.getByRole("checkbox").check(); await save.click();
    const subscription = calls.filter(c => c.platform === "bilibili" && c.op === "subscribe").at(-1);
    assert.equal(subscription.autoAction, "mention"); assert.equal(subscription.mainUid, "12345");
    await bili.getByLabel("兴趣反馈").selectOption("accepted"); await click(bili, "保存反馈");
    await bili.getByLabel("视频操作").selectOption("mention"); await bili.getByLabel("发布文字").fill("一起看这个视频");
    await click(bili, "安排@ 主号"); await bili.getByRole("alert").waitFor(); await click(bili, "安排@ 主号");
    await bili.getByText(/尚未收到此操作的任务回执/).waitFor(); await click(bili, "安排@ 主号");
    await bili.getByText("操作已加入调度。", { exact: true }).waitFor();
    const actions = calls.filter(c => c.op === "action");
    assert.equal(actions.length, 3); assert.match(actions[0].requestId, /^[0-9a-f]{32}$/);
    assert.deepEqual(actions[0], actions[1]); assert.deepEqual(actions[1], actions[2]); assert.equal(actions[0].itemId, "BVoffline");
    states.bilibili.actions[0].lastError = "publication_uncertain";
    await click(bili, "刷新状态"); await bili.getByText(/等待核对 B 站发布回执/).waitFor();
    Object.assign(states.bilibili.actions[0], { state: "done", platformId: "1900123400123400123", lastError: "" });
    await click(bili, "刷新状态"); await bili.getByText(/平台编号 1900123400123400123/).waitFor();
    assert.equal(calls.filter(c => c.op === "action").length, 3);
    assert.equal(await page.getByRole("link", { name: "查看原文" }).count(), 0);
    replay = true;
    const previous = calls.length;
    await click(x, "刷新状态");
    await x.getByRole("link", { name: "查看原文" }).waitFor();
    assert.equal(await x.getByRole("link", { name: "查看原文" }).getAttribute("href"), workerStatus.recentItems[0].url);
    await x.getByText(/maker · 已投递/).waitFor();
    assert.deepEqual(calls.slice(previous).map(row => row.op), ["status"]);
    denied = true;
    await click(x, "刷新状态"); await x.getByText("该主号已撤销授权。").waitFor();
    assert.equal(await x.getByRole("link", { name: "查看原文" }).count(), 0);
    chat.contacts.friends = "";
    // Normal Chat polling observes revocation even when this card is not being refreshed.
    await bili.getByText("请先登录 QQ，并在回复规则中选择已授权的主账号。").waitFor({ state: "attached", timeout: 20000 });
    assert.equal(await bili.getByLabel("视频操作").count(), 0);
    assert.deepEqual(errors, []); assert.deepEqual(blocked, []);
    console.log("PASS native r1242 QQ, X/B login + four frame inputs, worker status replay, all B auto-action modes and consent, model/quiet guidance, idempotent action receipts and live grant revocation");
  }
} finally { await browser.close(); }
