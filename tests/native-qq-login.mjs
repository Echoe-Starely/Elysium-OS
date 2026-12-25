// Exercise the login listener from the actual adapted NapCat bundle with native events.
// Usage: node tests/native-qq-login.mjs <adapted-napcat.mjs>
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import test from "node:test";

const moduleText = fs.readFileSync(process.argv[2], "utf8");
const listenerStart = moduleText.indexOf("async function e2e(");
const listenerEnd = moduleText.indexOf("async function n2e(", listenerStart);
assert.ok(listenerStart >= 0 && listenerEnd > listenerStart);

function fixture(mode = "qr", account, candidates = [], restartOnStall = false, preferenceError = false) {
  let now = 0, timerId = 0;
  const timers = new Map();
  const state = { phase: "", error: "", code: "", accepted: true, requests: 0, msf: 0,
    restored: [], lists: 0, reconnects: 0, startupOrder: [] };
  const api = {
    get restoreDecision() { return state.decision; },
    set restoreDecision(value) { state.decision = value; },
    getQQLoginPhase: () => state.phase,
    setQQLoginPhase: value => { state.phase = value; },
    setQQLoginError: value => { state.error = value; },
    setQQLoginQrcodeURL: value => { state.code = value; },
    setQQLoginStatus: value => { state.online = value; },
    setQQQuickLoginList: value => { state.quickList = value; },
    setQQNewLoginList: value => { state.accountList = value; },
    setRefreshQRCodeCallback: fn => { state.refresh = fn; },
    getOneBotContext: () => null,
  };
  const native = {
    setAutoLogin: enabled => {
      state.startupOrder.push(["autoLogin", enabled]);
      if (preferenceError) throw Error("setting unavailable");
    },
    addKernelLoginListener: listener => { state.startupOrder.push(["listener"]); state.events = listener; },
    connect: () => { state.startupOrder.push(["connect"]); state.reconnects++; },
    getMsfStatus: () => state.msf,
    getQRCodePicture: () => { state.requests++; return state.accepted; },
    getLoginList: async () => { state.lists++; return state.listReply ? await state.listReply() : { result: 0, LocalLoginInfoList: candidates }; },
    quickLoginWithUin: async id => {
      state.restored.push(id);
      return state.quickReply ? await state.quickReply() : { result: state.restoreResult || "0" };
    },
  };
  const context = {
    use: class {}, cu: listener => listener, pe: api, process: { env: {
      ELYSIUM_CHAT_LOGIN_MODE: mode, ELYSIUM_CHAT_RESTART_ON_QR_STALL: restartOnStall ? "1" : "0",
    } },
    performance: { now: () => now },
    setTimeout(fn, delay) { timers.set(++timerId, { fn, at: now + delay }); return timerId; },
    clearTimeout(id) { timers.delete(id); },
  };
  state.advance = ms => {
    const end = now + ms;
    let deliveries = 0;
    while (true) {
      const next = [...timers].sort((a, b) => a[1].at - b[1].at)[0];
      if (!next || next[1].at > end) break;
      assert.ok(++deliveries < 2000, "the native login fixture cannot make timer progress");
      now = next[1].at; timers.delete(next[0]); next[1].fn();
    }
    now = end;
  };
  const start = vm.runInNewContext(moduleText.slice(listenerStart, listenerEnd) + "\ne2e", context);
  state.identity = start(native, {}, {}, account);
  state.diagnostics = () => JSON.parse(JSON.stringify(api.getRestoreDiagnostics()));
  state.connectReady = async () => {
    state.events.onLoginConnected();
    await new Promise(setImmediate);
    state.advance(500);
    await new Promise(setImmediate);
  };
  state.ensureOnlineAutoLogin = (service, self) => api.ensureOnlineAutoLogin({getSettingService:() => service},self);
  return state;
}

test("QR request rejected, retry accepted, missing callback, second retry and eventual QR", () => {
  const q = fixture();
  q.accepted = false;
  q.events.onLoginConnected(); q.events.onLoginConnected();
  q.advance(1200);
  assert.equal(q.requests, 4);
  assert.equal(q.phase, "qr_failed");
  assert.equal(q.error, "QQ_NATIVE_QR_REJECTED");
  q.accepted = true;
  q.refresh(""); q.refresh(""); q.advance(3000);
  assert.equal(q.requests, 5);
  assert.equal(q.error, "QQ_NATIVE_QR_TIMEOUT");
  q.refresh("");
  q.events.onQRCodeGetPicture({ qrcodeUrl: "fresh" });
  q.refresh(""); // A delayed click cannot replace a code issued in the meantime.
  assert.equal(q.code, "fresh");
  assert.equal(q.requests, 6);
  q.events.onQRCodeSessionUserScaned(); q.refresh("fresh"); q.advance(4000);
  assert.equal(q.phase, "qrcode_scanned");
  assert.equal(q.requests, 6);
  assert.equal(q.lists, 0);
});

test("retry reaches the QR API even without a connected callback; old code remains retired", () => {
  const q = fixture();
  q.accepted = false;
  q.advance(1500);
  assert.equal(q.requests, 4);
  assert.equal(q.phase, "connection_wait"); q.refresh("");
  assert.equal(q.reconnects, 2);
  q.accepted = true; q.advance(200);
  assert.equal(q.requests, 5);
  q.events.onQRCodeGetPicture({ qrcodeUrl: "old" }); q.refresh("old");
  q.events.onQRCodeGetPicture({ qrcodeUrl: "old" });
  assert.equal(q.code, "");
  q.events.onQRCodeGetPicture({ qrcodeUrl: "new" });
  q.events.onQRCodeSessionFailed(1, 3); q.refresh("");
  assert.equal(q.requests, 7);
  q.events.onQRCodeGetPicture({ qrcodeUrl: "last" });
  assert.equal(q.code, "last");
});

test("before native listener registration the management API reports startup and rejects refresh", async () => {
  assert.equal(moduleText.includes('QQLoginPhase: "starting_login_service"'), true);
  const initialCallback = moduleText.match(/onRefreshQRCode: (async \(\) => \{[^}]*\})/);
  assert.ok(initialCallback);
  await assert.rejects(vm.runInNewContext(`(${initialCallback[1]})()`), /QQ_LOGIN_SERVICE_NOT_READY/);
});

test("missing native QR callback is retried unattended, then stops retrying with a valid challenge", () => {
  const q = fixture();
  q.advance(200); assert.equal(q.requests, 1);
  q.advance(3000); assert.equal(q.phase, "qr_failed");
  q.advance(1200); assert.equal(q.requests, 2);
  q.events.onQRCodeGetPicture({ qrcodeUrl: "real" }); q.advance(60000);
  assert.equal(q.requests, 2); assert.equal(q.code, "real"); assert.equal(q.online, false);
});

test("restores the persisted identity and waits for native confirmation", async () => {
  const q = fixture("resume", "12345", [{uin:"12345",isQuickLogin:true}]);
  await q.connectReady(); q.refresh(""); q.events.onLoginConnected();
  await new Promise(setImmediate);
  assert.deepEqual(q.restored, ["12345"]); assert.equal(q.lists, 2);
  assert.equal(q.requests, 0); assert.equal(q.online, false); assert.equal(q.decision, "authorization_accepted");
  q.advance(8000); q.refresh(""); await new Promise(setImmediate);
  assert.deepEqual(q.restored, ["12345"]); assert.equal(q.requests, 0);
  q.events.onQRCodeLoginSucceed({ uid: "authorized", uin: "12345" });
  assert.equal((await q.identity).uin, "12345");
  q.advance(10000);
  assert.equal(q.online, true); assert.equal(q.requests, 0);
});

test("native connected edge requests a code even when the diagnostic MSF status still reads 2 or 3", () => {
  for (const msf of [2, 3]) {
    const q = fixture(); q.msf = msf;
    q.events.onLoginConnected();
    assert.equal(q.requests, 1);
    q.advance(200); assert.equal(q.requests, 1);
  }
});

test("server-confirmed saved account starts OneBot without a QR-specific success callback", async () => {
  const q = fixture("resume", "12345", [
    { uin: "56789", uid: "other" }, { uin: "12345", uid: "authorized", nickName: "profile" },
  ]);
  await q.connectReady();
  const result = await q.identity;
  assert.deepEqual([result.uid, result.uin, result.nick], ["authorized", "12345", "profile"]);
  assert.deepEqual(q.restored, ["12345"]); assert.equal(q.online, true);
  q.advance(10000); assert.equal(q.requests, 0);
});

test("late WAN after boot reconnects unattended and submits only after a real connected edge and MSF readiness", async () => {
  const q = fixture("resume", "12345", [{ uin: "12345", uid: "saved" }]);
  q.advance(15000); await new Promise(setImmediate);
  assert.equal(q.phase,"restore_wait"); assert.equal(q.restored.length,0); assert.ok(q.reconnects>1);
  q.msf=3; q.events.onLoginConnected(); q.advance(4000);
  assert.equal(q.restored.length,0); q.msf=0; q.advance(500);
  q.advance(499); assert.equal(q.restored.length,0); q.advance(1);
  assert.equal((await q.identity).uid, "saved");
  q.advance(120000); assert.equal(q.requests, 0); assert.equal(q.restored.length, 1);
});

test("a disconnect during the startup settling period restarts it on the new connection", async () => {
  const q = fixture("resume", "12345", [{ uin: "12345", uid: "saved" }]);
  q.events.onLoginConnected(); q.advance(490); q.events.onLoginDisConnected(); q.advance(500);
  assert.equal(q.restored.length,0); await q.connectReady();
  assert.equal((await q.identity).uid, "saved");
  assert.equal(q.restored.length, 1); assert.equal(q.requests, 0);
});

test("a slow accepted quick login survives the observation deadline and keeps a single in-flight request", async () => {
  const q = fixture("resume", "12345", [{ uin: "12345", uid: "saved" }]);
  let finish;
  q.quickReply = () => new Promise(resolve => { finish = resolve; });
  await q.connectReady(); q.advance(20000);
  assert.equal(q.restored.length, 1);
  finish({ result: "0" });
  assert.equal((await q.identity).uid, "saved");
  assert.equal(q.requests, 0); assert.equal(q.restored.length, 1);
});

test("account discovered in native history stays resumable after generic native errors", async () => {
  const q = fixture("resume", "", [{ uin: 12345, uid: "saved", isQuickLogin: true }]);
  q.restoreResult = "1"; await q.connectReady();
  await new Promise(setImmediate);
  assert.deepEqual(q.restored, ["12345"]); assert.equal(q.requests, 0);
  q.advance(1000); await new Promise(setImmediate);
  assert.equal(q.phase, "restore_wait"); assert.equal(q.decision, "restore_pending");
  q.restoreResult = "0"; q.advance(2000);
  assert.equal((await q.identity).uid, "saved"); assert.equal(q.requests, 0); assert.equal(q.decision, "");
});

test("recurring disconnect notifications before WAN cannot starve QR or a later transport retry", () => {
  const q = fixture();
  q.accepted = false;
  for (let i = 0; i < 40; i++) {
    q.advance(50);
    q.events.onLoginDisConnected();
  }
  const before = q.requests;
  assert.ok(before > 0, "a probe must run despite repeated disconnect events");
  q.accepted = true;
  for (let i = 0; i < 100 && q.requests === before; i++) {
    q.advance(50);
    q.events.onLoginDisConnected();
  }
  assert.ok(q.requests > before, "WAN may recover without a native connected event");
  q.events.onQRCodeGetPicture({ qrcodeUrl: "live" });
  q.events.onLoginDisConnected();
  assert.equal(q.code, "live");
  assert.equal(q.online, false);
});

test("an advisory transport loss preserves a scanned challenge until the native login result", async () => {
  const q = fixture();
  q.events.onLoginConnected(); q.events.onQRCodeGetPicture({ qrcodeUrl: "scan" });
  q.events.onQRCodeSessionUserScaned(); q.events.onLoginDisConnected();
  q.advance(6000);
  assert.equal(q.phase, "qrcode_scanned");
  assert.equal(q.requests, 1); assert.equal(q.online, false);
  q.events.onQRCodeLoginSucceed({ uid: "verified", uin: "12345" });
  assert.equal((await q.identity).uid, "verified");
  q.events.onLoginDisConnected();
  assert.equal(q.online, false);
});

test("a lost link does not discard a pending restore or turn its stale rejection into a QR fallback", async () => {
  const q = fixture("resume", "12345", [{ uin: "12345", uid: "saved" }]);
  let finish;
  q.quickReply = () => new Promise(resolve => { finish = resolve; });
  await q.connectReady();
  q.events.onLoginDisConnected(); q.events.onLoginDisConnected();
  q.quickReply = null; finish({ result: "-1" });
  await new Promise(setImmediate);
  assert.equal(q.phase, "restore_wait"); assert.equal(q.requests, 0);
  await q.connectReady();
  assert.equal(q.online, true); assert.equal((await q.identity).uid, "saved");
  assert.equal(q.restored.length, 2); assert.equal(q.requests, 0);
});

test("a startup QR event must not preempt automatic login with an existing account", async () => {
  const q = fixture("resume", "12345", [{ uin: "12345", uid: "saved" }]);
  q.events.onQRCodeGetPicture({ qrcodeUrl: "unsolicited" });
  q.events.onLoginConnected(); q.advance(500); await new Promise(setImmediate);
  assert.deepEqual(q.restored, ["12345"]); assert.equal(q.online, true);
  assert.equal(q.code, ""); assert.equal(q.requests, 0);
});

test("a known account gets one recovery attempt after a transient response on a live native connection", async () => {
  const q = fixture("resume", "12345", [{ uin: "12345", uid: "saved" }]);
  q.restoreResult = "-1"; await q.connectReady();
  assert.equal(q.requests, 0); assert.equal(q.phase, "restore_wait");
  q.restoreResult = "0"; q.advance(1000); await new Promise(setImmediate);
  assert.equal(q.online, true); assert.deepEqual(q.restored, ["12345", "12345"]);
});

test("slow history restores a saved account even after the old QR deadline and later poll", async () => {
  const q = fixture("resume", "");
  let finishList;
  q.listReply = () => new Promise(resolve => { finishList = resolve; });
  q.events.onLoginConnected(); q.advance(9200); assert.equal(q.requests, 0); assert.equal(q.lists, 1);
  q.listReply = null;
  finishList({ result: 0, LocalLoginInfoList: [{ uin: "12345", uid: "saved", isQuickLogin: true }] });
  await new Promise(setImmediate); q.advance(500); await new Promise(setImmediate); assert.equal(q.online, true); assert.deepEqual(q.restored, ["12345"]);
});

test("two consecutive accepted QR requests without callbacks can request one supervisor recovery", () => {
  const q = fixture("qr", "", [], true);
  q.events.onLoginConnected(); q.advance(3000);
  assert.equal(q.error, "QQ_NATIVE_QR_TIMEOUT"); q.advance(4200);
  assert.equal(q.error, "QQ_NATIVE_QR_RESTART_REQUIRED");
  q.refresh(""); q.events.onLoginDisConnected(); q.events.onLoginConnected(); q.advance(30000);
  assert.equal(q.requests, 2); assert.equal(q.error, "QQ_NATIVE_QR_RESTART_REQUIRED");
  q.events.onQRCodeGetPicture({ qrcodeUrl: "late" });
  assert.equal(q.code, "late"); assert.equal(q.error, "");
});

test("a late native scan or authorization revokes the recovery request", async () => {
  for (const scanned of [true, false]) {
    const q = fixture("qr", "", [], true);
    q.events.onLoginConnected(); q.advance(7200);
    assert.equal(q.error, "QQ_NATIVE_QR_RESTART_REQUIRED");
    if (scanned) {
      q.events.onQRCodeSessionUserScaned();
      assert.equal(q.phase, "qrcode_scanned"); assert.equal(q.error, "");
    }
    q.events.onQRCodeLoginSucceed({ uin: "12345", uid: "verified" });
    assert.equal((await q.identity).uid, "verified");
    assert.equal(q.error, ""); assert.equal(q.online, true); assert.equal(q.requests, 2);
  }
});

test("a refused request breaks the consecutive accepted-timeout count", () => {
  const q = fixture("qr", "", [], true);
  q.events.onLoginConnected(); q.advance(3000); q.accepted = false;
  q.advance(1200); q.accepted = true;
  q.advance(3150);
  assert.equal(q.error, "QQ_NATIVE_QR_TIMEOUT"); assert.equal(q.requests, 3);
});

test("a native request for phone verification falls back to QR immediately", async () => {
  const q = fixture("resume", "12345", [{ uin: "12345", uid: "saved", isQuickLogin:true, isAutoLogin:true }]);
  q.quickReply = async () => ({ result: "140022010", loginErrorInfo: { jumpUrl: "verification" } });
  await q.connectReady();
  assert.deepEqual(q.restored, ["12345"]); assert.equal(q.online, false); assert.equal(q.requests, 1);
  assert.equal(q.decision, "verification_required");
});

test("QQ's native mobile-verification result stops quick login even if the SDK returns no text", async () => {
  const q=fixture("resume","12345",[{uin:"12345",uid:"known",isQuickLogin:true,isAutoLogin:true}]);
  q.quickReply=async()=>({result:"4",loginErrorInfo:{tipsTitle:"登录失败",step:2,
    errType:3,secondaryCode:239,uinToken:"secret",tipsContent:"https://invalid/12345"}});
  await q.connectReady();
  assert.equal(q.restored.length,1); assert.equal(q.decision,"phone_confirmation"); assert.equal(q.requests,0);
  q.advance(60000); await new Promise(setImmediate);
  assert.equal(q.restored.length,1);
  const status=q.diagnostics();
  assert.equal(status.firstReply.attempt,1); assert.equal(status.lastReply.attempt,1);
  assert.deepEqual(status.lastReply.native,{message:null,title:"登录失败",mappedMessage:"登录需要手Q验证。",messagePresent:true,
    titlePresent:true,step:2,type:3,secondaryCode:239,challenge:"phone_confirmation"});
  assert.doesNotMatch(JSON.stringify(status),/12345|secret|invalid/);
});

test("explicit phone confirmation pauses quick login, supports manual QR, a real success, or a bounded timeout", async () => {
  for (const end of ["manual","success","timeout"]) {
    const q=fixture("resume","12345",[{uin:"12345",uid:"known",isQuickLogin:true}]);
    q.quickReply=async()=>({result:4,loginErrorInfo:{errMsg:"请在手机QQ上确认登录。"}});
    await q.connectReady();
    assert.equal(q.decision,"phone_confirmation"); assert.equal(q.phase,"restore_wait");
    q.events.onLoginFailed(-2); q.events.onLoginDisConnected(); q.events.onLoginConnected(); q.refresh();
    q.advance(35000); await new Promise(setImmediate);
    assert.equal(q.restored.length,1); assert.equal(q.requests,0);
    if (end==="manual") { q.refresh(undefined,true); assert.equal(q.decision,"manual_qr"); assert.equal(q.requests,1); }
    else if (end==="success") {
      q.events.onQRCodeLoginSucceed({uin:"12345",uid:"known"});
      assert.equal((await q.identity).uid,"known"); q.advance(90000); assert.equal(q.requests,0);
    } else {
      q.advance(55000); assert.equal(q.decision,"phone_confirmation_timeout"); assert.equal(q.requests,1);
    }
  }
});

test("the pinned device-verification phone prompt keeps the original request until a decision", async () => {
  for (const end of ["success", "manual", "timeout"]) {
    const q = fixture("resume", "12345", [{uin:"12345", uid:"known", isQuickLogin:true, isAutoLogin:true}]);
    q.quickReply = async () => ({result:4, loginErrorInfo:{errMsg:"登录需要手Q验证。", jumpUrl:"fixture-only"}});
    await q.connectReady();
    const receipt = q.diagnostics().firstReply;
    assert.equal(receipt.outcome, "phone_confirmation");
    assert.equal(receipt.native.challenge, "device_verification");
    assert.doesNotMatch(JSON.stringify(receipt), /fixture-only/);
    assert.equal(q.decision, "phone_confirmation");
    assert.equal(q.phase, "restore_wait");
    q.events.onLoginFailed(-2);
    q.events.onLoginDisConnected();
    q.events.onLoginConnected();
    q.refresh();
    q.events.onQRCodeGetPicture({qrcodeUrl:"unsolicited"});
    q.events.onQRCodeLoginSucceed({uin:"67890", uid:"different"});
    q.advance(89999);
    await new Promise(setImmediate);
    assert.equal(q.restored.length, 1);
    assert.equal(q.requests, 0);
    assert.equal(q.online, false);
    assert.equal(q.code, "");
    assert.equal(q.diagnostics().lastLoginEvent, null);
    if (end === "success") {
      q.events.onQRCodeLoginSucceed({uin:"12345", uid:"known"});
      assert.equal((await q.identity).uin, "12345");
      q.advance(90000);
      assert.equal(q.requests, 0);
    } else if (end === "manual") {
      q.refresh(undefined, true);
      assert.equal(q.decision, "manual_qr");
      assert.equal(q.requests, 1);
      q.events.onQRCodeGetPicture({qrcodeUrl:"manual"});
      q.events.onQRCodeSessionUserScaned();
      q.events.onQRCodeLoginSucceed({uin:"67890", uid:"different"});
      assert.equal((await q.identity).uin, "67890");
    } else {
      q.advance(1);
      assert.equal(q.decision, "phone_confirmation_timeout");
      assert.equal(q.requests, 1);
      assert.equal(q.online, false);
    }
  }
});

test("alternate instructions and other native challenges retain the original verification path", async () => {
  const text = "登录需要手Q验证。";
  const device = {errMsg:text, jumpUrl:"fixture-only"};
  for (const [code, info] of [
    [4, {...device, proofWaterUrl:"fixture-only"}],
    [4, {...device, tipsContent:"请扫码登录。"}],
    [4, {...device, tipsTitle:"请完成安全验证。"}],
    [4, {jumpUrl:"fixture-only"}],
    [4, {...device, errMsg:"登录需要手Q验证"}],
    [140022008, device],
    [140022010, device],
    [140022011, device],
  ]) {
    const q = fixture("resume", "12345", [{uin:"12345", uid:"known", isQuickLogin:true}]);
    q.quickReply = async () => ({result:code, loginErrorInfo:info});
    await q.connectReady();
    assert.equal(q.decision, "verification_required");
    assert.equal(q.requests, 1);
    assert.equal(q.online, false);
  }
});

test("unknown Chinese, identifiers and URLs are withheld while named SDK challenges retain only their category", async () => {
  for (const [info,decision] of [
    [{errMsg:"账号12345，链接 https://invalid/secret",tipsTitle:"私人号码",step:"404 secret",errType:12345,secondaryCode:1234567},"phone_confirmation"],
    [{errMsg:"请使用扫码或账密进行登录。"},"scan_required"],
    [{errMsg:"账号12345",newDevicePullQrCodeSig:new Uint8Array([31,33])},"verification_required"],
  ]) {
    const q=fixture("resume","12345",[{uin:"12345",uid:"known",isQuickLogin:true}]);
    q.quickReply=async()=>({result:4,loginErrorInfo:info});
    await q.connectReady(); assert.equal(q.decision,decision);
    const native=q.diagnostics().lastReply.native;
    if (decision==="phone_confirmation") {
      assert.equal(native.message,null); assert.equal(native.title,null);
      assert.equal(native.step,null); assert.equal(native.type,null); assert.equal(native.secondaryCode,null);
    }
    assert.doesNotMatch(JSON.stringify(native),/12345|invalid|secret|私人|31,33/);
  }
});

test("a newly connected eligible account rechecks one early code 3 once, retaining both native receipts", async () => {
  for (const retrySucceeds of [false,true]) {
    const q=fixture("resume","12345",[{uin:"12345",uid:"saved",isQuickLogin:true,isAutoLogin:true}]);
    const expired={result:3,loginErrorInfo:{errMsg:"登录态已失效"}};
    q.quickReply=async()=>expired;
    await q.connectReady();
    assert.equal(q.requests,0);
    assert.equal(q.diagnostics().firstReply.code,3);
    assert.equal(q.diagnostics().firstReply.readyForMs,500);
    q.refresh(""); q.advance(4999); await new Promise(setImmediate);
    assert.equal(q.restored.length,1);
    q.quickReply=async()=>retrySucceeds ? {result:0} : expired;
    q.advance(1); await new Promise(setImmediate); q.advance(30000);
    assert.equal(q.restored.length,2);
    assert.equal(q.diagnostics().lastReply.attempt,2);
    assert.equal(q.diagnostics().lastReply.code,retrySucceeds ? 0 : 3);
    assert.equal(q.diagnostics().firstReply.code,3);
    assert.equal(q.online,retrySucceeds);
    if (!retrySucceeds) assert.equal(q.decision,"session_expired");
  }
});

test("no early code 3 grace is applied when the first response arrives late or the account is not marked auto-login", async () => {
  for (const auto of [true,false]) {
    const q=fixture("resume","12345",[{uin:"12345",uid:"saved",isQuickLogin:true,isAutoLogin:auto}]);
    let finish;
    q.quickReply=()=>new Promise(resolve=>{finish=resolve;});
    await q.connectReady(); if (auto) q.advance(11000);
    finish({result:3,loginErrorInfo:{errMsg:"登录态已失效"}}); await new Promise(setImmediate);
    assert.equal(q.requests,1); assert.equal(q.decision,"session_expired");
    assert.equal(q.restored.length,1);
  }
});

test("an explicit expired authorization yields a QR and retains a sanitized native receipt after login", async () => {
  const q = fixture("resume", "12345", [{uin:"12345", uid:"private", isQuickLogin:true, isAutoLogin:false, ticket:"secret"}]);
  q.quickReply = async () => ({result:-1, loginErrorInfo:{errMsg:"登录态已失效，请重新扫码 secret", errCode:7}});
  await q.connectReady();
  assert.equal(q.decision,"session_expired");
  assert.equal(q.requests,1);
  const before = q.diagnostics();
  assert.deepEqual(before.lastReply, {attempt:1, outcome:"session_expired", code:-1, errorCode:7,
    native:{message:null,title:null,mappedMessage:null,messagePresent:true,titlePresent:false,challenge:"scan",step:null,type:null,secondaryCode:null},
    connectedAtStart:true, connectedAtReturn:true, msf:0, sinceStartMs:500, readyForMs:500, connectedForMs:500, elapsedMs:0});
  assert.deepEqual(before.matchingRecord, {present:true, quick:true, auto:false});
  assert.deepEqual(Array.from(q.quickList), ["12345"]);
  assert.equal("ticket" in q.accountList[0], false);
  q.events.onQRCodeLoginSucceed({uin:"12345",uid:"private"});
  await q.identity;
  assert.deepEqual(q.diagnostics().lastReply, before.lastReply);
  assert.equal(q.diagnostics().lastLoginEvent, "native_login_success");
  assert.doesNotMatch(JSON.stringify(q.diagnostics()), /12345|private|secret|errMsg/);
});

test("native auto-login preference precedes connection and QR and never grants an identity", async () => {
  for (const settingFailed of [false, true]) {
    const q = fixture("qr", "", [], false, settingFailed);
    assert.deepEqual(q.startupOrder, [["autoLogin",true], ["listener"], ["connect"]]);
    assert.equal(q.diagnostics().autoLoginPreference,settingFailed ? "unavailable" : "submitted");
    q.events.onLoginConnected(); q.events.onQRCodeGetPicture({qrcodeUrl:"shown"});
    assert.equal(q.requests,1); assert.equal(q.online,false);
    q.listReply = async () => ({result:0, LocalLoginInfoList:[
      {uin:"45678",uid:"new",isQuickLogin:true,isAutoLogin:!settingFailed}]});
    q.events.onQRCodeLoginSucceed({uin:"45678",uid:"new"});
    await new Promise(setImmediate);
    assert.equal(q.online,true);
    assert.deepEqual(q.diagnostics().matchingRecord, {present:true,quick:true,auto:!settingFailed});
  }
});

test("switching accounts by QR discards a delayed pre-scan list and rechecks after QQ commits", async () => {
  const q = fixture("resume","12345",[{uin:"12345",isQuickLogin:true}]);
  let stale;
  q.listReply = () => q.lists === 1 ? {result:0,LocalLoginInfoList:[{uin:"12345",isQuickLogin:true}]} : new Promise(resolve => { stale=resolve; });
  q.quickReply = async () => ({result:3,loginErrorInfo:{errMsg:"登录态已失效"}});
  await q.connectReady();
  q.listReply = async () => ({result:0,LocalLoginInfoList:[]});
  q.events.onQRCodeLoginSucceed({uid:"new",uin:"45678"});
  await new Promise(setImmediate);
  stale({result:0,LocalLoginInfoList:[{uin:"12345",isQuickLogin:true,isAutoLogin:true}]});
  await new Promise(setImmediate);
  assert.equal(q.diagnostics().matchingRecord.present,false);
  assert.deepEqual(Array.from(q.quickList),[]);
  q.listReply = async () => ({result:0,LocalLoginInfoList:[{uin:"45678",isQuickLogin:true,isAutoLogin:true}]});
  q.advance(3000); await new Promise(setImmediate);
  assert.deepEqual(Array.from(q.quickList),["45678"]);
  assert.deepEqual(q.diagnostics().matchingRecord,{present:true,quick:true,auto:true});
  assert.deepEqual(q.restored,["12345"]);
});

test("the online account setting is read after core initialization and only an explicit off switch is changed", async () => {
  assert.ok(moduleText.includes('void pe.ensureOnlineAutoLogin?.(this.context.session, this.core.selfInfo)'));
  for (const originallyEnabled of [false,true]) {
    let enabled=originallyEnabled;
    const calls=[];
    const q=fixture("qr");
    const service={
      getAutoLoginSwitch:async () => { calls.push("read"); return {result:0,autoLoginSwitch:enabled}; },
      setAutoLoginSwitch:async value => { calls.push(value); enabled=value; return {result:0}; },
    };
    const self={uin:"12345",online:true};
    await q.ensureOnlineAutoLogin(service,self);
    q.events.onQRCodeLoginSucceed({uid:"one",uin:"12345"});
    await q.ensureOnlineAutoLogin(service,{uin:"54321",online:true});
    await q.ensureOnlineAutoLogin(service,self);
    await q.ensureOnlineAutoLogin(service,self);
    assert.deepEqual(calls,originallyEnabled ? ["read"] : ["read",true,"read"]);
    const setting=q.diagnostics().onlineSetting;
    assert.equal(setting.state,originallyEnabled ? "already_enabled" : "enabled");
    assert.equal(setting.before.enabled,originallyEnabled);
    if (!originallyEnabled) assert.equal(setting.after.enabled,true);
  }
});

test("an unknown or failed setting response never authorizes a write and hides raw account data", async () => {
  for (const reply of [{result:7,autoLoginSwitch:false},{result:0,data:"private",unknownId:"12345"},{result:0,value:2},
    {result:0,state:"private"},{result:0,state:"9"},{result:4,state:"0"},{result:"0",state:"1"}]) {
    const q=fixture("qr");
    q.events.onQRCodeLoginSucceed({uid:"one",uin:"12345"});
    let writes=0;
    await q.ensureOnlineAutoLogin({getAutoLoginSwitch:async()=>reply,setAutoLoginSwitch:()=>{writes++;}},
      {uin:"12345",online:true});
    assert.equal(writes,0); assert.equal(q.diagnostics().onlineSetting.state,"read_unconfirmed");
    assert.doesNotMatch(JSON.stringify(q.diagnostics().onlineSetting),/private|unknownId|12345/);
  }
});

test("native switch string is sanitized independently from result and error message", async () => {
  const q=fixture("qr"); q.events.onQRCodeLoginSucceed({uid:"one",uin:"12345"});
  let changed=false;
  const service={getAutoLoginSwitch:async()=>({result:0,errMsg:"private data",state:changed ? "true" : "false"}),
    setAutoLoginSwitch:async()=>{changed=true;return {result:0,errMsg:"unpublished"};}};
  await q.ensureOnlineAutoLogin(service,{uin:"12345",online:true});
  const status=q.diagnostics().onlineSetting;
  assert.equal(status.state,"enabled"); assert.equal(status.before.values.state,"false");
  assert.equal(status.after.enabled,true); assert.doesNotMatch(JSON.stringify(status),/private data|unpublished/);
});

test("the physical QQ settings reply uses boolean state; read true once, or enable false and verify it", async () => {
  for (const initiallyEnabled of [true,false]) {
    const q=fixture("qr"); q.events.onQRCodeLoginSucceed({uid:"one",uin:"12345"});
    let enabled=initiallyEnabled;
    const calls=[];
    const service={getAutoLoginSwitch:async()=>{calls.push("read");return {result:0,state:enabled};},
      setAutoLoginSwitch:async value=>{calls.push(value);enabled=value;return {result:0};}};
    await q.ensureOnlineAutoLogin(service,{uin:"12345",online:true});
    assert.deepEqual(calls,initiallyEnabled ? ["read"] : ["read",true,"read"]);
    const setting=q.diagnostics().onlineSetting;
    assert.equal(setting.state,initiallyEnabled ? "already_enabled" : "enabled");
    assert.equal(setting.before.fields.state,"boolean"); assert.equal(setting.before.enabled,initiallyEnabled);
    if (!initiallyEnabled) assert.equal(setting.after.enabled,true);
  }
});

test("a successful QQ binary switch enum requests the authorized preference once without guessing its meaning", async () => {
  const q=fixture("qr"); q.events.onQRCodeLoginSucceed({uid:"one",uin:"12345"});
  const calls=[];
  const service={getAutoLoginSwitch:async()=>{calls.push("read");return {result:0,errMsg:"",state:calls.length===1 ? "0" : "1"};},
    setAutoLoginSwitch:async enabled=>{calls.push(enabled);return {result:0,errMsg:""};}};
  await q.ensureOnlineAutoLogin(service,{uin:"12345",online:true});
  await q.ensureOnlineAutoLogin(service,{uin:"12345",online:true});
  assert.deepEqual(calls,["read",true,"read"]);
  const status=q.diagnostics().onlineSetting;
  assert.equal(status.state,"write_unconfirmed");
  assert.equal(status.before.enabled,null); assert.equal(status.after.enabled,null);
  assert.equal(status.before.values.state,"0"); assert.equal(status.after.values.state,"1");
});

test("a logout during an online switch read cancels the write and readback detects an ineffective setter", async () => {
  const self={uin:"12345",online:true};
  for (const logout of [false,true]) {
    const q=fixture("qr"); q.events.onQRCodeLoginSucceed({uid:"one",uin:"12345"});
    let finish,writes=0,reads=0;
    const service={getAutoLoginSwitch:()=>++reads===1 ? new Promise(resolve=>{finish=resolve;}) : false,
      setAutoLoginSwitch:()=>{ writes++; return {result:0}; }};
    const task=q.ensureOnlineAutoLogin(service,self);
    if (logout) q.events.onLogoutSucceed();
    finish(false); await task;
    assert.equal(writes,logout ? 0 : 1);
    assert.equal(q.diagnostics().onlineSetting.state,logout ? "session_changed" : "write_unconfirmed");
  }
});

test("pending native response, failed callback, exception and generic rejection have distinct evidence", async () => {
  const q = fixture("resume","12345",[{uin:"12345",uid:"known",isQuickLogin:true}]);
  let finish;
  q.quickReply = () => new Promise(resolve => { finish = resolve; });
  await q.connectReady(); q.advance(8000);
  assert.equal(q.diagnostics().pendingTimedOut,true);
  assert.equal(q.diagnostics().lastReply,null);
  q.events.onLoginFailed(-2);
  assert.deepEqual(q.diagnostics().lastFailure, {attempt:1,connected:true,code:-2});
  finish({result:"-1",loginErrorInfo:{errMsg:"connection unavailable",errCode:"not a code"}});
  await new Promise(setImmediate);
  assert.equal(q.diagnostics().pendingMs,null);
  assert.equal(q.diagnostics().lastReply.elapsedMs,8000);
  assert.equal(q.diagnostics().lastReply.outcome,"rejected");
  assert.equal(q.diagnostics().lastReply.errorCode,null);
  q.quickReply = () => { throw Error("private diagnostic"); };
  q.refresh(""); await new Promise(setImmediate);
  assert.equal(q.decision,"restore_pending");
  assert.equal(q.diagnostics().lastReply.outcome,"exception");
  assert.equal(q.diagnostics().lastReply.connectedAtStart,true);
  assert.equal(q.diagnostics().attempts,2);
  assert.equal(q.requests,0);
});

test("an early native QR is shown when no account can resume, unless it expired", async () => {
  for (const expired of [false, true]) {
    const q = fixture("resume", "");
    q.events.onQRCodeGetPicture({ qrcodeUrl: "first" });
    assert.equal(q.code, "");
    if (expired) q.events.onQRCodeSessionFailed(1, 3);
    await q.connectReady();
    q.advance(1000); await new Promise(setImmediate);
    assert.equal(q.code, expired ? "" : "first");
    assert.equal(q.requests, expired ? 1 : 0);
    assert.equal(q.decision, "no_saved_account");
  }
});

test("stale history cannot replace an account already confirmed by QQ", async () => {
  const q = fixture("resume", "");
  let finish;
  q.listReply = () => new Promise(resolve => { finish = resolve; });
  q.events.onLoginConnected(); q.advance(1500);
  q.events.onQRCodeLoginSucceed({ uin: "54321", uid: "verified" });
  finish({ result: 0, LocalLoginInfoList: [{uin: "12345", uid:"grant", isQuickLogin:true}] });
  await new Promise(setImmediate);
  assert.deepEqual(q.restored, []); assert.equal(q.requests, 0);
  assert.equal((await q.identity).uin, "54321");
});

test("two transient rejections of a still eligible saved account do not force QR", async () => {
  const q = fixture("resume","12345", [{uin:"12345", uid:"saved", isQuickLogin:true}]);
  q.restoreResult = "-1"; await q.connectReady();
  q.refresh(""); await new Promise(setImmediate);
  assert.deepEqual(q.restored, ["12345","12345"]); assert.equal(q.requests, 0); assert.equal(q.decision, "restore_pending");
  q.restoreResult = "0"; q.advance(2000);
  assert.equal((await q.identity).uin, "12345"); assert.equal(q.decision, "");
});

test("only confirmed absence or an explicit quick-login restriction can make a saved account unavailable", async () => {
  for (const records of [[], [{ uin: "12345", isQuickLogin: false }]]) {
    const q = fixture("resume", "12345", records);
    q.restoreResult = "-1"; await q.connectReady();
    assert.equal(q.requests, 0); q.advance(1000); await new Promise(setImmediate);
    assert.equal(q.decision, "saved_account_unavailable"); assert.equal(q.requests, 1); assert.equal(q.online, false);
  }
});

test("an unknown or temporarily unreadable history cannot authorize QR fallback", async () => {
  for (const account of ["", "12345"]) {
    const q = fixture("resume", account);
    q.restoreResult = "-1"; q.listReply = async () => ({result:-1, LocalLoginInfoList:[]});
    await q.connectReady(); q.advance(1000); await new Promise(setImmediate);
    q.listReply = async () => ({}); q.refresh(""); await new Promise(setImmediate);
    q.listReply = async () => ({LocalLoginInfoList:[]}); q.refresh(""); await new Promise(setImmediate);
    q.listReply = async () => { throw new Error("not ready"); }; q.refresh(""); await new Promise(setImmediate);
    assert.equal(q.requests, 0); assert.equal(q.decision, "restore_pending");
    q.listReply = async () => ({result:0, LocalLoginInfoList:[{uin:"12345", uid:"saved", isQuickLogin:true}]});
    q.restoreResult="0"; q.refresh(""); await new Promise(setImmediate);
    assert.equal((await q.identity).uid, "saved"); assert.equal(q.requests, 0);
  }
});

test("a legacy list without a result may identify a candidate but still requires confirmed quick login", async () => {
  const q = fixture("resume", "");
  q.listReply = async () => ({LocalLoginInfoList:[{uin:"12345",uid:"legacy",isQuickLogin:true}]});
  q.restoreResult="-1"; await q.connectReady();
  assert.equal(q.online,false); assert.deepEqual(q.restored,["12345"]); assert.equal(q.requests,0);
  q.restoreResult="0"; q.advance(1000);
  assert.equal((await q.identity).uid,"legacy"); assert.equal(q.requests,0);
});

test("among several eligible accounts only the unique native auto-login preference is selected", async () => {
  for (const preference of [true, false]) {
    const q = fixture("resume","",[
      {uin:"12345",uid:"one",isQuickLogin:true, isAutoLogin:false},
      {uin:"34215",uid:"two",isQuickLogin:true, isAutoLogin:preference},
    ]);
    await q.connectReady();
    if (preference) {
      assert.equal((await q.identity).uin, "34215"); assert.equal(q.requests, 0);
    } else {
      q.advance(1000); await new Promise(setImmediate);
      assert.deepEqual(q.restored, []); assert.equal(q.requests, 1); assert.equal(q.decision, "multiple_accounts");
    }
  }
});

test("manual QR starts immediately without querying saved identities and exposes its decision on the login route", () => {
  const q = fixture("qr","12345", [{uin:"12345",uid:"saved",isQuickLogin:true}]);
  q.advance(200); assert.equal(q.requests, 1); assert.equal(q.lists, 0); assert.equal(q.decision, "manual_qr");
  assert.ok(moduleText.includes('restoreDiagnostics: pe.getRestoreDiagnostics?.() ?? null,\n    qrLoginAccepted:'));
});

test("manual scan cancels a pending restore and ordinary refresh cannot override it", async () => {
  for (const knownAccount of ["", "12345"]) {
    const q = fixture("resume", knownAccount, [{uin:"12345",isQuickLogin:true}]);
    let finish;
    if (knownAccount) q.quickReply = () => new Promise(resolve => {finish = resolve;});
    else q.listReply = () => new Promise(resolve => {finish = resolve;});
    await q.connectReady();
    q.refresh(""); assert.equal(q.requests, 0);
    q.refresh("", true); q.refresh("", true);
    assert.equal(q.requests, 1); assert.equal(q.decision, "manual_qr");
    q.events.onQRCodeGetPicture({qrcodeUrl:"new"});
    if (knownAccount) finish({result:"-1"});
    else finish({result:0,LocalLoginInfoList:[{uin:"12345",uid:"local",isQuickLogin:true}]});
    await new Promise(setImmediate);
    assert.equal(q.code,"new"); assert.equal(q.decision,"manual_qr"); assert.equal(q.online,false);
  }
  assert.ok(moduleText.includes("await pe.refreshQRCode(t.body?.previous, t.body?.manualScan === true)"));
  assert.ok(moduleText.includes("return Ke.onRefreshQRCode(expected, manualScan);"));
});

test("manual scan cannot undo confirmed authorization and a concurrent genuine success still completes", async () => {
  for (const acceptedBeforeClick of [true, false]) {
    const q = fixture("resume","12345",[{uin:"12345",uid:"verified"}]);
    let finish;
    if (acceptedBeforeClick) q.listReply=() => q.lists===1 ? {result:0,LocalLoginInfoList:[{uin:"12345",isQuickLogin:true}]} : new Promise(resolve => {finish=resolve;});
    else q.quickReply=() => new Promise(resolve => {finish=resolve;});
    await q.connectReady();
    assert.equal(q.decision, acceptedBeforeClick ? "authorization_accepted" : "restore_pending");
    q.refresh("", true);
    assert.equal(q.requests, acceptedBeforeClick ? 0 : 1);
    finish(acceptedBeforeClick ? {result:0,LocalLoginInfoList:[{uin:"12345",uid:"verified"}]} : {result:"0"});
    assert.equal((await q.identity).uid, "verified"); assert.equal(q.decision,"");
    q.refresh("", true); assert.equal(q.online,true);
  }
});
