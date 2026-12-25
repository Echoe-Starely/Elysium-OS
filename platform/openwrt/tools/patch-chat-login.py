"""Adapt the pinned NapCat login listener to the OpenWrt Chat service at installation."""
import hashlib
import os
from pathlib import Path
import stat
import sys
import tempfile


ORIGINAL_SHA256 = "7c66d0239d7effe73ab6e4920eddef732a8066fb47cd19539541c72055c5f0aa"
R1206_SHA256 = "2fdfe52658c9bc95cc7c82dd4ed6ba448e4b0f1e86b95eef2c5a61ef91a65c74"
R1207_SHA256 = "53f7137f43c9d53f3c6621ae9b08b66d366f456c3be8a474e72eb6fa6cba0673"
R1209_SHA256 = "f59a6f338c820e028d24a51be9bd143eed145fbdfcdbba62bcefd31de0174ec0"
R1212_SHA256 = "0bc94e7b5f90b836755603c61a8c160127b20e172f9edf1517ce10dbc54dcf53"
R1214_SHA256 = "ec23bb71289a55d67fc78c7c62f949584d2cdcdcc7543252c6145d00bc7cd3df"
V5_SHA256 = "1ce804f103b37e0c60c54f3860e8b4fe2d5a1e9447474e0aab9e244565d3abc8"
V6_SHA256 = "38747cf4671b63d07f153ec9f21b1d7c2c49339dee9785cae981b11275f91612"
PATCHED_SHA256 = "05dd412f41644acca4556fda41b07335b560ee2eaebfce7ad47850f5176164de"

# All QQ operations below use the same native login service as the shipped shell.
# Keep the existing event wrapper, online result and web management API contract.
LOGIN = r'''async function e2e(qq, log, paths, savedAccount) {
  const listener = new use();
  let online = false, attemptStarted = false, connectionEvent = false, generation = 0, lastConnect = -Infinity;
  let connectionRevision = 0;
  let connectedAt = null, msfReadyAt = null, lastMsf = null, expiryRetryAt = null;
  const launchedAt = performance.now();
  let timer, replacedCode = "", lastCode = "", account = savedAccount || process.env.NAPCAT_QUICK_ACCOUNT;
  let resume = process.env.ELYSIUM_CHAT_LOGIN_MODE !== "qr";
  let negativeHistory = "", historyRequest, historySequence = 0, manualFromGeneration = -1;
  pe.restoreDecision = resume ? "restore_pending" : "manual_qr";
  const recoverStalledQr = process.env.ELYSIUM_CHAT_RESTART_ON_QR_STALL === "1";
  let qrTimeouts = 0, restartRequested = false;
  let earlyCode;
  let authorizedAccount = "", quickRequest;
  let attempts = 0, connectedEvents = 0, firstReply = null, lastReply = null, lastFailure = null, matchingRecord = null;
  let lastLoginEvent = null, autoLoginPreference = "not_requested";
  let onlineSetting = null, settingGeneration = -1;
  const numericCode = value => (typeof value === "number" || typeof value === "string") &&
    /^-?\d{1,9}$/.test(String(value)) ? Number(value) : null;
  const phoneVerificationText = "登录需要手Q验证。";
  // Accept an entire short UI sentence only if every word is login vocabulary.
  // A URL, account number, arbitrary name or other text invalidates the whole sentence.
  const loginWords = /登录态|登录状态|登录凭证|登录票据|登录保护|自动登录|快速登录|重新登录|登录|服务器|服务端|服务|网络|连接|超时|失败|异常|错误|繁忙|繁忙中|操作|过于|太过|频繁|频率|过高|稍后|再次|重试|再试|当前|上次|本次|您的|你的|账号|帐号|账户|密码|账密|安全|身份|环境|发生|变化|版本|过低|更新|升级|客户端|电脑|设备|限制|其他|其它|另一台|已被|下线|退出|手机端|手机|打开|前往|完成|确认|授权|重新|使用|进行|扫码|扫描|二维码|验证码|验证|不能|不可|无法|需要|要求|已经|过期|失效|失敗|无效|成功|未能|未完成|被|先|在|上|并|用|或|后|再|已|未|请|的|QQ|[，。；、！：,.! ]/gu;
  function safeLoginText(value) {
    if (typeof value !== "string" || !value.trim() || value.length > 96) return null;
    const text = value.trim();
    return /登录|扫码|验证|网络|服务器|手机|安全|频繁|设备|账号|帐号|版本/u.test(text) &&
      text.replace(loginWords, "") === "" ? text : null;
  }
  function nativeDetail(reply) {
    const info = reply?.loginErrorInfo || {};
    const messages = [info.errMsg, info.tipsContent, reply?.errMsg];
    const titles = [info.tipsTitle, info.errorTitle, reply?.errorTitle, info.jumpWord];
    const message = messages.includes(phoneVerificationText) ? phoneVerificationText : messages.map(safeLoginText).find(Boolean) || null;
    const title = titles.map(safeLoginText).find(Boolean) || null;
    const text = [...messages,...titles].filter(value => typeof value === "string")
      .map(value => value.slice(0,256)).join(" ");
    const code = numericCode(reply?.result);
    let challenge = null;
    if (code === 140022008 || info.proofWaterUrl) challenge = "captcha";
    else if (code === 140022010 || code === 140022011 || info.jumpUrl ||
        info.newDevicePullQrCodeSig?.length || info.unusualDeviceQrSig?.length) challenge = "device_verification";
    else if (/需要验证码|需要.{0,4}验证身份|需要.{0,4}(?:安全|身份)验证|请.{0,6}完成(?:安全|身份)验证/u.test(text)) challenge = "verification";
    else if (/请.{0,12}(?:手机\s*(?:QQ)?|手机端).{0,7}(?:确认|授权)(?:本次)?登录|等待.{0,4}手机.{0,4}确认|请在手机\s*(?:QQ\s*)?上确认/u.test(text) &&
        !/扫码|二维码/u.test(text)) challenge = "phone_confirmation";
    else if (/请.{0,10}(?:重新扫码|扫码.{0,4}登录|使用扫码)|需要扫码/u.test(text)) challenge = "scan";
    // The pinned Linux QQ native login result table maps 4 to "登录需要手Q验证。".
    // It does not say a push was sent. Keep official QR available if the phone has no prompt.
    else if (code === 4 || text.includes("登录需要手Q验证")) challenge = "phone_confirmation";
    const small = (value, limit = 255) => {
      const number = numericCode(value);
      return number !== null && number >= -1 && number <= limit ? number : null;
    };
    return {message,title,mappedMessage:code === 4 ? phoneVerificationText : null,
      messagePresent:messages.some(value => typeof value === "string" && value.length > 0),
      titlePresent:titles.some(value => typeof value === "string" && value.length > 0), challenge,
      step:small(info.step ?? reply?.step), type:small(info.errType ?? reply?.errType),
      secondaryCode:small(info.secondaryCode ?? reply?.secondaryCode,99999)};
  }
  function classify(reply) {
    const info = reply?.loginErrorInfo;
    const code = numericCode(reply?.result);
    const {challenge, message: nativeMessage, titlePresent} = nativeDetail(reply);
    // This QQ build can attach device verification to the phone prompt. Keep
    // its request alive only when that is the entire instruction QQ returned.
    if (code === 4 && challenge === "device_verification" && nativeMessage === phoneVerificationText &&
        !titlePresent && [info?.errMsg, info?.tipsContent, reply?.errMsg].every(
          value => value == null || value === "" || value === phoneVerificationText)) return "phone_confirmation";
    if (["captcha","device_verification","verification"].includes(challenge)) return "verification_required";
    const message = typeof info?.errMsg === "string" ? info.errMsg : "";
    if (/(?:登录态|登录状态|登录凭证|登录票据)\s*(?:已(?:经)?|已然)?(?:失效|过期)/u.test(message))
      return "session_expired";
    if (challenge === "phone_confirmation") return challenge;
    if (challenge === "scan") return "scan_required";
    return code === 0 && !message ? "accepted" : "rejected";
  }
  pe.getRestoreDiagnostics = () => {
    const pendingMs = quickRequest ? Math.max(0, Math.round(performance.now() - quickRequest.started)) : null;
    return { attempts, connected: connectionEvent, connectedEvents, pendingMs, autoLoginPreference, onlineSetting, lastMsf,
      pendingTimedOut: pendingMs !== null && pendingMs >= 8000, firstReply, lastReply, lastFailure, matchingRecord, lastLoginEvent };
  };
  function issueQuickLogin() {
    const attempt = ++attempts;
    const request = { started: performance.now(), connected: connectionEvent, revision: connectionRevision, msf: lastMsf,
      readySince: msfReadyAt, connectedSince: connectedAt };
    quickRequest = request;
    function settled(outcome, reply) {
      // Preserve the last completed native response across retries, fallback and QR login.
      const receipt = { attempt, outcome, code: numericCode(reply?.result), errorCode: numericCode(reply?.loginErrorInfo?.errCode),
        connectedAtStart: request.connected, connectedAtReturn: connectionEvent, msf: request.msf,
        sinceStartMs: Math.round(request.started - launchedAt), readyForMs: Math.round(request.started - request.readySince),
        connectedForMs: Math.round(request.started - request.connectedSince), elapsedMs: Math.max(0, Math.round(performance.now() - request.started)) };
      if (reply) receipt.native = nativeDetail(reply);
      if (attempt === 1) firstReply = receipt;
      if (!lastReply || attempt >= lastReply.attempt) lastReply = receipt;
      if (quickRequest === request) quickRequest = undefined;
    }
    try { request.promise = Promise.resolve(qq.quickLoginWithUin(account)); }
    catch (error) { request.promise = Promise.reject(error); }
    request.promise.then(reply => settled(classify(reply), reply), () => settled("exception"));
    return request;
  }
  function requestAutoLoginPreference() {
    // This is the native Linux QQ "automatically log in" checkbox, before scanning.
    // Its setter returns void. Only the authenticated account list can confirm persistence.
    try {
      qq.setAutoLogin(true);
      autoLoginPreference = "submitted";
    } catch {
      autoLoginPreference = "unavailable";
    }
  }
  function settingReply(reply, inspectData = true) {
    const type = reply === null ? "null" : typeof reply;
    const fields = {}, values = {};
    const keys = ["result","errCode","autoLoginSwitch","isAutoLogin","enable","enabled","isEnabled","autoLogin",
      "switch","switchValue","switchState","state","errMsg","value","data","status","isOpen","isOn","isAutoLoginEnabled"];
    if (type === "object") {
      for (const key of Object.keys(reply).slice(0,24)) {
        if (!keys.includes(key) && /^[A-Za-z][A-Za-z_]{0,31}$/.test(key) && /switch|state|enabled?|setting|status|result/i.test(key))
          fields[key] = typeof reply[key];  // unfamiliar static field name/type only
      }
    }
    for (const key of keys) {
      if (type !== "object" || !Object.hasOwn(reply, key)) continue;
      const value = reply[key];
      fields[key] = typeof value;
      if (typeof value === "boolean" || (Number.isInteger(value) && value >= -1 && value <= 10)) values[key] = value;
      else if (key === "state" && typeof value === "string" && /^(?:[0-9]|true|false|on|off)$/i.test(value))
        values.state = value.toLowerCase();
    }
    if (type === "number" && Number.isInteger(reply) && reply >= -1 && reply <= 10) values.value = reply;
    const code = numericCode(reply?.result);
    const valid = !Object.hasOwn(fields, "result") || code === 0;
    let enabled = null;
    if (type === "boolean") enabled = reply;
    // The authenticated settings service on Linux QQ 3.2.34 returns {result:0, state:boolean}.
    else if (code === 0 && typeof reply?.state === "boolean") enabled = reply.state;
    else if (valid) {
      if (values.state === "true" || values.state === "on") enabled = true;
      if (values.state === "false" || values.state === "off") enabled = false;
      const flags = ["autoLoginSwitch","isAutoLogin","isAutoLoginEnabled","autoLogin"].map(key=>reply?.[key])
        .filter(value=>typeof value === "boolean");
      if (flags.length && flags.every(value => value === flags[0])) enabled = flags[0];
    }
    const data = inspectData && fields.data === "object" && reply.data !== null ? settingReply(reply.data, false) : null;
    if (data && valid && enabled === null) enabled = data.enabled;
    return {type, fields, values, code, enabled, data};
  }
  pe.ensureOnlineAutoLogin = async (session, self) => {
    const epoch = generation;
    const current = () => online && generation === epoch && self?.online === true && account === String(self.uin);
    if (!current() || settingGeneration === epoch) return;
    settingGeneration = epoch;
    const status = {state:"reading", before:null, write:null, after:null};
    onlineSetting = status;
    try {
      const service = session.getSettingService();
      status.before = settingReply(await service.getAutoLoginSwitch());
      if (!current()) { status.state = "session_changed"; return; }
      if (status.before.enabled === true) { status.state = "already_enabled"; return; }
      // Accept the alternative string callback shape without assigning boolean meanings to digits.
      const enumReply = status.before.code === 0 && status.before.fields.result === "number" &&
        status.before.fields.state === "string" && ["0","1"].includes(status.before.values.state);
      if (status.before.enabled !== false && !enumReply) { status.state = "read_unconfirmed"; return; }
      status.state = "writing";
      status.write = settingReply(await service.setAutoLoginSwitch(true));
      if (!current()) { status.state = "session_changed"; return; }
      status.state = "verifying";
      status.after = settingReply(await service.getAutoLoginSwitch());
      if (!current()) { status.state = "session_changed"; return; }
      if (status.after.enabled === true) status.state = "enabled";
      else status.state = status.write.code !== null && status.write.code !== 0 ? "write_rejected" : "write_unconfirmed";
      await history(true);
    } catch {
      if (status.state === "reading") status.state = "read_failed";
      else if (status.state === "writing") status.state = "write_failed";
      else if (status.state === "verifying") status.state = "verify_failed";
    }
  };
  let recoveryTimer, recoveryDelay = 1000;
  let finish;
  const identity = new Promise(resolve => { finish = resolve; });
  const phase = () => pe.getQQLoginPhase();
  const active = () => online || phase() === "qrcode_scanned" || phase() === "initializing";

  function state(name, error = "") {
    pe.setQQLoginError(error);
    pe.setQQLoginPhase(name);
  }
  function cancelTimer() {
    clearTimeout(timer);
    timer = undefined;
  }
  function cancelRecovery() {
    clearTimeout(recoveryTimer);
    recoveryTimer = undefined;
  }
  function scheduleRecovery(callback) {
    if (recoveryTimer !== undefined) return;
    recoveryTimer = setTimeout(() => {
      recoveryTimer = undefined;
      callback();
    }, recoveryDelay);
    recoveryDelay = Math.min(30000, recoveryDelay * 2);
  }
  function deferRecovery() {
    if (!resume || online) return;
    cancelTimer();
    pe.restoreDecision = authorizedAccount ? "authorization_accepted" : "restore_pending";
    state("restore_wait");
    scheduleRecovery(() => {
      if (phase() !== "restore_wait" || active()) return;
      if (connectionEvent || authorizedAccount) startAttempt(true);
      else { attemptStarted = false; connect(); }
    });
  }
  function waitForCode(name, error) {
    state(name, error);
    scheduleRecovery(() => {
      if (phase() !== name || active() || lastCode) return;
      attemptStarted = false;
      connect();
    });
  }
  function clearCode() {
    replacedCode = lastCode || replacedCode;
    lastCode = "";
    pe.setQQLoginQrcodeURL("");
  }
  function resetQrTimeouts() {
    qrTimeouts = 0;
    restartRequested = false;
  }
  function requestCode(explicit = false, expected) {
    if (active() || restartRequested || phase() === "restoring") return "";
    if (phase() === "restore_wait") {
      if (pe.restoreDecision === "phone_confirmation") return "";
      if (explicit) {
        cancelRecovery();
        if (connectionEvent || authorizedAccount) startAttempt(true);
        else { attemptStarted = false; connect(); }
      }
      return "";
    }
    if (!attemptStarted) {
      if (explicit) connect();
      return "";
    }
    if (phase() === "generating_qrcode") return "";
    if (lastCode && (!explicit || (typeof expected === "string" && expected !== lastCode))) return lastCode;
    clearCode();
    cancelTimer();
    cancelRecovery();
    state("generating_qrcode");
    const epoch = generation;
    const delays = [150, 350, 700];
    function issue(attempt) {
      if (epoch !== generation || phase() !== "generating_qrcode") return;
      let accepted = false;
      try { accepted = qq.getQRCodePicture(); } catch {}
      if (epoch !== generation || phase() !== "generating_qrcode") return;
      if (!accepted) resetQrTimeouts();
      if (accepted) {
        timer = setTimeout(() => {
          if (recoverStalledQr && ++qrTimeouts >= 2) {
            restartRequested = true;
            state("qr_failed", "QQ_NATIVE_QR_RESTART_REQUIRED");
          } else {
            waitForCode("qr_failed", "QQ_NATIVE_QR_TIMEOUT");
          }
        }, 3000);
      } else if (attempt < delays.length) {
        timer = setTimeout(() => issue(attempt + 1), delays[attempt]);
      } else if (connectionEvent) {
        waitForCode("qr_failed", "QQ_NATIVE_QR_REJECTED");
      } else {
        attemptStarted = false;
        waitForCode("connection_wait", "QQ_LOGIN_NETWORK_WAIT");
      }
    }
    issue(0);
    return lastCode;
  }
  function fallback(epoch, reason) {
    if (epoch !== generation || active()) return;
    cancelTimer();
    cancelRecovery();
    resume = false;
    pe.restoreDecision = reason;
    state("waiting_qrcode");
    const pending = earlyCode;
    earlyCode = undefined;
    if (pending && performance.now() - pending.received < 3000) {
      listener.onQRCodeGetPicture(pending);
    } else requestCode();
  }
  async function history(fresh = false) {
    if (fresh || !historyRequest || performance.now() - historyRequest.started >= 60000) {
      const request = { sequence: ++historySequence, started: performance.now(), promise: Promise.resolve(qq.getLoginList()) };
      historyRequest = request;
      const clear = () => { if (historyRequest === request) historyRequest = undefined; };
      request.promise.then(clear, clear);
    }
    const request = historyRequest;
    const list = await request.promise;
    if (!Array.isArray(list?.LocalLoginInfoList)) return;
    const confirmed = String(list.result) === "0";
    if (list.result !== undefined && !confirmed) return;
    const records = list.LocalLoginInfoList;
    if (confirmed && request.sequence === historySequence) {
      const eligible = records.filter(item => item?.isQuickLogin === true && /^[1-9][0-9]{0,19}$/.test(String(item.uin)));
      pe.setQQQuickLoginList(eligible.map(item => String(item.uin)));
      // Only publish account-picker fields. Native records may contain other private data.
      pe.setQQNewLoginList(eligible.map(({uin, uid, nickName, isQuickLogin, isAutoLogin}) =>
        ({uin, uid, nickName, isQuickLogin, isAutoLogin})));
      if (account) {
        const entry = records.find(item => String(item?.uin) === account);
        matchingRecord = { present: !!entry, quick: typeof entry?.isQuickLogin === "boolean" ? entry.isQuickLogin : null,
          auto: typeof entry?.isAutoLogin === "boolean" ? entry.isAutoLogin : null };
      }
    }
    return { records, confirmed };
  }
  function confirmUnavailable(epoch, reason) {
    if (negativeHistory === reason) return fallback(epoch, reason);
    negativeHistory = reason;
    deferRecovery();
  }
  function readyForQuickLogin() {
    try { lastMsf = numericCode(qq.getMsfStatus()); } catch { lastMsf = null; }
    if (!connectionEvent || lastMsf === null || lastMsf === 3) msfReadyAt = null;
    if (!connectionEvent) { deferRecovery(); return false; }
    const now = performance.now();
    if (msfReadyAt === null && lastMsf !== null && lastMsf !== 3) msfReadyAt = now;
    // The shipped shell waits one full 500 ms turn after MSF first leaves state 3.
    // QR-only login has its own quicker path and does not use this gate.
    const due = Math.max(msfReadyAt === null ? now + 500 : msfReadyAt + 500, expiryRetryAt || 0);
    if (now >= due) return true;
    cancelTimer(); cancelRecovery();
    state("restore_wait");
    timer = setTimeout(() => startAttempt(true), due - now);
    return false;
  }
  async function begin(epoch) {
    if (!resume) return fallback(epoch, pe.restoreDecision);
    resetQrTimeouts();
    state("restoring");
    const restoring = () => epoch === generation && !online && ["restoring", "restore_wait"].includes(phase());
    try {
      let record;
      if (!authorizedAccount && !readyForQuickLogin()) return;
      if (!authorizedAccount && !quickRequest) {
        timer = setTimeout(deferRecovery, 8000);
        const listed = await history();
        if (!restoring()) return;
        const records = listed?.records;
        if (!records || records.some(item => !/^[1-9][0-9]{0,19}$/.test(String(item?.uin)))) {
          negativeHistory = "";
          return deferRecovery();
        }
        if (account) {
          record = records.find(item => String(item.uin) === account);
          if (!record || record.isQuickLogin === false) {
            if (listed.confirmed) return confirmUnavailable(epoch, "saved_account_unavailable");
            negativeHistory = ""; return deferRecovery();
          }
        } else {
          if (records.some(item => typeof item.isQuickLogin !== "boolean")) { negativeHistory = ""; return deferRecovery(); }
          const candidates = records.filter(item => item.isQuickLogin === true);
          const preferred = candidates.filter(item => item.isAutoLogin === true);
          record = candidates.length === 1 ? candidates[0] : preferred.length === 1 ? preferred[0] : undefined;
          if (!record) {
            if (!listed.confirmed) { negativeHistory = ""; return deferRecovery(); }
            return confirmUnavailable(epoch, candidates.length ? "multiple_accounts" : "no_saved_account");
          }
          account = String(record.uin);
        }
        negativeHistory = "";
        if (!readyForQuickLogin()) return;
      }
      resume = true;
      earlyCode = undefined;
      cancelTimer();
      cancelRecovery();
      resetQrTimeouts();
      state("restoring");
      timer = setTimeout(deferRecovery, 8000);
      if (authorizedAccount !== account) {
        const request = quickRequest && performance.now() - quickRequest.started < 60000 ? quickRequest : issueQuickLogin();
        const { connected: beganConnected, revision, promise } = request;
        const reply = await promise;
        const outcome = classify(reply);
        const accepted = outcome === "accepted";
        if (!restoring()) {
          if (accepted && epoch === manualFromGeneration && !active()) {
            record = record?.uid ? record : (await history())?.records.find(item => String(item?.uin) === account);
            if (epoch === manualFromGeneration && !active() && record?.uid) confirm(record);
          }
          return;
        }
        if (!accepted) {
          if (outcome === "verification_required") return fallback(epoch, outcome);
          if (outcome === "phone_confirmation") {
            cancelTimer(); cancelRecovery();
            pe.restoreDecision = "phone_confirmation";
            state("restore_wait");
            timer = setTimeout(() => fallback(epoch, "phone_confirmation_timeout"), 90000);
            return;
          }
          if (revision !== connectionRevision || (!beganConnected && connectionEvent)) {
            if (connectionEvent) startAttempt(true);
            else deferRecovery();
            return;
          }
          if (["session_expired","scan_required"].includes(outcome)) {
            if (outcome === "session_expired" && numericCode(reply.result) === 3 && attempts === 1 &&
                performance.now() - launchedAt < 60000 && performance.now() - request.readySince < 10000 &&
                expiryRetryAt === null && record?.isQuickLogin === true && record.isAutoLogin === true) {
              expiryRetryAt = performance.now() + 5000;
              readyForQuickLogin();
              return;
            }
            void history().catch(() => {});
            return fallback(epoch, outcome);
          }
          // A connected login service can still return transient errors while
          // WAN is coming up. Only its own account history can confirm whether
          // it still advertises quick login for the previously used identity.
          if (beganConnected && connectionEvent) {
            const listed = await history();
            if (!restoring()) return;
            if (revision === connectionRevision && connectionEvent && listed?.confirmed) {
              const records = listed.records;
              const match = records.find(item => String(item?.uin) === account);
              if ((!match && records.every(item => /^[1-9][0-9]{0,19}$/.test(String(item?.uin)))) || match?.isQuickLogin === false) {
                return confirmUnavailable(epoch, "saved_account_unavailable");
              }
            }
          } else if (!matchingRecord) void history().catch(() => {});
          negativeHistory = "";
          deferRecovery();
          return;
        }
        authorizedAccount = account;
        pe.restoreDecision = "authorization_accepted";
      }
      // QQ confirmed the authorization. A quick login can return before or
      // without the QR-specific identity callback. Resolve the matching uid
      // from QQ's own account list; the panel still requires live OneBot ID.
      if (!record?.uid) {
        const listed = await history();
        record = listed?.records.find(item => String(item?.uin) === account);
      }
      if (restoring() && record?.uid) confirm(record);
    } catch {
      if (restoring()) {
        negativeHistory = "";
        deferRecovery();
      }
    }
  }
  function startAttempt(retry = false) {
    if (active() || restartRequested || pe.restoreDecision === "phone_confirmation" || (attemptStarted && !retry)) return;
    attemptStarted = true;
    cancelTimer();
    cancelRecovery();
    void begin(++generation);
  }
  function disconnected(loggedOut = false) {
    earlyCode = undefined;
    if (connectionEvent) { connectionRevision++; negativeHistory = ""; }
    connectionEvent = false;
    connectedAt = null; msfReadyAt = null;
    // The native service can report disconnected repeatedly before WAN is up.
    // Its transport event does not cancel a submitted QR or login operation.
    if (!online && (!loggedOut || restartRequested)) return;
    resetQrTimeouts();
    ++generation;
    attemptStarted = false;
    manualFromGeneration = -1;
    authorizedAccount = "";
    pe.restoreDecision = resume ? "restore_pending" : pe.restoreDecision;
    quickRequest = undefined;
    negativeHistory = "";
    online = false;
    cancelTimer();
    cancelRecovery();
    clearCode();
    pe.setQQLoginStatus(false);
    state("connecting");
    const delay = Math.max(250, recoveryDelay - (performance.now() - lastConnect));
    if (resume && account && Number.isFinite(lastConnect)) recoveryDelay = Math.min(30000, recoveryDelay * 2);
    timer = setTimeout(() => { timer = undefined; connect(); }, delay);
  }
  function connect() {
    if (active()) return;
    if (phase() === "connecting" && timer !== undefined) return;
    cancelTimer();
    cancelRecovery();
    state("connecting");
    // connect() acknowledges submission. If the edge-triggered connected
    // event was missed, ask the native login API itself whether it can serve.
    timer = setTimeout(() => startAttempt(), 200);
    if (performance.now() - lastConnect >= 500) {
      lastConnect = performance.now();
      try { qq.connect(); } catch {}
    }
  }
  listener.onLoginDisConnected = () => disconnected();
  listener.onLogoutSucceed = () => disconnected(true);
  listener.onLoginConnected = () => {
    if (connectionEvent || online) return;
    connectedEvents++;
    connectionEvent = true;
    connectedAt = performance.now(); msfReadyAt = null;
    startAttempt(["restore_wait", "connection_wait", "qr_failed"].includes(phase()));
  };
  listener.onQRCodeGetPicture = ({ qrcodeUrl }) => {
    if (active() || !qrcodeUrl || qrcodeUrl === replacedCode) return;
    if (resume) {
      // QQ can provide the first challenge while its local account list is
      // loading. Show it only if recovery selects QR and it is still fresh.
      if (!account) earlyCode = { qrcodeUrl, received: performance.now() };
      return;
    }
    resetQrTimeouts();
    cancelTimer();
    cancelRecovery();
    recoveryDelay = 1000;
    attemptStarted = true;
    lastCode = qrcodeUrl;
    pe.setQQLoginQrcodeURL(qrcodeUrl);
    state("waiting_qrcode");
  };
  listener.onQRCodeSessionUserScaned = () => {
    earlyCode = undefined;
    if (online || resume || (!lastCode && !qrTimeouts && phase() !== "generating_qrcode")) return;
    resetQrTimeouts();
    cancelTimer();
    cancelRecovery();
    state("qrcode_scanned");
  };
  listener.onQRCodeSessionFailed = (kind, code) => {
    earlyCode = undefined;
    if (!attemptStarted || online || restartRequested || ["restoring","restore_wait"].includes(phase())) return;
    if (phase() === "generating_qrcode" && !lastCode) return;
    cancelTimer();
    resetQrTimeouts();
    clearCode();
    state("qr_failed", kind === 1 && code === 3 ? "二维码已过期，请刷新" : "QQ_NATIVE_QR_REJECTED");
  };
  listener.onLoginFailed = (error) => {
    earlyCode = undefined;
    if (online || !attemptStarted || restartRequested) return;
    if (["restoring","restore_wait"].includes(phase())) {
      lastFailure = { attempt: attempts, connected: connectionEvent, code: numericCode(error?.result ?? error) };
      if (error && typeof error === "object") {
        lastFailure.native = nativeDetail(error.loginErrorInfo ? error : {result:error.result,loginErrorInfo:error});
      }
      if (pe.restoreDecision === "phone_confirmation") return;
      deferRecovery();
      return;
    }
    cancelTimer();
    resetQrTimeouts();
    clearCode();
    state("qr_failed", "QQ_NATIVE_QR_REJECTED");
  };
  function confirm(result) {
    if (!result?.uid || !/^[1-9][0-9]{0,19}$/.test(String(result.uin))) return;
    earlyCode = undefined;
    cancelTimer();
    cancelRecovery();
    resetQrTimeouts();
    recoveryDelay = 1000;
    clearCode();
    online = true;
    manualFromGeneration = -1;
    account = String(result.uin);
    negativeHistory = "";
    expiryRetryAt = null;
    pe.restoreDecision = "";
    resume = true;
    pe.setQQLoginStatus(true);
    const core = pe.getOneBotContext()?.core;
    if (core?.selfInfo) core.selfInfo.online = true;
    state(core?.selfInfo ? "ready" : "initializing");
    finish({ uid: result.uid, uin: String(result.uin), nick: result.nickName || "", online: true });
  }
  listener.onQRCodeLoginSucceed = result => {
    if (!result?.uid || !/^[1-9][0-9]{0,19}$/.test(String(result.uin))) return;
    if (pe.restoreDecision === "phone_confirmation" && String(result.uin) !== account) return;
    lastLoginEvent = "native_login_success";
    confirm(result);
    // A pre-scan request may still be resolving for the formerly selected account.
    // Re-read the confirmed account so its persisted preference can be checked.
    matchingRecord = null;
    void history(true).catch(() => {});
    const confirmedAccount = account;
    // Some QQ builds finish committing the local login record after the success callback.
    setTimeout(() => {
      if (online && account === confirmedAccount && matchingRecord?.auto !== true)
        void history(true).catch(() => {});
    }, 3000);
  };
  pe.setRefreshQRCodeCallback((expected, manualScan) => {
    if (manualScan !== true) return requestCode(true, expected);
    if (!resume || active() || authorizedAccount || !["restore_pending","phone_confirmation"].includes(pe.restoreDecision) ||
        !["restore_wait", "restoring"].includes(phase())) return lastCode;
    manualFromGeneration = generation;
    fallback(++generation, "manual_qr");
    return lastCode;
  });
  pe.setQQLoginStatus(false);
  state("connecting");
  requestAutoLoginPreference();
  qq.addKernelLoginListener(cu(listener, log));
  if (!attemptStarted) connect();
  return identity;
}
'''


def adapt(original, previous_release=False):
    def replace_once(source, old, new):
        if source.count(old) != 1:
            raise ValueError("pinned login source does not match")
        return source.replace(old, new)

    source = original.decode("utf-8")
    first = source.index("async function e2e(")
    end = source.index("async function n2e(", first)
    source = source[:first] + LOGIN + source[end:]
    if previous_release and '    restoreDiagnostics: pe.getRestoreDiagnostics?.() ?? null,\n' in source:
        # v5 and v6 already include the matching management and settings hooks.
        return source.encode("utf-8")
    fields = '    loginPhase: s,\n    restoreDecision: pe.restoreDecision || "",\n'
    old_fields = fields if fields in source else "    loginPhase: s,\n"
    source = replace_once(source, old_fields + "    qrLoginAccepted:",
                          fields + "    restoreDiagnostics: pe.getRestoreDiagnostics?.() ?? null,\n    qrLoginAccepted:")
    ready = 'r && (pe.setOneBotContext(r), pe.getQQLoginStatus() && pe.setQQLoginPhase("ready"));'
    source = replace_once(source, ready, ready + '\n    void pe.ensureOnlineAutoLogin?.(this.context.session, this.core.selfInfo);')
    if not previous_release:
        first = source.index("  refreshQRCode: async function()")
        end = source.index("\n  }\n};", first)
        source = source[:first] + '''  refreshQRCode: async function(expected) {
    return Ke.onRefreshQRCode(expected);
''' + source[end:]
        source = replace_once(source, "await pe.refreshQRCode()", "await pe.refreshQRCode(t.body?.previous)")
        # Register the native listener before any connection or account-list request.
        source = replace_once(source, "const g = (await l.getLoginList()).LocalLoginInfoList, v = ", "const v = ")
        source = replace_once(source, "await e2e(l, e, t, x, g)", "await e2e(l, e, t, x)")
    if "return Ke.onRefreshQRCode(expected, manualScan);" not in source:
        source = replace_once(source, "refreshQRCode: async function(expected) {\n    return Ke.onRefreshQRCode(expected);",
                              "refreshQRCode: async function(expected, manualScan) {\n    return Ke.onRefreshQRCode(expected, manualScan);")
        source = replace_once(source, "await pe.refreshQRCode(t.body?.previous)",
                              "await pe.refreshQRCode(t.body?.previous, t.body?.manualScan === true)")
    if previous_release and 'QQLoginPhase: "starting_login_service"' in source:
        return source.encode("utf-8")
    initial_phase = "connecting" if previous_release else "waiting_qrcode"
    source = replace_once(source, f'QQLoginPhase: "{initial_phase}"', 'QQLoginPhase: "starting_login_service"')
    source = replace_once(source, 'onRefreshQRCode: async () => {\n  },',
                          'onRefreshQRCode: async () => { throw new Error("QQ_LOGIN_SERVICE_NOT_READY"); },')
    return source.encode("utf-8")


def patch(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("expected a regular pinned NapCat module")
    original = path.read_bytes()
    digest = hashlib.sha256(original).hexdigest()
    if digest == PATCHED_SHA256:
        return
    if digest not in (ORIGINAL_SHA256, R1206_SHA256, R1207_SHA256, R1209_SHA256, R1212_SHA256, R1214_SHA256,
                      V5_SHA256, V6_SHA256):
        raise ValueError("unrecognized NapCat module")
    contents = adapt(original, digest != ORIGINAL_SHA256)
    if hashlib.sha256(contents).hexdigest() != PATCHED_SHA256:
        raise ValueError("unexpected adapted NapCat checksum")
    mode = stat.S_IMODE(path.stat().st_mode)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
        temporary = Path(output.name)
        try:
            output.write(contents)
            output.flush()
            os.fsync(output.fileno())
            os.chmod(temporary, mode)
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise
    try:
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


if __name__ == "__main__":
    patch(Path(sys.argv[1]))
