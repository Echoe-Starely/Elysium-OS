import { computed, onBeforeUnmount, onMounted, ref, shallowRef, watch, type Ref } from "vue";
import type {
  ChatAttachment, ChatConfigRequest, ChatContact, ChatContacts, ChatPersona, ChatRules, ChatState,
} from "@elysium/os-contracts";
import { ChatRequestError, type ChatGateway } from "./chatGateway";

export function contactKey(contact: ChatContact) { return contact.kind + ":" + contact.id; }

function grantedKeys(contacts: ChatContacts) {
  const ids = (list: string, prefix: string) => list.split(/[\s,;，；]+/).filter(Boolean).map(id => prefix + id);
  return [...ids(contacts.friends, "private:"), ...ids(contacts.groups, "group:")];
}
function modelFields({ provider, baseUrl, model }: ChatState["model"]) {
  return { provider, baseUrl, model };
}
function equal<T>(left: T, right: T) { return JSON.stringify(left) === JSON.stringify(right); }
function matchesFields<T extends object>(actual: T, expected: T) {
  return (Object.keys(expected) as (keyof T)[]).every(key => equal(actual[key], expected[key]));
}
function hasWakeWord(words: string) {
  return words.split(/[;；]/).some(word => word.trim());
}
function validModelUrl(value: string) {
  if (!/^https?:\/\//.test(value) || /[\s?#\\]/.test(value)) return false;
  try {
    const url = new URL(value);
    return !!url.hostname && !url.username && !url.password && !value.split("/")[2].includes("@");
  } catch { return false; }
}

export function useChatSession(gateway: ChatGateway, visible: Ref<boolean>) {
  const state = shallowRef<ChatState | null>(null);
  const model = ref<ChatConfigRequest["model"]>();
  const apiKey = ref("");
  const availableModels = ref<string[] | null>(null);
  const listingModels = ref(false);
  const modelListError = ref("");
  let modelListRevision = 0;
  const persona = ref<ChatPersona>();
  const rules = ref<ChatRules>();
  const grants = ref<string[]>([]);
  const selection = ref("");
  const drafts = ref<Record<string, string>>({});
  const attachments = shallowRef<Record<string, ChatAttachment>>({});
  const error = ref("");
  const connectionError = ref("");
  const success = ref("");
  const busy = ref(false);
  const documentShown = ref(typeof document === "undefined" || !document.hidden);
  const panelVisible = computed(() => visible.value && documentShown.value);
  const checkingQr = ref(false);
  const replacingQr = ref(false);
  const retiredQrs = shallowRef<string[]>([]);
  let lastNativeQr: string | null = null;
  function retireQr(code: string | null | undefined) {
    if (code && !retiredQrs.value.includes(code)) retiredQrs.value = [...retiredQrs.value.slice(-3), code];
  }
  const granted = computed(() => new Set(state.value ? grantedKeys(state.value.contacts) : []));
  const conversations = computed(() => state.value?.directory.filter(contact => granted.value.has(contactKey(contact))) ?? []);
  const contact = computed(() => conversations.value.find(item => contactKey(item) === selection.value));
  const messages = computed(() => state.value?.messages.filter(item =>
    item.kind === contact.value?.kind && item.targetId === contact.value?.id) ?? []);
  const draft = computed({
    get: () => drafts.value[selection.value] ?? "",
    set: (text: string) => { if (selection.value) drafts.value[selection.value] = text; },
  });
  const attachment = computed<ChatAttachment | null>({
    get: () => attachments.value[selection.value] ?? null,
    set: value => {
      if (!selection.value) return;
      const next = { ...attachments.value };
      if (value) next[selection.value] = value;
      else delete next[selection.value];
      attachments.value = next;
    },
  });
  const rulesEdited = computed(() => !!state.value && !equal(rules.value, state.value.rules));
  const online = computed(() => state.value?.qq.phase === "online" && state.value.connected && !!state.value.qq.accountId);
  const qrImage = computed(() => {
    const login = state.value?.login;
    return panelVisible.value && !checkingQr.value && !replacingQr.value && state.value?.serviceStatus === "ready" &&
      !state.value.online && login?.phase === "qr" && login.qrDataUrl && !retiredQrs.value.includes(login.qrDataUrl)
      ? login.qrDataUrl : null;
  });
  const canRefreshQr = computed(() => {
    const current = state.value;
    return panelVisible.value && !checkingQr.value && !current?.online && !online.value &&
      current?.serviceStatus === "ready" && (current.login?.phase === "qr" || current.login?.phase === "expired"
        || current.login?.phase === "recovering");
  });
  const qrStatusHint = computed(() => {
    if (replacingQr.value) return "正在请求新的 QQ 二维码。";
    if (state.value?.login?.phase !== "qr") return "";
    if (checkingQr.value) return "正在确认二维码是否仍可使用。";
    if (state.value.login.qrDataUrl && retiredQrs.value.includes(state.value.login.qrDataUrl)) return "正在等待 QQ 返回新的二维码。";
    return "";
  });
  const requestedLoginAt = ref<number>();
  const preparingSince = ref<number>();
  const startingLogin = computed(() => requestedLoginAt.value !== undefined && (busy.value || !state.value?.login));
  const loginPending = computed(() => {
    const phase = state.value?.login?.phase;
    return requestedLoginAt.value !== undefined || preparingSince.value !== undefined || phase === "scanned" || phase === "qr";
  });
  const replyBlockers = computed(() => {
    const current = state.value;
    if (!current) return [];
    const problems: { message: string; tab?: string; action?: string }[] = [];
    if (!online.value) problems.push({ message: "QQ 账号尚未登录。", tab: "account", action: "前往 QQ 登录" });
    if (!current.model.model || !current.model.verified) problems.push({
      message: current.model.model ? "已保存的模型尚未验证。" : "尚未选择并保存模型。",
      tab: "models", action: current.model.model ? "前往验证模型" : "选择模型",
    });
    const saved = current.rules;
    if (saved.trigger === "manual") problems.push({ message: "触发方式为仅手动回复。", tab: "rules", action: "选择触发方式" });
    if (saved.trigger === "wake-word" && !hasWakeWord(saved.wakeWords)) problems.push({ message: "尚未填写唤醒词。", tab: "rules", action: "填写唤醒词" });
    if (!saved.privateReplies && !saved.groupReplies) problems.push({ message: "好友与群聊自动回复均已关闭。请在下方开启需要的类型。" });
    const allowed = conversations.value;
    if (online.value && !allowed.length) problems.push({ message: "当前 QQ 账号尚无已授权会话。", tab: "contacts", action: "授权联系人" });
    else if (online.value && (saved.privateReplies || saved.groupReplies)
      && !allowed.some(item => item.kind === "group" ? saved.groupReplies : saved.privateReplies))
      problems.push({ message: saved.groupReplies ? "已开启群聊回复，但尚未授权群聊。" : "已开启好友回复，但尚未授权好友。", tab: "contacts", action: "授权联系人" });
    return problems;
  });
  const modelEdited = computed(() => !!state.value && (!!apiKey.value || !equal(model.value, modelFields(state.value.model))));
  const canKeepKey = computed(() => !!state.value?.model.apiKeyConfigured
    && state.value.model.provider === model.value?.provider
    && state.value.model.baseUrl.replace(/\/+$/, "") === model.value?.baseUrl.replace(/\/+$/, ""));
  const listedModel = computed(() => model.value && availableModels.value?.includes(model.value.model) ? model.value.model : "");
  watch([() => model.value?.provider, () => model.value?.baseUrl, apiKey], () => {
    ++modelListRevision;
    availableModels.value = null;
    modelListError.value = "";
    listingModels.value = false;
  }, { flush: "sync" });

  function accept(next: ChatState) {
    const old = state.value;
    if (next.serviceStatus !== "ready") {
      retiredQrs.value = [];
      lastNativeQr = null;
    } else if (next.login?.phase === "expired" || next.login?.phase === "scanned" || next.online) {
      retireQr(lastNativeQr);
      lastNativeQr = null;
    } else if (next.login?.phase === "qr" && next.login.qrDataUrl && !retiredQrs.value.includes(next.login.qrDataUrl)) {
      if (lastNativeQr !== next.login.qrDataUrl) retireQr(lastNativeQr);
      lastNativeQr = next.login.qrDataUrl;
    }
    checkingQr.value = false;
    // procd and the worker can still report the previous stop or an empty state
    // immediately after accepting a start. Keep observing that same request.
    if (requestedLoginAt.value !== undefined && (next.online || (next.login && next.login.phase !== "preparing")
      || Date.now() - requestedLoginAt.value >= 5000)) requestedLoginAt.value = undefined;
    if (next.login?.phase === "preparing" || next.login?.phase === "recovering") {
      preparingSince.value ??= Date.now();
    } else if (next.login || next.online || next.serviceStatus !== "ready") {
      preparingSince.value = undefined;
    }
    if (!old || equal(model.value, modelFields(old.model))) model.value = modelFields(next.model);
    if (!old || equal(persona.value, old.persona)) persona.value = { ...next.persona };
    if (!old || equal(rules.value, old.rules)) rules.value = { ...next.rules };
    const changedAccount = old?.qq.accountId !== next.qq.accountId;
    if (!old || changedAccount || equal(grants.value, grantedKeys(old.contacts))) grants.value = grantedKeys(next.contacts);
    if (changedAccount) {
      selection.value = "";
      drafts.value = {};
      attachments.value = {};
    }
    state.value = next;
    if (!contact.value) selection.value = "";
  }

  let timer: number | undefined;
  let sequence = 0;
  let mounted = false;
  function cancelTimer() { window.clearTimeout(timer); timer = undefined; }
  function schedule(immediate = false) {
    cancelTimer();
    if (!mounted || !panelVisible.value) return;
    let delay = online.value ? 3000 : 8000;
    const started = requestedLoginAt.value ?? preparingSince.value;
    if (started !== undefined) {
      delay = Date.now() - started < 5000 ? 200 : 1000;
    } else if (loginPending.value || (state.value?.serviceStatus === "ready" &&
        (state.value.login?.phase === "error" || state.value.login?.phase === "expired"))) {
      delay = 2000;
    }
    timer = window.setTimeout(refresh, immediate ? 0 : delay);
  }
  function describe(failure: unknown) {
    return failure instanceof Error ? failure.message : "暂时无法联系 Chat 服务";
  }
  async function refresh() {
    if (!mounted || !panelVisible.value || busy.value) return;
    cancelTimer();
    const request = ++sequence;
    try {
      const next = await gateway.readState();
      if (request === sequence) { accept(next); connectionError.value = ""; }
    } catch (failure) {
      if (request === sequence) {
        if (failure instanceof ChatRequestError && failure.state) accept(failure.state);
        else if (state.value?.login?.phase === "qr") checkingQr.value = true;
        connectionError.value = describe(failure);
      }
    } finally {
      if (request === sequence) schedule();
    }
  }
  async function run(operation: () => Promise<ChatState>, message: string | ((next: ChatState) => string) = "") {
    if (busy.value) return false;
    cancelTimer();
    const request = ++sequence;
    busy.value = true;
    error.value = "";
    success.value = "";
    try {
      const next = await operation();
      if (!mounted || request !== sequence) return false;
      accept(next);
      connectionError.value = "";
      success.value = typeof message === "function" ? message(next) : message;
      return true;
    } catch (failure) {
      if (mounted && request === sequence) {
        if (failure instanceof ChatRequestError && failure.state) accept(failure.state);
        error.value = describe(failure);
      }
      return false;
    } finally {
      busy.value = false;
      schedule();
    }
  }
  async function startLogin() {
    if (busy.value || online.value || loginPending.value) return;
    requestedLoginAt.value = Date.now();
    if (!await run(() => gateway.action("login"))) requestedLoginAt.value = undefined;
    else if (loginPending.value) schedule(true);
  }
  async function stopEnvironment() {
    if (busy.value) return;
    requestedLoginAt.value = undefined;
    await run(() => gateway.action("stop-environment"), "QQ 环境已停止");
  }
  async function refreshQr() {
    if (busy.value || !canRefreshQr.value) return;
    retireQr(lastNativeQr);
    replacingQr.value = true;
    let accepted = false;
    try {
      accepted = await run(() => gateway.action("refresh-qr"));
    } finally {
      replacingQr.value = false;
    }
    if (accepted && !online.value && !qrImage.value && state.value?.login?.phase !== "scanned") schedule(true);
  }

  function clearSaveFeedback() { success.value = ""; error.value = ""; }
  function invalidSetting(message: string) { success.value = ""; error.value = message; }
  function modelAccessProblem() {
    if (!model.value || !validModelUrl(model.value.baseUrl)) return "请填写 http 或 https 模型服务地址，去掉账号、口令、查询参数和片段。";
    if (apiKey.value && (!apiKey.value.trim() || apiKey.value.length > 2048 || /\p{Cc}/u.test(apiKey.value))) return "请检查 API 密钥是否完整，并去掉换行或控制字符。";
    return "";
  }
  async function listModels() {
    if (!model.value || listingModels.value || busy.value) return;
    clearSaveFeedback();
    modelListError.value = modelAccessProblem();
    if (!modelListError.value && model.value.provider === "deepseek" && !apiKey.value && !canKeepKey.value) {
      modelListError.value = "请先填写 DeepSeek API 密钥。";
    }
    if (modelListError.value) return;
    const revision = ++modelListRevision;
    const { provider, baseUrl, model: previous } = model.value;
    listingModels.value = true;
    availableModels.value = null;
    try {
      const { models } = await gateway.listModels({ provider, baseUrl, ...(apiKey.value ? { apiKey: apiKey.value } : {}) });
      if (!mounted || revision !== modelListRevision) return;
      availableModels.value = [...new Set(models)];
      const saved = state.value?.model;
      // A previous device selection can be preselected only if these credentials returned that ID.
      model.value.model = saved && saved.provider === provider && saved.baseUrl === baseUrl
        && previous === saved.model && models.includes(previous) ? previous : "";
    } catch (failure) {
      if (mounted && revision === modelListRevision) modelListError.value = describe(failure);
    } finally {
      if (revision === modelListRevision) listingModels.value = false;
    }
  }
  function saveSettings(operation: () => Promise<ChatState>, message: string, confirmed?: (next: ChatState) => boolean, reportPaused = false) {
    const wasEnabled = state.value?.enabled;
    return run(async () => {
      const next = await operation();
      if (confirmed && !confirmed(next)) {
        throw new ChatRequestError("设备返回的设置与本次提交不一致，请重新检查。", 409, "chat_settings_changed", next);
      }
      return next;
    }, next => {
      const prefix = message.replace(/。$/, "") + "。";
      if (next.enabled) return prefix + "自动回复正在运行。";
      if (wasEnabled) return prefix + "自动回复已暂停，可在运行概览重新开启。";
      return reportPaused ? prefix + "自动回复总开关尚未开启。" : message;
    });
  }
  async function saveModel() {
    if (!model.value || listingModels.value) return;
    const fields = { ...model.value };
    const key = apiKey.value;
    const submittedList = availableModels.value;
    const accessProblem = modelAccessProblem();
    if (accessProblem) return invalidSetting(accessProblem);
    if (!listedModel.value && (modelEdited.value || availableModels.value !== null || !fields.model.trim())) {
      return invalidSetting("请验证密钥并从该服务返回的列表中选择模型。");
    }
    if (await saveSettings(() => gateway.saveConfig({ model: fields, ...(key ? { apiKey: key } : {}) }), "模型账户已保存",
      next => matchesFields(modelFields(next.model), fields) && (!key || next.model.apiKeyConfigured))) {
      if (!equal(model.value, fields) || apiKey.value !== key) success.value += " 本次提交后的修改尚未保存。";
      if (key && key === apiKey.value && model.value.baseUrl === fields.baseUrl && model.value.provider === fields.provider) {
        const sameList = submittedList === availableModels.value;
        apiKey.value = "";
        if (sameList) availableModels.value = submittedList;
      }
      if (equal(model.value, fields)) model.value = modelFields(state.value!.model);
    }
  }
  async function savePersona() {
    if (!persona.value) return;
    const saved = { ...persona.value };
    const message = Object.values(saved).some(text => text.trim()) ? "人设已保存" : "已保存空白人设，自动回复将不使用角色资料。";
    if (await saveSettings(() => gateway.savePersona(saved), message, next => matchesFields(next.persona, saved))) {
      if (equal(persona.value, saved)) persona.value = { ...state.value!.persona };
      else success.value += " 本次提交后的修改尚未保存。";
    }
  }
  async function saveRules() {
    if (!rules.value) return;
    const saved = { ...rules.value };
    if (saved.trigger === "wake-word" && !hasWakeWord(saved.wakeWords)) {
      return invalidSetting("请填写至少一个唤醒词。");
    }
    const message = saved.trigger !== "manual" && !saved.groupReplies && !saved.privateReplies
      ? "回复规则已保存。好友和群聊自动回复均未开启，当前不会自动回复。" : "回复规则已保存";
    if (await saveSettings(() => gateway.saveRules(saved), message, next => matchesFields(next.rules, saved), true)) {
      if (equal(rules.value, saved)) rules.value = { ...state.value!.rules };
      else success.value += " 本次提交后的修改尚未保存。";
    }
  }
  async function toggleReplyScope(key: "groupReplies" | "privateReplies") {
    if (!state.value || !rules.value || busy.value) return;
    const before = state.value.rules[key];
    const saved = { ...state.value.rules, [key]: !before };
    const name = key === "groupReplies" ? "群聊自动回复" : "好友自动回复";
    if (await saveSettings(() => gateway.saveRules(saved), name + (saved[key] ? "已开启" : "已关闭"),
      next => matchesFields(next.rules, saved), true)) {
      if (rules.value[key] === before) rules.value[key] = saved[key];
    }
  }
  async function saveGrants() {
    if (!online.value || !state.value) return;
    const allowed = new Set(grants.value);
    const selected = state.value.directory.filter(item => allowed.has(contactKey(item)));
    const request = {
      accountId: state.value.qq.accountId,
      friends: selected.filter(item => item.kind === "private").map(item => item.id).join("\n"),
      groups: selected.filter(item => item.kind === "group").map(item => item.id).join("\n"),
    };
    if (await saveSettings(() => gateway.saveContacts(request), "联系人授权已保存")) grants.value = grantedKeys(state.value!.contacts);
  }
  async function send() {
    if (!online.value || !state.value || !contact.value || (!draft.value.trim() && !attachment.value)) return;
    const key = selection.value;
    const original = draft.value;
    const media = attachment.value;
    const message = { accountId: state.value.qq.accountId, kind: contact.value.kind, targetId: contact.value.id, text: original.trim(),
      ...(media ? { attachment: media } : {}) };
    if (await run(() => gateway.send(message), "消息已发送") && state.value?.qq.accountId === message.accountId) {
      if (drafts.value[key] === original) delete drafts.value[key];
      if (media && attachments.value[key] === media) {
        const next = { ...attachments.value };
        delete next[key];
        attachments.value = next;
      }
    }
  }
  function documentVisibilityChanged() { documentShown.value = !document.hidden; }
  onMounted(() => {
    mounted = true;
    if (typeof document !== "undefined") document.addEventListener("visibilitychange", documentVisibilityChanged);
    void refresh();
  });
  watch(panelVisible, shown => {
    cancelTimer();
    if (state.value?.login?.phase === "qr") checkingQr.value = true;
    if (shown) void refresh();
    else if (!busy.value) ++sequence;
  });
  onBeforeUnmount(() => {
    mounted = false; ++sequence; cancelTimer();
    if (typeof document !== "undefined") document.removeEventListener("visibilitychange", documentVisibilityChanged);
  });
  return { state, model, modelEdited, apiKey, canKeepKey, availableModels, listedModel, listingModels, modelListError, listModels,
    persona, rules, rulesEdited, grants, conversations, contact, selection, messages, draft, attachment,
    online, startingLogin, loginPending, qrImage, qrStatusHint, canRefreshQr, refreshQr, replyBlockers, toggleReplyScope, busy, success, error, connectionError, refresh, run, startLogin, stopEnvironment, clearSaveFeedback, invalidSetting,
    saveModel, savePersona, saveRules, saveGrants, send };
}
