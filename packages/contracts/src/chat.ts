export type ChatKind = "private" | "group";
export type ChatTrigger = "mention" | "wake-word" | "mention-or-wake-word" | "manual" | "always";

export interface ChatModel {
  provider: "deepseek" | "custom";
  baseUrl: string;
  model: string;
  apiKeyConfigured: boolean;
  verified: boolean;
}

export interface ChatPersona {
  name: string;
  summary: string;
  voice: string;
  boundaries: string;
}

export interface ChatRules {
  behavior?: ChatBehavior;
  trigger: ChatTrigger;
  wakeWords: string;
  instructions?: string;
  groupReplies: boolean;
  privateReplies: boolean;
  memory: boolean;
  splitReplies: boolean;
  quietHours: boolean;
  quietStart: string;
  quietEnd: string;
  dailyLimit: number;
  vision?: boolean;
  sendImages?: boolean;
  webSearch?: boolean;
  readWebPages?: boolean;
  readVideos?: boolean;
}

export interface ChatBehavior {
  smartGroup: boolean; continuousReply: boolean; followUp: boolean;
  proactiveGroups: boolean; proactiveFriends: boolean;
  botName: string; closeFriendQq: string; closeFriendAccountId: string;
  longTermMemory?: boolean;
  closeFriendTimes?: string[]; closeFriendIntervalMinutes?: number;
  topicMessageCount: number; proactiveMinutes: number;
  interjectChance: number; interjectInterval: number; cooldownSeconds: number; replyDelaySeconds: number;
  replyChars: number; splitMode: "lines" | "strict" | "sentence";
  partChars: number; maxParts: number; partIntervalMs: number;
  reasoning: "provider" | "quick" | "auto" | "deep";
}

function isBehavior(value: unknown) {
  return record(value) && hasFlags(value, ["smartGroup","continuousReply","followUp","proactiveGroups","proactiveFriends"])
    && hasText(value, ["botName","closeFriendQq","closeFriendAccountId"])
    && (value.longTermMemory === undefined || typeof value.longTermMemory === 'boolean')
    && (value.closeFriendTimes === undefined || (Array.isArray(value.closeFriendTimes)
        && value.closeFriendTimes.length <= 3 && value.closeFriendTimes.every(t => typeof t === "string" && /^([01]\d|2[0-3]):[0-5]\d$/.test(t))))
    && (value.closeFriendIntervalMinutes === undefined || count(value.closeFriendIntervalMinutes))
    && ["provider","quick","auto","deep"].includes(String(value.reasoning))
    && ["lines","strict","sentence"].includes(String(value.splitMode))
    && ["topicMessageCount","proactiveMinutes","interjectChance","interjectInterval","cooldownSeconds",
        "replyDelaySeconds","replyChars","partChars","maxParts","partIntervalMs"].every(k => count(value[k]));
}

export interface ChatContacts { groups: string; friends: string }
export interface ChatContact { kind: ChatKind; id: string; name: string }
export interface ChatQq {
  phase: "offline" | "waiting" | "online";
  accountName: string;
  accountId: string;
}
export interface ChatLogin {
  phase: "preparing" | "recovering" | "qr" | "scanned" | "expired" | "error" | "online";
  message: string | null;
  qrDataUrl: string | null;
}
export type ChatMessageSegment =
  | { type: "text"; text: string }
  | { type: "face"; id: string; label?: string; mediaId?: string }
  | { type: "image" | "sticker" | "video"; mediaId?: string; label?: string };

export function isChatMediaId(value: unknown): value is string {
  return typeof value === "string" && /^[a-f0-9]{32}$/.test(value);
}

export function isChatMessageSegment(value: unknown): value is ChatMessageSegment {
  if (!record(value)) return false;
  if (value.type === "text") return typeof value.text === "string";
  if (value.mediaId !== undefined && !isChatMediaId(value.mediaId)) return false;
  if (value.label !== undefined && typeof value.label !== "string") return false;
  if (value.type === "face") return typeof value.id === "string" && /^\d{1,10}$/.test(value.id);
  return value.type === "image" || value.type === "sticker" || value.type === "video";
}
export interface ChatMessage {
  id: string;
  kind: ChatKind;
  targetId: string;
  direction: "incoming" | "outgoing";
  senderName?: string;
  text: string;
  segments?: ChatMessageSegment[];
  createdAt: string;
}
export interface ChatUsage {
  today?: { received: number; sent: number; automatic: number; tokens: number; privateReceived: number; groupReceived: number; hourly: number[] };
  received: number;
  sent: number;
  tokens: number;
  lastActivityEpochSeconds: number | null;
}
export interface ChatLog { message: string; createdAt: string; level: string }
export interface ChatBalance {
  is_available: boolean;
  balance_infos: { currency: string; total_balance: string; granted_balance: string; topped_up_balance: string }[];
}
export function isChatBalance(value: unknown): value is ChatBalance {
  return record(value) && typeof value.is_available === "boolean" && Array.isArray(value.balance_infos)
    && value.balance_infos.length <= 8 && value.balance_infos.every(line => record(line)
      && ["CNY", "USD"].includes(String(line.currency)) && ["total_balance", "granted_balance", "topped_up_balance"]
        .every(key => typeof line[key] === "string" && /^-?\d+(?:\.\d+)?$/.test(line[key])));
}
export interface ChatLibraryAsset {
  id: string;
  name: string;
  description: string;
  kind: "image" | "sticker" | "reference";
  bytes: number;
}
export type ChatLibraryUpload = Pick<ChatLibraryAsset, "name" | "description" | "kind"> & { accountId: string; dataUrl: string };

export interface ChatState {
  schemaVersion: 1;
  source: "openwrt" | "mock" | "native";
  serviceStatus: "ready" | "waiting";
  serviceMessage: string | null;
  browserSocketPresent?: boolean;
  online: boolean;
  connected: boolean;
  enabled: boolean;
  thinking: boolean;
  model: ChatModel;
  persona: ChatPersona;
  rules: ChatRules;
  contacts: ChatContacts;
  qq: ChatQq;
  login: ChatLogin | null;
  directory: ChatContact[];
  mediaLibrary?: ChatLibraryAsset[];
  messages: ChatMessage[];
  logs: ChatLog[];
  usage: ChatUsage;
  updatedAtEpochSeconds: number;
}

export interface ChatConfigRequest {
  model: Pick<ChatModel, "provider" | "baseUrl" | "model">;
  apiKey?: string;
}
export interface ChatModelsRequest { provider: ChatModel["provider"]; baseUrl: string; apiKey?: string }
export interface ChatModels { models: string[] }
export function isChatModels(value: unknown): value is ChatModels {
  return record(value) && Array.isArray(value.models)
    && value.models.every(id => typeof id === "string" && id.length > 0 && id.trim() === id
      && Array.from(id).length <= 128 && !/\p{Cc}/u.test(id));
}
export interface ChatContactsRequest extends ChatContacts { accountId: string }
export type ChatAttachment =
  | { type: "face"; id: string }
  | { type: "library"; id: string }
  | ({ type: "image" | "sticker" } & ({ dataUrl: string; mediaId?: never } | { mediaId: string; dataUrl?: never }));
export const CHAT_IMAGE_BYTES = 4 * 1024 * 1024;
export interface ChatSendRequest { accountId: string; kind: ChatKind; targetId: string; text: string; attachment?: ChatAttachment }

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
function hasText(value: Record<string, unknown>, keys: string[]) {
  return keys.every(key => typeof value[key] === "string");
}
function hasFlags(value: Record<string, unknown>, keys: string[]) {
  return keys.every(key => typeof value[key] === "boolean");
}
function count(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}
function kind(value: unknown): value is ChatKind {
  return value === "private" || value === "group";
}
function isModel(value: unknown): value is ChatModel {
  return record(value) && ["deepseek", "custom"].includes(String(value.provider))
    && hasText(value, ["baseUrl", "model"]) && hasFlags(value, ["verified", "apiKeyConfigured"])
    && !("apiKey" in value);
}
function isRules(value: unknown): value is ChatRules {
  return record(value) && ["always", "mention", "manual", "wake-word", "mention-or-wake-word"].includes(String(value.trigger))
    && (value.behavior === undefined || isBehavior(value.behavior))
    && hasText(value, ["wakeWords", "quietStart", "quietEnd"])
    && hasFlags(value, ["groupReplies", "privateReplies", "memory", "splitReplies", "quietHours"])
    && (value.instructions === undefined || typeof value.instructions === "string") && count(value.dailyLimit)
    && ["vision", "webSearch", "readWebPages", "readVideos", "sendImages"].every(key => value[key] === undefined || typeof value[key] === "boolean");
}
function isLogin(value: unknown): value is ChatLogin {
  return record(value) && ["preparing", "recovering", "qr", "scanned", "expired", "error", "online"].includes(String(value.phase))
    && (value.message === null || typeof value.message === "string")
    && (value.qrDataUrl === null || (typeof value.qrDataUrl === "string"
      && /^data:image\/(png|jpeg|gif|webp|svg\+xml);base64,[A-Za-z0-9+/]+=*$/i.test(value.qrDataUrl)));
}

export function isChatState(value: unknown): value is ChatState {
  if (!record(value) || value.schemaVersion !== 1 || !["native", "openwrt", "mock"].includes(String(value.source))
    || (value.serviceStatus !== "ready" && value.serviceStatus !== "waiting")
    || (value.serviceMessage !== null && typeof value.serviceMessage !== "string")
    || (value.browserSocketPresent !== undefined && typeof value.browserSocketPresent !== "boolean")
    || !hasFlags(value, ["connected", "enabled", "online", "thinking"])
    || !count(value.updatedAtEpochSeconds) || !isModel(value.model) || !isRules(value.rules)) return false;
  const { qq, usage, persona, contacts, directory, messages, logs } = value;
  return record(qq) && ["offline", "waiting", "online"].includes(String(qq.phase))
    && hasText(qq, ["accountName", "accountId"]) && (value.login === null || isLogin(value.login))
    && record(persona) && hasText(persona, ["name", "summary", "voice", "boundaries"])
    && record(contacts) && hasText(contacts, ["groups", "friends"])
    && record(usage) && count(usage.received) && count(usage.sent) && count(usage.tokens)
    && (usage.lastActivityEpochSeconds === null || count(usage.lastActivityEpochSeconds))
    && (usage.today === undefined || (record(usage.today)
      && ["received","sent","automatic","tokens","privateReceived","groupReceived"].every(key => count((usage.today as Record<string, unknown>)[key]))
      && Array.isArray(usage.today.hourly) && usage.today.hourly.length === 24 && usage.today.hourly.every(count)))
    && Array.isArray(directory) && directory.every(item => record(item) && kind(item.kind) && hasText(item, ["name", "id"]))
    && (value.mediaLibrary === undefined || (Array.isArray(value.mediaLibrary) && value.mediaLibrary.length <= 40
      && value.mediaLibrary.every(a => record(a) && isChatMediaId(a.id) && hasText(a, ["name","description"])
        && ["image","sticker","reference"].includes(String(a.kind)) && count(a.bytes) && a.bytes <= CHAT_IMAGE_BYTES)))
    && Array.isArray(messages) && messages.every(item => record(item) && kind(item.kind)
      && (item.direction === "incoming" || item.direction === "outgoing")
      && hasText(item, ["id", "targetId", "text", "createdAt"])
      && (item.senderName === undefined || typeof item.senderName === "string")
      && (item.segments === undefined || (Array.isArray(item.segments) && item.segments.every(isChatMessageSegment))))
    && Array.isArray(logs) && logs.every(item => record(item) && hasText(item, ["message", "createdAt", "level"]));
}
export function isChatAttachment(value: unknown): value is ChatAttachment {
  if (!record(value)) return false;
  if (value.type === "face") return typeof value.id === "string" && /^(?:0|[1-9]\d{0,4})$/.test(value.id);
  if (value.type === "library") return isChatMediaId(value.id);
  if (value.type !== "image" && value.type !== "sticker") return false;
  if (value.mediaId !== undefined) return isChatMediaId(value.mediaId) && value.dataUrl === undefined;
  if (typeof value.dataUrl !== "string" || value.dataUrl.length > 32 + 4 * Math.ceil(CHAT_IMAGE_BYTES / 3)) return false;
  const match = /^data:image\/(?:png|jpeg|gif|webp);base64,([A-Za-z0-9+/]+)(={0,2})$/.exec(value.dataUrl);
  if (!match) return false;
  const encodedLength = match[1].length + match[2].length;
  return encodedLength % 4 === 0 && encodedLength * 3 / 4 - match[2].length <= CHAT_IMAGE_BYTES;
}
export function isChatSendRequest(value: unknown): value is ChatSendRequest {
  const id = (value: unknown) => typeof value === "string" && /^[1-9]\d{0,19}$/.test(value);
  return record(value) && kind(value.kind) && id(value.accountId) && id(value.targetId)
    && typeof value.text === "string" && Array.from(value.text).length <= 4000
    && (value.attachment === undefined ? value.text.trim().length > 0 : isChatAttachment(value.attachment));
}
