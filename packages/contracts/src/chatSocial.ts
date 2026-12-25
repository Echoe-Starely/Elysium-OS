export interface ChatApplication {
  id: string; kind: "friend" | "group"; userId: string; groupId: string; comment: string; status: "pending" | "unconfirmed";
}
export interface ChatMember { id: string; nickname: string; card: string; role: string }
export interface ChatHistoryEntry {
  sourceSession: string; messageId: string; personId: string; displayName: string; direction: "incoming" | "outgoing"; time: number; text: string; truncated: boolean;
}
export interface ChatPageResult<T> { items: T[]; offset: number; total: number; nextOffset: number | null }
export interface ChatMemberPage extends ChatPageResult<ChatMember> { partial: boolean; version: string }
export type ChatHistoryPage = ChatPageResult<ChatHistoryEntry>;
export interface ChatGroupCard { id: string; qr: string }

function object(value: unknown): value is Record<string, unknown> { return value !== null && typeof value === "object"; }
function natural(value: unknown): value is number { return typeof value === "number" && Number.isSafeInteger(value) && value >= 0; }
function strings(item: Record<string,unknown>, keys: string[]) { return keys.every(k => typeof item[k] === "string"); }
export function isChatInbox(value: unknown): value is {items: ChatApplication[]} {
  return object(value) && Array.isArray(value.items) && value.items.every(row => object(row) && strings(row,["id","userId","groupId","comment"])
    && (row.kind === "friend" || row.kind === "group") && (row.status === "pending" || row.status === "unconfirmed"));
}
function page<T>(value: unknown, item: (row: unknown) => boolean): value is ChatPageResult<T> {
  return object(value) && natural(value.total) && natural(value.offset) && (value.nextOffset === null || natural(value.nextOffset))
    && Array.isArray(value.items) && value.items.every(item);
}
export function isChatMemberPage(value: unknown): value is ChatMemberPage {
  return object(value) && typeof value.version === "string" && typeof value.partial === "boolean" &&
    page<ChatMember>(value,row => object(row) && strings(row,["id","nickname","card","role"]));
}
export function isChatHistoryPage(value: unknown): value is ChatHistoryPage {
  return page<ChatHistoryEntry>(value, row => object(row) && strings(row,["sourceSession","messageId","personId","displayName","text"])
    && natural(row.time) && typeof row.truncated === "boolean" && (row.direction === "incoming" || row.direction === "outgoing"));
}
export function isChatGroupCard(value: unknown): value is ChatGroupCard {
  return object(value) && typeof value.id === "string" && typeof value.qr === "string" && value.qr.startsWith("data:image/svg+xml;base64,");
}
export function isChatClearResult(value: unknown): value is {removed: number} { return object(value) && natural(value.removed); }
