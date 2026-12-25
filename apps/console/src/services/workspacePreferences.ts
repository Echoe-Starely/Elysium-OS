// UI hints only. Never cache sessions, capabilities, tokens or page data here.
const key = "elysium-os.workspace.v1";
const tabKey = "elysium-os.workspace-tabs.v1";
const worldFoldsKey = "elysium-os.world-group-folds.v1";
export const systemTabs = ["general", "appearance", "security", "time", "updates"];
export const chatQqTabs = [
  { value: "rules", label: "回复规则" },
  { value: "library", label: "素材库" },
  { value: "contacts", label: "联系人" },
  { value: "messages", label: "消息" },
];
export const chatFishTabs = [
  { value: "fish", label: "日记" },
  { value: "fish-settings", label: "养鱼设置" },
];
export const chatWorkspaceTabs = [
  { value: "overview", label: "运行概览" },
  { value: "account", label: "账号登录" },
  { value: "models", label: "模型账户" },
  { value: "persona", label: "人设" },
  { value: "qq", label: "QQ 设置" },
  { value: "fish", label: "养鱼" },
  { value: "usage", label: "用量" },
];
export function chatWorkspaceTab(value: string): string {
  if (chatQqTabs.some(tab => tab.value === value)) return "qq";
  return value === "fish-settings" ? "fish" : value;
}
export const applicationTabs = {
  world: ["home", "dashboard", "rules", "subscriptions", "logs"],
  chat: [...chatWorkspaceTabs.filter(tab => tab.value !== "qq" && tab.value !== "fish"), ...chatQqTabs, ...chatFishTabs].map(tab => tab.value),
};
export type WorkspaceHint = { application:string; opened:string[]; systemTab:string; scrollY:number };
function storage() { return window.sessionStorage; }
export function readWorkspace(): WorkspaceHint | undefined {
  try {
    const value = JSON.parse(storage().getItem(key) ?? "null");
    if (!value || value.version !== 1) return;
    const opened = [...new Set<string>((Array.isArray(value.opened) ? value.opened : []).filter((id:unknown) => id === "world" || id === "chat"))];
    const systemTab = value.systemTab === "backup" ? "updates" : value.systemTab;
    return {
      application:opened.includes(value.application) ? value.application : "console", opened,
      systemTab:systemTabs.includes(systemTab) ? systemTab : "general",
      scrollY:typeof value.scrollY === "number" && Number.isFinite(value.scrollY) ? Math.max(0, Math.min(value.scrollY, 100000)) : 0,
    };
  } catch { return; }
}
export function writeWorkspace(value:WorkspaceHint) {
  try { storage().setItem(key, JSON.stringify({version:1, application:value.application, opened:value.opened, systemTab:value.systemTab, scrollY:value.scrollY})); } catch { /* Optional UI restoration. */ }
}
export function clearWorkspace() {
  try { storage().removeItem(key); storage().removeItem(tabKey); storage().removeItem(worldFoldsKey); } catch { /* Storage can be disabled. */ }
}
export function readApplicationTab(app:keyof typeof applicationTabs):string {
  try {
    const saved = JSON.parse(storage().getItem(tabKey) ?? "{}");
    if (applicationTabs[app].includes(saved?.[app])) return saved[app];
  } catch { /* Use the default tab. */ }
  return applicationTabs[app][0];
}
export function writeApplicationTab(app:keyof typeof applicationTabs, value:string) {
  if (!applicationTabs[app].includes(value)) return;
  try {
    const saved = {world:readApplicationTab("world"), chat:readApplicationTab("chat")};
    storage().setItem(tabKey, JSON.stringify({...saved, [app]:value}));
  } catch { /* Keep navigation working without storage. */ }
}

function readWorldFolds(): Map<string, unknown> {
  try {
    const saved: unknown = JSON.parse(storage().getItem(worldFoldsKey) ?? "null");
    if (saved && typeof saved === "object" && !Array.isArray(saved)) return new Map(Object.entries(saved));
  } catch { /* A corrupt preference can be replaced. */ }
  return new Map();
}

export function readCollapsedWorldGroups(profile: string): Set<string> {
  const groups = readWorldFolds().get(profile);
  return new Set(Array.isArray(groups) ? groups.filter((group): group is string => typeof group === "string") : []);
}

export function writeCollapsedWorldGroups(profile: string, groups: ReadonlySet<string>) {
  try {
    const folds = readWorldFolds();
    if (groups.size) folds.set(profile, [...groups]);
    else folds.delete(profile);
    storage().setItem(worldFoldsKey, JSON.stringify(Object.fromEntries(folds)));
  } catch { /* Manual folds still work on the open page. */ }
}
