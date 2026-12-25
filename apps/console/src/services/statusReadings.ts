import type { ChatState, ManagedServiceState, SystemCondition, SystemSnapshot, SystemStatusSnapshot, WorldStatus } from "@elysium/os-contracts";
import { t } from "./locale";

type Status = SystemStatusSnapshot;
type Reading = { id: string; label: string; value: string; condition: SystemCondition };
export type WorldReading = Pick<WorldStatus, "active" | "enabled" | "safeMode" | "mode">;
export type ChatReading = Pick<ChatState, "serviceStatus" | "online" | "connected"> & { phase: ChatState["qq"]["phase"] };

// Do not retain account identifiers, sessions, messages, log text, profiles or addresses.
export function readWorld({ active, enabled, safeMode, mode }: WorldStatus): WorldReading {
  return { active, enabled, safeMode, mode };
}
export function readChat({ serviceStatus, online, connected, qq }: ChatState): ChatReading {
  return { serviceStatus, online, connected, phase: qq.phase };
}

export function stateLabel(state: ManagedServiceState) {
  return {
    running: t("运行中", "Running"), stopped: t("已停止", "Stopped"),
    notInstalled: t("未安装", "Not installed"), unknown: t("未取得状态", "Unavailable"),
  }[state];
}

export function serviceRows(status?: Status, world?: WorldReading, chat?: ChatReading) {
  const services = status?.services ?? [];
  const modes = { rule: t("规则模式", "Rule mode"), global: t("全局模式", "Global mode"), direct: t("直连模式", "Direct mode") };
  const names: Record<string, string> = {
    network: t("网络管理", "Network manager"), dnsmasq: t("DNS 与地址分配", "DNS and DHCP"),
    firewall: t("防火墙", "Firewall"), odhcpd: t("IPv6 地址服务", "IPv6 leases"),
    "elysium-world": "Elysium World", "elysium-chat": "Elysium Chat",
    "elysium-bili-service": t("哔哩哔哩后台", "Bilibili worker"),
    mwan3: t("多线路调度", "Multi-WAN"), ddns: t("动态域名", "Dynamic DNS"),
    "elysium-networkd": t("网络设置", "Network settings"),
  };
  const primary = ["elysium-world", "elysium-chat", "network", "dnsmasq", "firewall"];
  const ids = [...new Set([...primary, ...services.map(row => row.id)])];
  return ids.map(id => {
    const process = services.find(item => id === item.id);
    const label = names[id] ?? process?.label ?? id;
    let state = process?.state ?? "unknown";
    let detail = "";
    if (id === "elysium-world" && world) {
      if (world.active) {
        state = "running";
        detail = modes[world.mode];
      } else {
        if (!world.enabled && state === "unknown") state = "stopped";
        detail = world.safeMode ? t("安全模式", "Safe mode") : world.enabled
          ? t("已启用，内核未就绪", "Enabled, core not ready") : t("未启用网络接管", "Routing disabled");
      }
    }
    if (id === "elysium-chat" && chat) {
      if (chat.serviceStatus === "ready" || chat.connected) state = "running";
      detail = chat.online && chat.phase === "online" ? t("QQ 已登录", "QQ signed in")
        : chat.phase === "waiting" ? t("QQ 等待登录", "QQ awaiting sign-in")
        : chat.serviceStatus === "waiting" ? t("QQ 环境未就绪", "QQ environment not ready")
        : t("QQ 未登录", "QQ signed out");
    }
    return { id, label, state, detail, primary: primary.includes(id) };
  });
}

export function checkRows(status?: Status, snapshot?: SystemSnapshot): Reading[] {
  if (!status) return [];
  const resources = snapshot?.resources;
  const reported = status.services.filter(row => row.essential);
  const names: Record<string, string> = {
    memory: t("内存", "Memory"), storage: t("存储空间", "Storage"), load: t("1 分钟负载", "1-minute load"),
    network: t("外网 IPv4", "WAN IPv4"), services: t("核心服务", "Core services"),
  };
  const checks: Reading[] = status.checks.map(check => {
    const { id, condition } = check;
    let value = check.detail;
    if (condition === "unknown" || condition === "unavailable") value = t("暂无有效读数", "Reading unavailable");
    else if (id === "memory" || id === "storage") {
      const total = id === "memory" ? resources?.memoryTotalBytes : resources?.storageTotalBytes;
      const used = id === "memory" ? resources?.memoryUsedBytes : resources?.storageUsedBytes;
      const percent = total && used != null && used <= total ? Math.round(100 * used / total) : null;
      value = percent == null ? t(check.detail, condition === "attention" ? "Low capacity" : "Within limits")
        : t("已用 " + percent + "%", percent + "% used");
    } else if (id === "load") {
      value = resources ? resources.loadAverage[0].toFixed(2) : t(check.detail, condition === "healthy" ? "Within limits" : "High load");
    } else if (id === "network") {
      value = condition === "healthy" ? t("已取得地址", "Address assigned")
        : snapshot?.network.ipv4 === "degraded" ? t("地址受限", "Limited address") : t("未取得地址", "No address");
    } else if (id === "services") {
      const count = reported.filter(row => row.state === "running").length;
      value = reported.length ? t(count + " / " + reported.length + " 运行中", count + " / " + reported.length + " running")
        : t("无服务读数", "No service data");
    }
    return { id, label: names[id] ?? check.label, value, condition };
  });
  const dns = status.services.find(row => row.id === "dnsmasq")?.state ?? "unknown";
  if (!checks.some(check => check.id === "dnsmasq")) {
    checks.push({
      id: "dnsmasq", label: t("DNS 与 DHCP 进程", "DNS and DHCP process"), value: stateLabel(dns),
      condition: dns === "running" ? "healthy" : dns === "unknown" ? "unknown" : "attention",
    });
  }
  const internet = snapshot?.network.internet;
  if (internet && internet !== "unknown") checks.push({
    id: "internet", label: t("互联网", "Internet"), condition: internet === "online" ? "healthy" : "attention",
    value: internet === "online" ? t("可访问", "Reachable") : internet === "degraded" ? t("连接受限", "Degraded") : t("未连接", "Offline"),
  });
  const resolver = snapshot?.network.dns;
  if (resolver && resolver !== "unknown") checks.push({
    id: "dns", label: t("域名解析", "DNS resolution"), condition: resolver === "healthy" ? "healthy" : "attention",
    value: resolver === "healthy" ? t("可解析", "Available") : resolver === "degraded" ? t("解析受限", "Degraded") : t("不可用", "Unavailable"),
  });
  return checks;
}

export function eventCategory(category: string) {
  const names: Record<string, string> = {
    management: t("管理操作", "Management"), network: t("网络", "Network"),
    services: t("系统服务", "Services"), security: t("安全", "Security"),
    resources: t("资源", "Resources"), storage: t("存储", "Storage"),
    world: "World", chat: "Chat", system: t("系统", "System"),
  };
  return names[category] ?? t("其他", "Other");
}

export function eventTitle(event: Status["events"][number]) {
  if (event.titleEn) return t(event.title, event.titleEn);
  const legacy: Record<string, string> = {
    network: "Network issue", services: "Service issue", resources: "Memory pressure",
    storage: "Storage issue", security: "Login or authentication issue", system: "Unclassified system issue",
  };
  return t(event.title, legacy[event.category] ?? "Earlier diagnostic event");
}
