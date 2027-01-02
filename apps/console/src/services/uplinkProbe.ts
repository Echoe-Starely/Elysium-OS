import { computed, ref } from "vue";
import type { UplinkProbe, UplinkProbeSpeed, UplinkRuntimeSnapshot } from "@elysium/os-contracts";
import { t } from "./language";
import type { UplinkProbeGateway } from "./networkGateway";
import { createVisiblePoller } from "./visiblePoller";

export function probeEligibility(snapshot: UplinkRuntimeSnapshot | undefined, portId: string, dirty: boolean) {
  if (dirty) return t("请先应用或放弃待保存的网络更改。", "Apply or discard your network edits first.");
  const line = snapshot?.uplinks[0];
  if (snapshot?.uplinks.length !== 1 || snapshot.policy || line?.stableHardwareId !== portId
    || line.interfaceName !== "wan" || line.connection !== "pppoe") {
    return t("仅可检测已保存的单条宽带拨号线路。", "Testing requires one saved PPPoE connection.");
  }
  if (line.state !== "online" || !line.ipv4Address) {
    return t("请等待原线路连接成功后再检测。", "Wait for the original connection to come online before testing.");
  }
  return "";
}

export function probePhase(phase: UplinkProbe["phase"]) {
  return {
    idle: "", preparing: t("正在检查原线路", "Checking the original connection"),
    baseline: t("正在单路测速", "Measuring one session"), dialing: t("正在建立第二路拨号", "Starting a second session"),
    checking: t("正在验证两路能否同时在线", "Checking both sessions together"),
    combined: t("正在双路测速", "Measuring both sessions"), restoring: t("正在清理临时拨号并检查主线上网状态", "Removing the temporary session and checking internet access on the primary"),
    finished: t("检测结束", "Test finished"),
  }[phase];
}

export function probeResult(task: UplinkProbe) {
  switch (task.outcome) {
    case "verified": return t("本次已验证 2 路能同时上网。", "Two simultaneous sessions verified.");
    case "displaced": return t("检测时主线连接异常，已停止测试。请保持单拨，避免再次断网。", "The primary connection was disrupted. Testing stopped. Keep one session to avoid another interruption.");
    case "rejected": return t("第二路未能连上。运营商可能拒绝了重复拨号，也可能是连接超时。请保持单拨，避免反复尝试。", "The second session failed. Your provider may have rejected a second login, or it may have timed out. Keep one session and avoid repeated attempts.");
    case "cancelled": return t("已停止检测。", "Test stopped.");
    default: return t("未能确认两路都能上网。请保持单拨，先检查主线。", "Could not confirm internet access on both sessions. Keep one session and check the primary connection.");
  }
}

export function permitMatches(task: UplinkProbe | undefined, snapshot: UplinkRuntimeSnapshot | undefined, portId: string) {
  return !!task && task.stableHardwareId === portId && task.phase === "finished" && task.outcome === "verified"
    && task.primaryOnline && task.restored && !!task.secondaryIp && (task.permitSeconds ?? 0) > 0
    && !probeEligibility(snapshot, portId, false) && snapshot?.uplinks[0]?.ipv4Address === task.primaryIp;
}

export function dialApplyError(reason: unknown) {
  switch (reason instanceof Error ? reason.message : "") {
    case "a recent successful dual PPPoE check on the same primary connection is required":
      return t("检测结果已失效。请检查主线，确认网络空闲后再检测。", "The test result is no longer valid. Check the primary connection and test again when the network is idle.");
    case "secondary PPPoE failed; restored primary configuration":
      return t("第二路连接失败，已恢复主线配置。请保持单拨。", "The second session failed. Primary settings restored. Keep one session.");
    case "secondary PPPoE failed; waiting for primary internet":
      return t("第二路连接失败，尚未确认主线能上网。请先查看主线状态，暂勿重试。", "The second session failed. Internet access on the primary is unconfirmed. Check the connection before retrying.");
    case "remove additional PPPoE sessions before changing the primary connection":
      return t("请先移除所有副拨并应用更改，再调整主线。", "Remove all extra sessions and apply before changing the primary connection.");
    default:
      return t("未能确认多拨设置是否生效。请先核对当前线路，暂勿重试。", "Could not confirm the session settings. Check the current connections before retrying.");
  }
}

export function speedComparison(single: UplinkProbeSpeed | null, dual: UplinkProbeSpeed | null) {
  const signed = new Intl.NumberFormat("en-US", {
    signDisplay: "exceptZero", useGrouping: false, minimumFractionDigits: 2, maximumFractionDigits: 2,
  });
  return (["downloadMbps", "uploadMbps"] as const).map(key => {
    // Subtract the two displayed rates in integer hundredths of a Mbps.
    const before = single && Math.round(single[key] * 100);
    const after = dual && Math.round(dual[key] * 100);
    const change = before != null && after != null ? after - before : null;
    return {
      label: key === "downloadMbps" ? t("下载", "Download") : t("上传", "Upload"),
      before: before == null ? "—" : (before / 100).toFixed(2), after: after == null ? "—" : (after / 100).toFixed(2),
      delta: change === null ? "—" : signed.format(change / 100),
      percentage: change !== null && before ? signed.format(change * 100 / before) + "%" : "",
    };
  });
}

export function createProbeController(gateway: UplinkProbeGateway, visible: () => boolean) {
  const task = ref<UplinkProbe>();
  const operation = ref<"start" | "cancel" | null>(null);
  const unavailable = ref(false);
  const error = ref("");
  const cancelling = ref<number>();
  const active = computed(() => !!task.value && task.value.phase !== "idle" && task.value.phase !== "finished");
  const uncertain = ref(false);
  const locked = computed(() => active.value || !!operation.value || uncertain.value);
  const permitId = ref<number>();
  let expiry: ReturnType<typeof setTimeout> | undefined;
  function clearPermit() {
    clearTimeout(expiry);
    permitId.value = undefined;
  }
  let closed = false;
  let nextRead = 0;
  function accept(value: UplinkProbe) {
    if (task.value?.id !== value.id) {
      cancelling.value = undefined;
      error.value = "";
    }
    task.value = value;
    clearPermit();
    // Only use the router's remaining lifetime. Its clock may differ from the browser's.
    if (value.permitSeconds && value.phase === "finished" && value.outcome === "verified") {
      permitId.value = value.id;
      expiry = setTimeout(clearPermit, value.permitSeconds * 1000);
    }
    unavailable.value = false;
    uncertain.value = false;
    nextRead = active.value ? 0 : Date.now() + 10_000;
  }
  const poll = createVisiblePoller({
    intervalMs: 1_200,
    enabled: () => !closed && !operation.value && visible() && Date.now() >= nextRead,
    read: () => gateway.readProbe(), accept,
    failed: () => { clearPermit(); unavailable.value = true; nextRead = Date.now() + 3000; },
  });
  function refresh() {
    nextRead = 0;
    return poll.refresh();
  }
  async function send(action: "start" | "cancel", request: () => Promise<UplinkProbe>) {
    if (closed || operation.value) return;
    operation.value = action;
    clearPermit();
    poll.invalidate();
    error.value = "";
    try {
      const reply = await request();
      if (closed) return;
      accept(reply);
      if (action === "cancel") cancelling.value = reply.id;
    } catch {
      // A missing HTTP reply does not prove that the router rejected the operation.
      // Read the device state before allowing another start. Never replay the POST.
      uncertain.value = true;
      unavailable.value = true;
      error.value = action === "start" ? t("未能确认检测已启动，请核对线路状态。", "Could not confirm the start. Check the connection.")
        : t("未能确认停止请求，请查看最新进度。", "Could not confirm the stop request. Check the latest status.");
    } finally {
      operation.value = null;
      if (!closed && uncertain.value) void refresh();
    }
  }
  return {
    task, active, locked, operation, unavailable, error, cancelling, refresh, permitId, clearPermit,
    mount() { poll.start(); void refresh(); },
    invalidate() { poll.invalidate(); },
    dispose() { closed = true; clearPermit(); poll.stop(); },
    start(id: string, speedTest: boolean) {
      if (!id || !task.value || locked.value || unavailable.value) return;
      return send("start", () => gateway.startProbe(id, speedTest));
    },
    cancel() {
      const current = task.value;
      if (!current || !active.value || current.phase === "restoring" || cancelling.value === current.id) return;
      return send("cancel", () => gateway.cancelProbe(current.id));
    },
  };
}
