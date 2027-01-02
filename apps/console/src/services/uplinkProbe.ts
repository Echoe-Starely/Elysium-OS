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
    combined: t("正在双路测速", "Measuring both sessions"), restoring: t("正在清理临时拨号", "Removing the temporary session"),
    finished: t("检测结束", "Test finished"),
  }[phase];
}

export function probeResult(task: UplinkProbe) {
  switch (task.outcome) {
    case "verified": return t("本次已验证 2 路同时在线，未测试更多路数。", "Two simultaneous sessions verified. No additional sessions were tested.");
    case "displaced": return t("检测时原线路掉线，未能保持两路同时在线。", "The original session dropped during the test. Both sessions could not stay online.");
    case "rejected": return t("未能在规定时间内验证 2 路同时在线。", "Could not verify two simultaneous sessions in time.");
    case "cancelled": return t("已停止检测。", "Test stopped.");
    default: return t("检测未完成，请检查线路状态。", "Test incomplete. Check the original connection.");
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
  let closed = false;
  let nextRead = 0;
  function accept(value: UplinkProbe) {
    if (task.value?.id !== value.id) {
      cancelling.value = undefined;
      error.value = "";
    }
    task.value = value;
    unavailable.value = false;
    uncertain.value = false;
    nextRead = active.value ? 0 : Date.now() + 10_000;
  }
  const poll = createVisiblePoller({
    intervalMs: 1_200,
    enabled: () => !closed && !operation.value && visible() && Date.now() >= nextRead,
    read: () => gateway.readProbe(), accept,
    failed: () => { unavailable.value = true; nextRead = Date.now() + 3000; },
  });
  function refresh() {
    nextRead = 0;
    return poll.refresh();
  }
  async function send(action: "start" | "cancel", request: () => Promise<UplinkProbe>) {
    if (closed || operation.value) return;
    operation.value = action;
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
    task, active, locked, operation, unavailable, error, cancelling, refresh,
    mount() { poll.start(); void refresh(); },
    invalidate() { poll.invalidate(); },
    dispose() { closed = true; poll.stop(); },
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
