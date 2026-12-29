import { onActivated, onBeforeUnmount, onDeactivated, onMounted, ref, shallowRef, watch } from "vue";
import type { LiveTraffic } from "@elysium/os-contracts";
import { systemGateway } from "./systemGateway";
import { GatewayHttpError } from "./authGateway";
import { trendWindowMs } from "./trendHistory";

const maxAgeMs = 2500;

export function mergeTraffic(current: LiveTraffic | undefined, incoming: LiveTraffic): LiveTraffic {
  const cursor = current?.points.at(-1);
  if (!current || !cursor || incoming.points[0]?.timeUnixMs !== cursor.timeUnixMs
    || incoming.asOfUnixMs < current.asOfUnixMs) return incoming;
  const cutoff = incoming.asOfUnixMs - trendWindowMs - 7000;
  const points = current.points.slice(0, -1).filter(p => p.timeUnixMs >= cutoff);
  return { ...incoming, points: points.concat(incoming.points).slice(-301) };
}

// Use the device's sample clock to request the next reading just after it is
// due. The local clock can expire a reading, never generate one.
export function nextTrafficRead(age: number) {
  if (age >= maxAgeMs || age < 0) return 1000;
  return Math.max(200, 1080 - age);
}

export function useLiveTraffic(enabled: () => boolean, sessionExpired: () => void) {
  const visible = ref(false);
  const visibility = () => { visible.value = !document.hidden; };
  const start = () => {
    document.addEventListener("visibilitychange", visibility);
    visibility();
  };
  const stop = () => {
    document.removeEventListener("visibilitychange", visibility);
    visible.value = false;
  };
  onMounted(start);
  onActivated(start);
  onDeactivated(stop);
  onBeforeUnmount(stop);

  return watchTraffic(() => enabled() && visible.value, sessionExpired);
}

export function watchTraffic(active: () => boolean, sessionExpired: () => void) {
  const data = shallowRef<LiveTraffic>();
  const state = ref<"waiting" | "ready" | "paused">("waiting");
  const legacy = ref(false);
  watch(active, (running, _, cleanup) => {
    data.value = undefined;
    state.value = "waiting";
    legacy.value = false;
    if (!running) return;
    let stopped = false;
    let request: AbortController | undefined;
    let timer: number | undefined;
    let expire: number | undefined;
    const warmingUntil = performance.now() + maxAgeMs;
    let expiresAt = 0;
    let repeated = false;
    cleanup(() => {
      stopped = true;
      request?.abort();
      window.clearTimeout(timer);
      window.clearTimeout(expire);
    });
    async function read() {
      const started = performance.now();
      const controller = request = new AbortController();
      const timeout = window.setTimeout(() => controller.abort(), 2400);
      let delay = 1000;
      try {
        const since = data.value?.points.at(-1)?.timeUnixMs;
        const incoming = await systemGateway.readTraffic(since, controller.signal);
        if (stopped) return;
        const latest = incoming.points.at(-1);
        const age = latest ? incoming.asOfUnixMs - latest.timeUnixMs : maxAgeMs;
        // Network delay counts towards freshness. Receiving the same cached
        // timestamp again cannot extend the life of a measurement.
        const deadline = started + maxAgeMs - age;
        const sameSample = !!latest && latest.timeUnixMs === since;
        expiresAt = sameSample ? Math.min(deadline, expiresAt) : deadline;
        data.value = mergeTraffic(data.value, incoming);
        window.clearTimeout(expire);
        const now = performance.now();
        const left = expiresAt - now;
        if (left > 0) {
          state.value = "ready";
          expire = window.setTimeout(() => { state.value = "paused"; }, left);
        } else if (state.value !== "waiting" || now >= warmingUntil) {
          state.value = "paused";
        }
        // On entering, the last five-second background sample may already
        // be too old. Let the device wake up without flashing an outage.
        if (state.value === "waiting") delay = 250;
        else if (!sameSample || !repeated) delay = nextTrafficRead(maxAgeMs - left);
        repeated = sameSample;
      } catch (error) {
        if (stopped) return;
        if (error instanceof GatewayHttpError) {
          if (error.status === 404) { legacy.value = true; return; }
          if (error.status === 401 || error.status === 403) {
            data.value = undefined;
            state.value = "paused";
            sessionExpired();
            return;
          }
        }
        if (state.value === "waiting") state.value = "paused";
      } finally {
        window.clearTimeout(timeout);
      }
      if (!stopped) timer = window.setTimeout(read, delay);
    }
    void read();
  }, { flush: "sync", immediate: true });
  return { data, state, legacy };
}
