import { computed, onActivated, onDeactivated, reactive, ref, type ComputedRef } from "vue";
import { GatewayHttpError } from "./authGateway";
import {
  appJobs, cancelAppJobs, repositories, requestAppUpdate,
  type AppId, type AppJob, type AppUpdate, type AppUpdateAction,
} from "./appUpdateGateway";
import { updateFailure } from "./appUpdateFeedback";

export type UpdateCard = {
  busy?: AppUpdateAction;
  update?: AppUpdate;
  installed?: boolean;
  error?: ReturnType<typeof updateFailure>;
  job?: AppJob;
  cancelling?: boolean;
};
const apps = Object.keys(repositories) as AppId[];

export function useAppUpdates(
  preview: boolean, missing: ComputedRef<boolean>, sessionExpired: () => void, refreshStatus: () => void,
) {
  const cards = reactive<Record<AppId, UpdateCard>>({ world: {}, chat: {} });
  const mode = ref<"loading" | "queue" | "legacy">("loading");
  const unavailable = ref(false);
  const enabled = (app: AppId) => !(preview || (app === "world" && missing.value));
  const ready = computed(() => mode.value !== "loading" && !unavailable.value);
  const available = computed(() => apps.filter(app => {
    const card = cards[app];
    return enabled(app) && !card.busy && !card.update?.pendingRestart
      && !["unsupported", "permission"].includes(card.error?.code ?? "");
  }));
  const offers = computed(() => available.value.filter(app => cards[app].update?.offer && !cards[app].error));
  const checking = computed(() => apps.some(app => cards[app].busy === "check"));
  const readingVersions = computed(() => apps.some(app => cards[app].busy === "read"));
  const installing = computed(() => apps.some(app => cards[app].busy === "install"));
  const inBackground = computed(() => apps.some(app => {
    const job = cards[app].job;
    return job?.action === "install" && !["done", "failed", "cancelled"].includes(job.phase);
  }));
  let visit = 0, revision = 0;
  let active = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const posting = new Set<AppId>();

  function expired(error: unknown) {
    if (error instanceof GatewayHttpError && error.status === 401) {
      sessionExpired();
      return true;
    }
    return false;
  }

  function fail(card: UpdateCard, error: NonNullable<UpdateCard["error"]>) {
    card.error = error;
    card.busy = undefined;
    card.installed = false;
    card.cancelling = false;
    // A failed recheck may preserve historical status, never an actionable offer.
    if (error.action === "check" && card.update && error.code !== "pending_restart") {
      if (card.update.offer) card.update = { ...card.update, state: "installed", offer: null };
    } else if (error.action === "install" && card.update
      && ["activation_failed", "service_restore_failed"].includes(error.code)) {
      card.update = { ...card.update, state: "installed", offer: null };
    } else card.update = undefined;
  }

  // Per-app reads are local. Only a gateway without the jobs API uses legacy writes.
  async function single(app: AppId, action: AppUpdateAction) {
    const card = cards[app], selected = card.update?.offer;
    const generation = visit;
    const recheckService = action === "read" && card.error?.action === "install";
    card.busy = action;
    card.error = undefined;
    card.installed = false;
    if (recheckService) refreshStatus();
    try {
      const result = await requestAppUpdate(app, action, selected?.id);
      if (cards[app] !== card || generation !== visit || card.busy !== action) return;
      if (action === "install" && result.version !== selected?.version) throw new Error("Unexpected installed version");
      card.update = result;
      card.installed = action === "install" && !result.pendingRestart;
    } catch (error) {
      if (cards[app] === card && generation === visit && card.busy === action && !expired(error)) {
        fail(card, updateFailure(action, error));
      }
    } finally {
      if (cards[app] === card && generation === visit) {
        if (card.busy === action) card.busy = undefined;
        if (action === "install" && active) refreshStatus();
      }
    }
  }

  // A persisted check describes the local version when it ran. Before offering
  // that result on a new visit, compare it with the installed version again.
  async function reconcile(app: AppId) {
    const card = cards[app], job = card.job;
    const prior = card.update;
    card.busy = "read";
    if (!card.error) card.update = undefined;
    try {
      const current = await requestAppUpdate(app, "read");
      if (cards[app] !== card || job !== card.job) return;
      const same = prior && prior.os === current.os && prior.builtin === current.builtin
        && prior.pendingRestart === current.pendingRestart && prior.version === current.version;
      card.update = same ? prior : current;
      if (!same) card.installed = false;
    } catch (error) {
      if (cards[app] === card && job === card.job && !expired(error)) {
        card.installed = false;
        card.error ??= updateFailure("read", error);
      }
    } finally {
      if (cards[app] === card && job === card.job) card.busy = undefined;
    }
  }

  // A returning browser only has the queue snapshot. Read the stable local
  // version once without ever replacing a running job with a "read" state.
  async function readDuringInstall(card: UpdateCard, job: AppJob) {
    const current = () => cards[job.app] === card && card.job?.jobId === job.jobId && card.busy === "install";
    try {
      const installed = await requestAppUpdate(job.app, "read");
      if (current()) card.update = installed;
    } catch (error) {
      // Older gateways can return app_busy while switching versions.
      if (current()) expired(error);
    }
  }

  function apply(job: AppJob, initial = false) {
    const card = cards[job.app];
    const newJob = card.job?.jobId !== job.jobId;
    if (!newJob && card.job?.phase === job.phase) {
      if ((job.phase === "downloading" || job.phase === "cancelling")
        && (card.job.downloadedBytes !== job.downloadedBytes
        || card.job.totalBytes !== job.totalBytes)) card.job = job;
      return;
    }
    const wasInstalling = card.busy === "install";
    card.job = job;
    card.error = undefined;
    card.installed = false;
    card.cancelling = job.phase === "cancelling";
    if (job.phase === "failed") {
      fail(card, { action: job.action, code: job.error! });
    } else if (job.phase === "done") {
      card.busy = undefined;
      card.cancelling = false;
      card.update = job.result!;
      card.installed = job.action === "install" && !card.update.pendingRestart;
    } else if (job.phase === "cancelled") {
      card.busy = undefined;
      card.cancelling = false;
      card.installed = false;
    } else {
      card.busy = job.action;
      if (newJob && !card.update && job.action === "install") void readDuringInstall(card, job);
    }
    if (wasInstalling && !card.busy) refreshStatus();
    if (!card.busy && (initial || job.phase === "failed" && job.action === "install")) void reconcile(job.app);
  }

  function schedule() {
    clearTimeout(timer);
    if (!active || document.hidden || posting.size || mode.value === "legacy") return;
    if (unavailable.value || checking.value || installing.value) {
      timer = setTimeout(sync, unavailable.value ? 4000 : 1000);
    }
  }

  // A poll started before a newer submission cannot overwrite it. Never replay
  // a write after a lost response. Read the router's queue to reconcile instead.
  async function sync() {
    if (!active || preview || posting.size || mode.value === "legacy") return;
    clearTimeout(timer);
    const token = ++revision;
    const initial = mode.value === "loading";
    try {
      const jobs = await appJobs();
      if (token !== revision) return;
      mode.value = "queue";
      unavailable.value = false;
      for (const job of jobs) apply(job, initial);
      for (const app of apps) {
        if (jobs.some(job => job.app === app)) continue;
        const card = cards[app];
        if (card.busy === "install" || card.busy === "check") {
          card.job = undefined;
          fail(card, { action: card.busy, code: "job_missing" });
        } else if (card.job && !card.busy) {
          card.job = undefined;
          void single(app, "read");
        }
      }
    } catch (error) {
      if (token !== revision || expired(error)) return;
      if (initial && error instanceof GatewayHttpError && error.status === 404) {
        mode.value = "legacy";
        unavailable.value = false;
      } else unavailable.value = true;
    }
    if (initial) {
      for (const app of apps) {
        const card = cards[app];
        if (enabled(app) && !card.update && !card.busy && !card.error) void single(app, "read");
      }
    }
    schedule();
  }

  async function run(action: AppUpdateAction, selected: AppId[]) {
    if (!ready.value || !selected.length || selected.some(app => !available.value.includes(app)
      || (action === "install" && !offers.value.includes(app)))) return;
    if (action === "read" || mode.value === "legacy") {
      if (selected.length === 1) await single(selected[0], action);
      return;
    }
    const request = action === "check"
      ? { action, apps: selected.map(app => ({ app })) } as const
      : { action, apps: selected.map(app => ({ app, id: cards[app].update!.offer!.id })) } as const;
    const generation = visit;
    ++revision;
    clearTimeout(timer);
    for (const app of selected) {
      posting.add(app);
      Object.assign(cards[app], { busy: action, error: undefined, installed: false });
    }
    try {
      const jobs = await appJobs(request);
      if (generation !== visit) return;
      for (const job of jobs) if (selected.includes(job.app)) apply(job);
    } catch (error) {
      if (generation !== visit || expired(error)) return;
      for (const app of selected) fail(cards[app], updateFailure(action, error));
      unavailable.value = true;
    } finally {
      if (generation === visit) {
        for (const app of selected) posting.delete(app);
        if (unavailable.value) void sync();
        else schedule();
      }
    }
  }

  const cancellable = new Set<AppJob["phase"]>(["queued", "checking", "downloading", "verifying", "waiting"]);
  async function cancel(app: AppId) {
    const card = cards[app], job = card.job;
    if (!ready.value || !job || job.action !== "install" || !cancellable.has(job.phase) || card.cancelling) return;
    const generation = visit;
    card.cancelling = true;
    card.error = undefined;
    clearTimeout(timer);
    try {
      const jobs = await cancelAppJobs([{ app, jobId: job.jobId }]);
      if (generation !== visit) return;
      for (const current of jobs) if (current.app === app) apply(current);
    } catch (error) {
      if (generation === visit && !expired(error)) card.error = updateFailure("cancel", error);
    } finally {
      if (generation === visit) {
        card.cancelling = false;
        if (active && !document.hidden) schedule();
      }
    }
  }

  function resume() {
    if (!document.hidden) void sync();
    else clearTimeout(timer);
  }
  onActivated(() => {
    active = true;
    if (preview) return;
    document.addEventListener("visibilitychange", resume);
    if (mode.value === "legacy") {
      for (const app of apps) if (enabled(app) && !cards[app].busy) void single(app, "read");
    } else void sync();
  });
  onDeactivated(() => {
    active = false;
    document.removeEventListener("visibilitychange", resume);
    clearTimeout(timer);
    ++revision;
    if (mode.value !== "legacy") {
      ++visit;
      posting.clear();
      mode.value = "loading";
    }
    for (const app of apps) {
      if (mode.value !== "legacy" || cards[app].busy !== "install") cards[app] = {};
    }
  });
  return { cards, mode, ready, available, offers, checking, readingVersions, inBackground, unavailable, run, cancel, sync };
}
