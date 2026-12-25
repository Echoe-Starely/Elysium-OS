/** Read-only refreshes run serially and only while their page can use them. */
export function createVisiblePoller<T>(options: {
  intervalMs: number;
  enabled: () => boolean;
  read: () => Promise<T>;
  accept: (value: T) => void;
  failed: (error: unknown) => void;
}) {
  let started = false;
  let stopped = false;
  let reading = false;
  let generation = 0;
  let timer: ReturnType<typeof setTimeout> | undefined;

  function schedule() {
    if (started && !stopped) timer = setTimeout(() => void refresh(), options.intervalMs);
  }

  async function refresh() {
    if (!started || stopped || reading) return;
    if (timer !== undefined) clearTimeout(timer);
    timer = undefined;
    if (!options.enabled()) { schedule(); return; }
    reading = true;
    const revision = generation;
    try {
      const value = await options.read();
      if (!stopped && revision === generation && options.enabled()) options.accept(value);
    } catch (error) {
      if (!stopped && revision === generation && options.enabled()) options.failed(error);
    } finally {
      reading = false;
      schedule();
    }
  }

  return {
    start() {
      if (started || stopped) return;
      started = true;
      schedule();
    },
    refresh,
    invalidate() { generation++; },
    stop() {
      stopped = true;
      if (timer !== undefined) clearTimeout(timer);
      timer = undefined;
    },
  };
}
