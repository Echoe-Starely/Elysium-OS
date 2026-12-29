//! One device sampler, shared by every browser. The five-second snapshot
//! remains independent of live viewers and keeps its original 61-point API.
use super::{
    Duration, INTERVAL, Instant, MAX_GAP, MONITOR, Monitor, Mutex, OnceLock, Reading, Sample,
    Window, epoch_ms, observe, thread,
};
use crate::contract::LiveTraffic;

const LIVE_INTERVAL: Duration = Duration::from_secs(1);
const LIVE_GAP: Duration = Duration::from_millis(2500);
const VIEWER_TIMEOUT: Duration = Duration::from_secs(4);
const LIVE_POINTS: usize = 301;
static SAMPLER: OnceLock<thread::Thread> = OnceLock::new();
static LIVE: Mutex<Live> = Mutex::new(Live {
    monitor: Monitor::new(),
    requested: None,
});

struct Live {
    monitor: Monitor,
    requested: Option<Instant>,
}

impl Live {
    fn watching(&self, now: Instant) -> bool {
        self.requested
            .is_some_and(|start| now.saturating_duration_since(start) < VIEWER_TIMEOUT)
    }

    fn read(&self, at: Instant, ms: u64, since: Option<u64>) -> LiveTraffic {
        let mut history = self.monitor.history(at, ms);
        // Echo the cursor as an overlap point. After a clock change, reboot
        // or missed window, send a full replacement instead of joining gaps.
        if let Some(cursor) = since
            && let Some(index) = history.points.iter().position(|p| p.time_unix_ms == cursor)
        {
            history.points.drain(..index);
        }
        let interval_ms = history
            .points
            .last()
            .filter(|p| p.download_mbps.is_some())
            .and(self.monitor.latest.as_ref())
            .map(|r| r.elapsed.as_millis() as u64);
        LiveTraffic {
            history,
            interval_ms,
        }
    }
}

pub(in crate::provider) fn traffic(since: Option<u64>) -> Option<LiveTraffic> {
    let sampler = SAMPLER.get()?;
    let mut live = LIVE.lock().unwrap_or_else(|e| e.into_inner());
    let at = Instant::now();
    if !live.watching(at) {
        sampler.unpark();
    }
    live.requested = Some(at);
    Some(live.read(at, epoch_ms()?, since))
}

#[derive(Default)]
struct Sampler {
    previous: Option<Sample>,
    regular: Window,
    last_regular: Option<Instant>,
}

impl Sampler {
    fn record(
        &mut self,
        next: Option<Sample>,
        at: Instant,
        ms: Option<u64>,
        fast: bool,
        live: &mut Monitor,
        regular: &mut Monitor,
    ) {
        let measured = self
            .previous
            .as_ref()
            .zip(next.as_ref())
            .and_then(|(before, after)| {
                Reading::measure(
                    before,
                    after,
                    LIVE_INTERVAL,
                    if fast { LIVE_GAP } else { MAX_GAP },
                )
            });
        // A reset/drop inside a five-second window invalidates that window
        // too, even if the interface name matches again at its endpoint.
        if measured.is_none() {
            self.regular.before = None;
        }
        live.record_bounded(measured, at, ms, LIVE_POINTS);
        if self
            .last_regular
            .is_none_or(|last| at.saturating_duration_since(last) >= INTERVAL)
        {
            regular.record(self.regular.record(next.clone()), at, ms);
            self.last_regular = Some(at);
        }
        self.previous = next;
    }

    fn interval(&self, at: Instant, watching: bool) -> Duration {
        // Finish the current five-second bucket when the last viewer leaves.
        if watching || self.last_regular != Some(at) {
            LIVE_INTERVAL
        } else {
            INTERVAL
        }
    }
}

pub(super) fn run() {
    let _ = SAMPLER.set(thread::current());
    let mut sampler = Sampler::default();
    let mut fast = false;
    loop {
        // No HTTP worker spawns a collector. Never hold a shared lock over ubus.
        let sample = observe();
        let at = sample.as_ref().map_or_else(Instant::now, |s| s.at);
        {
            let mut live = LIVE.lock().unwrap_or_else(|e| e.into_inner());
            let mut regular = MONITOR.lock().unwrap_or_else(|e| e.into_inner());
            sampler.record(
                sample,
                at,
                epoch_ms(),
                fast,
                &mut live.monitor,
                &mut regular,
            );
        }
        let mut slow_window = false;
        loop {
            let watching = LIVE
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .watching(Instant::now());
            let interval = sampler.interval(at, watching);
            slow_window |= interval == INTERVAL;
            let Some(left) = interval.checked_sub(at.elapsed()) else {
                // The first sample on opening may span part of a slow interval.
                fast = !slow_window;
                break;
            };
            thread::park_timeout(left);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Link, NetworkCounters};
    use super::*;

    fn point(at: Instant, sec: u64) -> Sample {
        Sample {
            link: Link {
                logical: "wan",
                device: "eth0".into(),
                ifindex: 9,
                uptime: 100 + sec,
                at,
            },
            counters: NetworkCounters {
                received_bytes: sec * 625,
                transmitted_bytes: sec * 3,
            },
            at,
        }
    }

    #[test]
    fn traffic_two_rates_share_actual_counters_and_preserve_tiny_flows() {
        let start = Instant::now();
        let mut sampler = Sampler::default();
        let mut live = Live {
            monitor: Monitor::new(),
            requested: Some(start),
        };
        let mut regular = Monitor::new();
        for sec in 0..=310 {
            let at = start + Duration::from_secs(sec);
            sampler.record(
                Some(point(at, sec)),
                at,
                Some(sec * 1000),
                true,
                &mut live.monitor,
                &mut regular,
            );
        }
        let end = start + Duration::from_secs(310);
        let full = live.read(end, 310_000, None);
        assert_eq!(full.interval_ms, Some(1000));
        assert_eq!(full.history.points.len(), 301);
        let last = full.history.points.last().unwrap();
        assert_eq!(last.download_mbps, Some(0.005));
        assert_eq!(last.upload_mbps, Some(0.000024));
        assert_eq!(regular.points.len(), 61);
        assert_eq!(regular.points.back().unwrap().download_mbps, Some(0.005));
        assert_eq!(
            live.read(end, 310_000, Some(309_000)).history.points.len(),
            2
        );
        assert_eq!(
            live.read(end, 310_000, Some(310_000)).history.points.len(),
            1
        );
        assert_eq!(
            live.read(end, 310_000, Some(1000)).history.points.len(),
            301
        );
        assert!(!live.watching(end));
        assert_eq!(sampler.interval(end, false), INTERVAL);
        assert_eq!(sampler.interval(end, true), LIVE_INTERVAL);
    }

    #[test]
    fn traffic_missing_delayed_or_replaced_samples_do_not_create_rates() {
        let start = Instant::now();
        let mut sampler = Sampler::default();
        let mut live = Monitor::new();
        let mut regular = Monitor::new();
        for sec in [0, 1, 2, 3, 4, 5, 6, 9, 10] {
            let at = start + Duration::from_secs(sec);
            let mut sample = point(at, sec);
            if sec == 4 {
                sample.link.ifindex += 1;
            }
            sampler.record(
                (sec != 2).then_some(sample),
                at,
                Some(sec * 1000),
                true,
                &mut live,
                &mut regular,
            );
        }
        let valid = live
            .points
            .iter()
            .filter(|p| p.download_mbps.is_some())
            .map(|p| p.time_unix_ms)
            .collect::<Vec<_>>();
        assert_eq!(valid, [1_000, 6_000, 10_000]);
        assert!(regular.points.iter().all(|p| p.download_mbps.is_none()));
    }

    #[test]
    fn traffic_timestamp_and_rate_use_elapsed_time_even_with_jitter() {
        let now = Instant::now();
        let after = now + Duration::from_millis(1250);
        let reading =
            Reading::measure(&point(now, 0), &point(after, 1), LIVE_INTERVAL, LIVE_GAP).unwrap();
        assert_eq!(reading.mbps.0, 0.004);
        let mut live = Live {
            monitor: Monitor::new(),
            requested: None,
        };
        live.monitor.record(Some(reading), after, Some(4500));
        let v = live.read(after, 4500, None);
        assert_eq!(v.interval_ms, Some(1250));
        assert_eq!(v.history.points[0].time_unix_ms, 4500);
        assert_eq!(live.read(after, 3000, None).interval_ms, None);
    }
}
