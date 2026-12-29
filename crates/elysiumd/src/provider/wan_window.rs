use super::{
    NetworkCounters, SYS_CLASS_NET_PATH, network_rates, optional_command_json,
    read_network_counters,
};
use crate::contract::{TrafficHistory, TrafficPoint};
use serde_json::Value;
use std::collections::VecDeque;
use std::ffi::OsStr;
use std::fs;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const INTERVAL: Duration = Duration::from_secs(5);
const MAX_GAP: Duration = Duration::from_secs(7);
static STARTED: OnceLock<()> = OnceLock::new();
const HISTORY_MS: u64 = 300_000;
// Five minutes at five-second intervals, including the left drawing boundary.
const MAX_POINTS: usize = 61;
static MONITOR: Mutex<Monitor> = Mutex::new(Monitor::new());

#[path = "wan_live.rs"]
mod live;
pub(in crate::provider) use live::traffic;

#[derive(Clone)]
pub(super) struct Link {
    logical: &'static str,
    device: String,
    ifindex: u32,
    uptime: u64,
    at: Instant,
}

impl Link {
    fn same_session(&self, other: &Self) -> bool {
        if self.logical != other.logical
            || self.device != other.device
            || self.ifindex != other.ifindex
        {
            return false;
        }
        let (older, newer) = if self.at <= other.at {
            (self, other)
        } else {
            (other, self)
        };
        // netifd reports the age of this logical connection in whole seconds.
        // A new lease/session can reuse both the device name and kernel index.
        newer
            .uptime
            .checked_sub(older.uptime)
            .is_some_and(|age| age.abs_diff((newer.at - older.at).as_secs()) <= 1)
    }
}

fn selected<'a>(
    wan: Option<&'a Value>,
    wan6: Option<&'a Value>,
) -> Option<(&'static str, &'a str, u64)> {
    [("wan", wan), ("wan6", wan6)]
        .into_iter()
        .find_map(|(logical, status)| {
            let status = status?;
            if !status.get("up")?.as_bool()? {
                return None;
            }
            let device = ["l3_device", "device"].into_iter().find_map(|key| {
                let name = status.get(key)?.as_str()?;
                (Path::new(name).file_name() == Some(OsStr::new(name))).then_some(name)
            })?;
            Some((logical, device, status.get("uptime")?.as_u64()?))
        })
}

pub(super) fn active_link(wan: Option<&Value>, wan6: Option<&Value>) -> Option<Link> {
    let (logical, device, uptime) = selected(wan, wan6)?;
    let ifindex = interface_index(device)?;
    Some(Link {
        logical,
        device: device.to_owned(),
        ifindex,
        uptime,
        at: Instant::now(),
    })
}

fn interface_index(device: &str) -> Option<u32> {
    fs::read_to_string(Path::new(SYS_CLASS_NET_PATH).join(device).join("ifindex"))
        .ok()?
        .trim()
        .parse()
        .ok()
}

#[derive(Clone)]
pub(super) struct Sample {
    link: Link,
    counters: NetworkCounters,
    at: Instant,
}

fn sample(link: Link) -> Option<Sample> {
    let counters = read_network_counters(&link.device)?;
    if interface_index(&link.device)? != link.ifindex {
        return None;
    }
    Some(Sample {
        link,
        counters,
        at: Instant::now(),
    })
}

fn observe() -> Option<Sample> {
    // A single bounded netifd snapshot keeps dual-stack aliases and their
    // underlay out of the same byte count.
    let dump = optional_command_json("ubus", &["-t", "1", "call", "network.interface", "dump"])?;
    let interfaces = dump.get("interface")?.as_array()?;
    let find = |name| {
        interfaces
            .iter()
            .find(|row| row.get("interface").and_then(Value::as_str) == Some(name))
    };
    sample(active_link(find("wan"), find("wan6"))?)
}

struct Reading {
    link: Link,
    end: Instant,
    mbps: (f64, f64),
    elapsed: Duration,
}

impl Reading {
    fn between(before: &Sample, after: &Sample) -> Option<Self> {
        Self::measure(before, after, INTERVAL, MAX_GAP)
    }

    fn measure(
        before: &Sample,
        after: &Sample,
        minimum: Duration,
        maximum: Duration,
    ) -> Option<Self> {
        let elapsed = after.at.checked_duration_since(before.at)?;
        if elapsed < minimum
            || elapsed > maximum
            || before.link.uptime == 0
            || !before.link.same_session(&after.link)
        {
            return None;
        }
        Some(Self {
            link: after.link.clone(),
            end: after.at,
            elapsed,
            mbps: network_rates(before.counters, after.counters, elapsed.as_secs_f64())?,
        })
    }

    fn for_link(&self, link: &Link, now: Instant) -> Option<(f64, f64)> {
        (now.checked_duration_since(self.end)? < MAX_GAP && self.link.same_session(link))
            .then_some(self.mbps)
    }
}

#[derive(Default)]
struct Window {
    before: Option<Sample>,
}

#[derive(Default)]
struct Monitor {
    latest: Option<Reading>,
    recorded_at: Option<Instant>,
    points: VecDeque<TrafficPoint>,
}

fn epoch_ms() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_millis()
        .try_into()
        .ok()
}

impl Monitor {
    const fn new() -> Self {
        Self {
            latest: None,
            recorded_at: None,
            points: VecDeque::new(),
        }
    }

    fn same_clock(&self, at: Instant, unix_ms: u64) -> bool {
        let (Some(last_at), Some(last)) = (self.recorded_at, self.points.back()) else {
            return true;
        };
        unix_ms
            .checked_sub(last.time_unix_ms)
            .is_some_and(|wall_ms| {
                u128::from(wall_ms).abs_diff(at.saturating_duration_since(last_at).as_millis())
                    <= 2000
            })
    }

    fn record(&mut self, reading: Option<Reading>, at: Instant, unix_ms: Option<u64>) {
        self.record_bounded(reading, at, unix_ms, MAX_POINTS);
    }

    fn record_bounded(
        &mut self,
        reading: Option<Reading>,
        at: Instant,
        unix_ms: Option<u64>,
        capacity: usize,
    ) {
        self.latest = reading;
        let Some(unix_ms) = unix_ms else {
            self.points.clear();
            self.recorded_at = None;
            return;
        };
        let same_clock = self.same_clock(at, unix_ms)
            && self.points.back().is_none_or(|p| p.time_unix_ms < unix_ms);
        if !same_clock {
            self.points.clear();
        }
        let rates = self.latest.as_ref().filter(|_| same_clock).map(|r| r.mbps);
        self.recorded_at = Some(at);
        self.points.push_back(TrafficPoint {
            time_unix_ms: unix_ms,
            download_mbps: rates.map(|r| r.0),
            upload_mbps: rates.map(|r| r.1),
        });
        // Keep at most one predecessor to clip a real segment at the left edge.
        let start = unix_ms.saturating_sub(HISTORY_MS);
        while self.points.len() > capacity
            || self.points.get(1).is_some_and(|p| p.time_unix_ms <= start)
        {
            self.points.pop_front();
        }
    }

    fn history(&self, now: Instant, unix_ms: u64) -> TrafficHistory {
        let mut points = Vec::new();
        if self.same_clock(now, unix_ms) {
            let oldest = unix_ms.saturating_sub(HISTORY_MS + MAX_GAP.as_millis() as u64);
            points.extend(
                self.points
                    .iter()
                    .filter(|p| p.time_unix_ms >= oldest && p.time_unix_ms <= unix_ms)
                    .cloned(),
            );
        }
        TrafficHistory {
            as_of_unix_ms: unix_ms,
            points,
        }
    }
}

impl Window {
    fn record(&mut self, next: Option<Sample>) -> Option<Reading> {
        let previous = std::mem::replace(&mut self.before, next);
        Reading::between(previous.as_ref()?, self.before.as_ref()?)
    }
}

pub(in crate::provider) fn start() {
    STARTED.get_or_init(|| {
        if !cfg!(target_os = "linux") {
            return;
        }
        if let Err(error) = thread::Builder::new()
            .name("wan-observation".into())
            .spawn(live::run)
        {
            eprintln!("WAN monitoring unavailable: {error}");
        }
    });
}

pub(super) fn standalone_baseline(link: Option<&Link>) -> Option<Sample> {
    if STARTED.get().is_some() {
        return None;
    }
    sample(link?.clone())
}

pub(super) fn observation(
    link: Option<&Link>,
    standalone: Option<Sample>,
) -> (Option<(f64, f64)>, Option<TrafficHistory>) {
    if let Some(before) = standalone {
        // The standalone command normally spends this interval collecting CPU.
        thread::sleep(INTERVAL.saturating_sub(before.at.elapsed()));
        let rate = observe()
            .and_then(|after| Reading::between(&before, &after))
            .map(|r| r.mbps);
        return (rate, None);
    }
    if STARTED.get().is_none() {
        return (None, None);
    }
    let monitor = MONITOR.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    let rate = monitor
        .latest
        .as_ref()
        .and_then(|reading| reading.for_link(link?, now));
    (rate, epoch_ms().map(|ms| monitor.history(now, ms)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn point(at: Instant, uptime: u64, rx: u64, tx: u64) -> Sample {
        Sample {
            link: Link {
                logical: "wan",
                device: "pppoe-wan".into(),
                ifindex: 8,
                uptime,
                at,
            },
            at,
            counters: NetworkCounters {
                received_bytes: rx,
                transmitted_bytes: tx,
            },
        }
    }

    #[test]
    fn ring_slides_across_five_minutes_without_browser_requests() {
        let start = Instant::now();
        let mut window = Window::default();
        let mut monitor = Monitor::default();
        for sec in (0..=1200).step_by(5) {
            let at = start + Duration::from_secs(sec);
            let sample = point(at, 100 + sec, sec * 1_000_000, sec * 500_000);
            monitor.record(window.record(Some(sample)), at, Some(sec * 1000));
            if sec >= 300 {
                let history = monitor.history(at, sec * 1000);
                assert_eq!(history.points.len(), 61);
                assert_eq!(
                    history.points.first().unwrap().time_unix_ms,
                    (sec - 300) * 1000
                );
                assert_eq!(history.points.last().unwrap().download_mbps, Some(8.0));
            }
        }
        let end = start + Duration::from_secs(1200);
        let stale = monitor.history(end + Duration::from_secs(310), 1_510_000);
        assert!(stale.points.is_empty());
    }

    #[test]
    fn redial_and_clock_changes_do_not_join_unrelated_windows() {
        let start = Instant::now();
        let mut window = Window::default();
        let mut monitor = Monitor::default();
        for (sec, uptime, unix_ms) in [
            (0, 50, 60_000),
            (5, 55, 65_000),
            (10, 2, 70_000),
            (15, 7, 75_000),
        ] {
            let at = start + Duration::from_secs(sec);
            monitor.record(
                window.record(Some(point(at, uptime, sec * 125_000, 10))),
                at,
                Some(unix_ms),
            );
        }
        assert_eq!(
            monitor
                .points
                .iter()
                .map(|p| p.download_mbps)
                .collect::<Vec<_>>(),
            [None, Some(1.0), None, Some(1.0)]
        );
        let at = start + Duration::from_secs(20);
        assert!(monitor.history(at, 40_000).points.is_empty());
        monitor.record(
            window.record(Some(point(at, 12, 20 * 125_000, 10))),
            at,
            Some(40_000),
        );
        assert_eq!(monitor.points.len(), 1);
        assert_eq!(monitor.points[0].download_mbps, None);
        let next = at + INTERVAL;
        monitor.record(
            window.record(Some(point(next, 17, 25 * 125_000, 10))),
            next,
            Some(45_000),
        );
        assert_eq!(monitor.points[1].download_mbps, Some(1.0));
    }

    #[test]
    fn read_failure_requires_two_fresh_samples_to_resume() {
        let now = Instant::now();
        let mut window = Window::default();
        let samples = |seconds, rx| {
            Some(point(
                now + Duration::from_secs(seconds),
                100 + seconds,
                rx,
                300,
            ))
        };
        assert!(window.record(samples(0, 100)).is_none());
        assert!(window.record(samples(5, 200)).is_some());
        assert!(window.record(None).is_none());
        assert!(window.record(samples(15, 80_000_000)).is_none());
        assert_eq!(
            window.record(samples(20, 85_000_000)).unwrap().mbps,
            (8.0, 0.0)
        );
    }

    #[test]
    fn five_second_window_counts_bursts_between_requests_and_uses_actual_time() {
        let now = Instant::now();
        let first = point(now, 100, 700, 400);
        let second = point(now + Duration::from_millis(5500), 105, 5_500_700, 1_375_400);
        let reading = Reading::between(&first, &second).unwrap();
        assert_eq!(reading.mbps, (8.0, 2.0));
        assert_eq!(
            reading.for_link(&second.link, second.at + Duration::from_secs(4)),
            Some((8.0, 2.0))
        );
        assert_eq!(reading.for_link(&second.link, second.at + MAX_GAP), None);
        let idle = point(second.at + INTERVAL, 110, 5_500_700, 1_375_400);
        assert_eq!(Reading::between(&second, &idle).unwrap().mbps, (0.0, 0.0));
    }

    #[test]
    fn rejects_replaced_interfaces_counter_resets_redials_and_late_samples() {
        let now = Instant::now();
        let before = point(now, 10, 500, 400);
        let next = || point(now + INTERVAL, 15, 50_000, 40_000);
        let mut after = next();
        after.link.ifindex += 1;
        assert!(Reading::between(&before, &after).is_none());
        after = next();
        after.link.device = "eth1".into();
        assert!(Reading::between(&before, &after).is_none());
        after = next();
        after.link.logical = "wan6";
        assert!(Reading::between(&before, &after).is_none());
        after = next();
        after.link.uptime = 2;
        assert!(Reading::between(&before, &after).is_none());
        after = next();
        after.counters.transmitted_bytes = 0;
        assert!(Reading::between(&before, &after).is_none());
        assert!(
            Reading::between(&before, &point(now + MAX_GAP + INTERVAL, 22, 500, 400)).is_none()
        );
        assert!(
            Reading::between(
                &before,
                &point(now + Duration::from_millis(250), 10, 500, 400)
            )
            .is_none()
        );
    }

    #[test]
    fn selects_only_the_active_wan_l3_device_and_falls_back_to_ipv6() {
        let ppp = json!({"up":true,"l3_device":"pppoe-wan","device":"eth0","uptime":10});
        let v6 = json!({"up":true,"device":"eth1.2","uptime":11});
        let down = json!({"up":false,"device":"eth2","uptime":5});
        assert_eq!(
            selected(Some(&ppp), Some(&v6)),
            Some(("wan", "pppoe-wan", 10))
        );
        assert_eq!(
            selected(Some(&down), Some(&v6)),
            Some(("wan6", "eth1.2", 11))
        );
        assert_eq!(selected(Some(&down), None), None);
        assert_eq!(selected(None, None), None);
        assert_eq!(
            selected(
                Some(&json!({"up":true,"device":"../eth0","uptime":10})),
                None
            ),
            None
        );
    }
}
