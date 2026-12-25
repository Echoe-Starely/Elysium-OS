use super::{CpuTimes, cpu_usage_percent, parse_cpu_stat};
use crate::contract::CPU_USAGE_WINDOW_SECONDS;
use std::collections::VecDeque;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(CPU_USAGE_WINDOW_SECONDS as u64);
const STEP: Duration = Duration::from_secs(1);
const MAX_GAP: Duration = Duration::from_secs(2);
static STARTED: OnceLock<()> = OnceLock::new();
static LATEST: Mutex<Option<(Instant, f64)>> = Mutex::new(None);

fn read_counters() -> Option<CpuTimes> {
    let mut line = String::new();
    BufReader::new(File::open("/proc/stat").ok()?)
        .read_line(&mut line)
        .ok()?;
    parse_cpu_stat(&line)
}

#[derive(Default)]
struct Window {
    samples: VecDeque<(Instant, CpuTimes)>,
}

impl Window {
    fn record(&mut self, at: Instant, counters: Option<CpuTimes>) -> Option<f64> {
        let Some(end) = counters else {
            self.samples.clear();
            return None;
        };
        if let Some(&(previous_at, previous)) = self.samples.back()
            && (at <= previous_at
                || at - previous_at > MAX_GAP
                || cpu_usage_percent(previous, end).is_none())
        {
            self.samples.clear();
        }
        self.samples.push_back((at, end));
        let cutoff = at.checked_sub(WINDOW)?;
        while self.samples.get(1).is_some_and(|sample| sample.0 <= cutoff) {
            self.samples.pop_front();
        }
        let &(left_at, left) = self.samples.front()?;
        if left_at > cutoff {
            return None;
        }
        let &(right_at, right) = self.samples.get(1)?;
        // The worker follows monotonic one-second deadlines. Account for wakeup
        // jitter at the five-second boundary before differencing cumulative ticks.
        let offset = (cutoff - left_at).as_nanos();
        let span = (right_at - left_at).as_nanos();
        let boundary = |a: u64, b: u64| a + (((b - a) as u128 * offset) / span) as u64;
        let start = CpuTimes {
            total: boundary(left.total, right.total),
            idle: boundary(left.idle, right.idle),
        };
        cpu_usage_percent(start, end)
    }
}

pub(in crate::provider) fn start() {
    STARTED.get_or_init(|| {
        if !cfg!(target_os = "linux") {
            return;
        }
        if let Err(error) = thread::Builder::new()
            .name("cpu-observation".into())
            .spawn(|| {
                let mut window = Window::default();
                let first = read_counters();
                let mut deadline = Instant::now();
                window.record(deadline, first);
                loop {
                    deadline += STEP;
                    thread::sleep(deadline.saturating_duration_since(Instant::now()));
                    let counters = read_counters();
                    let at = Instant::now();
                    let value = window.record(at, counters);
                    *LATEST.lock().unwrap_or_else(|e| e.into_inner()) =
                        value.map(|percent| (at, percent));
                    if deadline + STEP <= at {
                        deadline = at;
                    }
                }
            })
        {
            eprintln!("CPU monitoring unavailable: {error}");
        }
    });
}

pub(super) fn average() -> Option<f64> {
    if STARTED.get().is_some() {
        let reading = *LATEST.lock().ok()?;
        return reading
            .filter(|(at, _)| at.elapsed() < MAX_GAP)
            .map(|(_, percent)| percent);
    }
    // The standalone --snapshot command has no daemon history. Observe its
    // own full interval. HTTP workers use the already-started collector above.
    let before = read_counters()?;
    thread::sleep(WINDOW);
    cpu_usage_percent(before, read_counters()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ticks(total: u64, idle: u64) -> Option<CpuTimes> {
        Some(CpuTimes { total, idle })
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "takes one real five-second Linux CPU window"]
    fn live_sampler_matches_an_independent_five_second_proc_stat_read() {
        let began = Instant::now();
        let before = read_counters().unwrap();
        start();
        assert_eq!(average(), None);
        assert!(began.elapsed() < STEP);
        let observed = loop {
            thread::sleep(Duration::from_millis(40));
            if let Some(percent) = average() {
                break percent;
            }
            assert!(began.elapsed() < WINDOW + Duration::from_secs(4));
        };
        let reference = cpu_usage_percent(before, read_counters().unwrap()).unwrap();
        let elapsed = began.elapsed().as_secs_f64();
        // The reference observation starts before the collector and ends on a poll.
        let tolerance = 1.0 + 100.0 * (elapsed - WINDOW.as_secs_f64()).abs() / elapsed;
        assert!(elapsed >= WINDOW.as_secs_f64() && (observed - reference).abs() <= tolerance);
        eprintln!("rolling CPU {observed:.1}%, independent {reference:.1}% over {elapsed:.2}s");
    }

    #[test]
    fn rolling_cpu_averages_ticks_across_five_full_seconds_and_rotates() {
        let start = Instant::now();
        let mut window = Window::default();
        for i in 0..5 {
            assert_eq!(
                window.record(start + STEP * i, ticks(i as u64 * 100, i as u64 * 100)),
                None
            );
        }
        // Four seconds idle followed by a one-second burst across all CPUs.
        assert_eq!(window.record(start + WINDOW, ticks(500, 400)), Some(20.0));
        assert_eq!(window.record(start + STEP * 6, ticks(600, 400)), Some(40.0));
        for i in 7..36 {
            let _ = window.record(start + STEP * i, ticks(i as u64 * 100, 400));
        }
        assert_eq!(window.samples.len(), 6);
    }

    #[test]
    fn rolling_cpu_accepts_deadline_jitter_at_either_side_of_the_cutoff() {
        let start = Instant::now();
        let mut window = Window::default();
        for ms in [0, 1001, 2000, 2999, 4001, 5000, 5999, 7001] {
            let value = window.record(start + Duration::from_millis(ms), ticks(ms * 10, ms * 7));
            assert_eq!(value, (ms >= 5000).then_some(30.0));
        }
    }

    #[test]
    fn rolling_cpu_discards_read_errors_delayed_samples_and_counter_resets() {
        let mut window = Window::default();
        let start = Instant::now();
        for i in 0..=5 {
            let _ = window.record(
                start + STEP * i,
                ticks(1000 + i as u64 * 50, 800 + i as u64 * 10),
            );
        }
        assert_eq!(window.record(start + STEP * 9, ticks(1450, 890)), None);
        assert_eq!(window.samples.len(), 1);
        assert_eq!(window.record(start + STEP * 10, ticks(5, 1)), None);
        assert_eq!(window.samples.len(), 1);
        assert_eq!(window.record(start + STEP * 11, None), None);
        assert!(window.samples.is_empty());
        for i in 12..=17 {
            assert_eq!(
                window.record(start + STEP * i, ticks(i as u64 * 100, 0)),
                (i == 17).then_some(100.0)
            );
        }
    }
}
