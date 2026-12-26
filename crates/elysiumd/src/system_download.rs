//! One controller per admitted download. No global pid, transport or user-supplied URL.
use serde::{Deserialize, Serialize};
use std::{
    collections::VecDeque,
    io,
    sync::{Condvar, Mutex},
    time::{Duration, Instant},
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Control {
    PauseDownload,
    ResumeDownload,
    CancelDownload,
}

#[derive(Clone, Copy, PartialEq, Serialize, Debug)]
#[serde(rename_all = "camelCase")]
enum Phase {
    Connecting,
    Downloading,
    Paused,
    Cancelling,
    Verifying,
}

#[derive(Clone, Copy, PartialEq, Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub(super) enum Route {
    World,
    Direct,
}

struct Status {
    epoch: u64,
    phase: Phase,
    route: Route,
    received: u64,
    total: Option<u64>,
    samples: VecDeque<(Instant, u64)>,
}

impl Status {
    fn reset(&mut self, route: Route) {
        self.route = route;
        self.samples.clear();
        self.phase = Phase::Connecting;
    }

    fn sample(&mut self, bytes: u64, now: Instant) {
        if bytes < self.received {
            self.samples.clear();
        }
        self.received = bytes;
        if self
            .samples
            .back()
            .is_none_or(|(at, _)| now.duration_since(*at) >= Duration::from_millis(250))
        {
            self.samples.push_back((now, bytes));
        }
        while self.samples.len() > 1
            && now.duration_since(self.samples[1].0) >= Duration::from_secs(4)
        {
            self.samples.pop_front();
        }
    }

    fn rate(&self, now: Instant) -> Option<u64> {
        let &(at, start) = self.samples.front()?;
        let elapsed = now.duration_since(at).as_millis();
        if self.phase != Phase::Downloading || elapsed < 500 {
            return None;
        }
        if self
            .samples
            .back()
            .is_some_and(|(last, _)| now.duration_since(*last) >= Duration::from_secs(5))
        {
            return Some(0);
        }
        Some(((self.received - start) as u128 * 1000 / elapsed) as u64)
    }
}

pub(crate) struct Download {
    status: Mutex<Status>,
    wake: Condvar,
}

pub(super) struct Attempt<'a> {
    download: &'a Download,
    epoch: u64,
    pub route: Route,
}

impl Attempt<'_> {
    pub fn interrupted(&self) -> bool {
        self.download.status.lock().unwrap().epoch != self.epoch
    }

    pub fn record(&self, bytes: u64) {
        let mut state = self.download.status.lock().unwrap();
        if state.epoch == self.epoch {
            state.phase = Phase::Downloading;
            state.sample(bytes, Instant::now());
        } else {
            // Last write before the worker noticed pause. Resume at this offset.
            state.received = bytes;
        }
    }
}

impl Download {
    pub(crate) fn new() -> Self {
        Self {
            status: Mutex::new(Status {
                epoch: 0,
                phase: Phase::Connecting,
                route: Route::World,
                received: 0,
                total: None,
                samples: VecDeque::new(),
            }),
            wake: Condvar::new(),
        }
    }

    pub(crate) fn control(&self, command: Control) -> bool {
        let mut s = self.status.lock().unwrap();
        match (command, s.phase) {
            (Control::PauseDownload, Phase::Connecting | Phase::Downloading) => {
                s.phase = Phase::Paused
            }
            (Control::ResumeDownload, Phase::Paused) => s.reset(Route::World),
            (Control::CancelDownload, Phase::Connecting | Phase::Downloading | Phase::Paused) => {
                s.phase = Phase::Cancelling
            }
            _ => return false,
        }
        s.epoch += 1;
        self.wake.notify_all();
        true
    }

    pub(crate) fn cancelled(&self) -> bool {
        self.status.lock().unwrap().phase == Phase::Cancelling
    }

    pub(crate) fn describe(&self, task: &mut serde_json::Value) {
        let s = self.status.lock().unwrap();
        let rate = s.rate(Instant::now());
        let eta = s
            .total
            .zip(rate.filter(|n| *n > 0))
            .map(|(total, speed)| total.saturating_sub(s.received).div_ceil(speed));
        task["transfer"] = serde_json::json!({
            "phase":s.phase, "route":s.route, "bytesPerSecond":rate, "etaSeconds":eta
        });
        if let Some(total) = s.total {
            task["totalBytes"] = total.into();
            task["downloadedBytes"] = s.received.min(total).into();
        }
    }

    pub(super) fn begin(&self, total: u64, direct: bool) {
        let mut s = self.status.lock().unwrap();
        s.total = Some(total);
        if direct {
            s.route = Route::Direct;
        }
    }

    fn ready(&self) -> io::Result<std::sync::MutexGuard<'_, Status>> {
        let s = self
            .wake
            .wait_while(self.status.lock().unwrap(), |s| s.phase == Phase::Paused)
            .unwrap();
        if s.phase == Phase::Cancelling {
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        Ok(s)
    }

    pub(super) fn verifying(&self) -> io::Result<()> {
        let mut s = self.ready()?;
        s.phase = Phase::Verifying;
        s.received = s.total.unwrap_or_default();
        Ok(())
    }

    // A pause closes the current connection. The generation also detects a rapid
    // pause/resume between two worker polls, even if the phase already changed.
    pub(super) fn transfer<T>(
        &self,
        mut run: impl FnMut(&Attempt<'_>) -> io::Result<T>,
    ) -> io::Result<T> {
        loop {
            let attempt = {
                let s = self.ready()?;
                Attempt {
                    download: self,
                    epoch: s.epoch,
                    route: s.route,
                }
            };
            let result = run(&attempt);
            let mut s = self.ready()?;
            if s.epoch != attempt.epoch {
                continue;
            }
            if s.route == Route::World
                && result
                    .as_ref()
                    .is_err_and(|e| e.kind() == io::ErrorKind::ConnectionAborted)
            {
                s.reset(Route::Direct);
                continue;
            }
            return result;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Control::*;

    #[test]
    fn pause_survives_fast_resume_and_cancel_wakes_waiter() {
        let d = Download::new();
        d.begin(200, false);
        let mut calls = 0;
        d.transfer(|a| {
            calls += 1;
            if calls == 1 {
                a.record(25);
                assert!(d.control(PauseDownload));
                assert!(!d.control(PauseDownload));
                assert!(d.control(ResumeDownload));
                assert!(a.interrupted());
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            assert_eq!(a.route, Route::World);
            Ok(())
        })
        .unwrap();
        assert_eq!(calls, 2);
        assert!(d.control(PauseDownload));
        std::thread::scope(|scope| {
            let blocked = scope.spawn(|| d.transfer(|_| Ok(())));
            assert!(d.control(CancelDownload));
            assert_eq!(
                blocked.join().unwrap().unwrap_err().kind(),
                io::ErrorKind::Interrupted
            );
        });
        assert!(!d.control(ResumeDownload));
        assert!(d.verifying().is_err());
    }

    #[test]
    fn rate_decays_and_verification_cannot_be_cancelled() {
        let d = Download::new();
        d.begin(1024, false);
        let now = Instant::now();
        {
            let mut s = d.status.lock().unwrap();
            s.phase = Phase::Downloading;
            s.sample(0, now);
            s.sample(512, now + Duration::from_secs(2));
            assert_eq!(s.rate(now + Duration::from_secs(2)), Some(256));
            assert_eq!(s.rate(now + Duration::from_secs(7)), Some(0));
        }
        d.verifying().unwrap();
        assert!(!d.control(CancelDownload));
    }

    #[test]
    fn only_transport_failure_uses_direct_fallback() {
        let d = Download::new();
        let mut calls = vec![];
        d.transfer(|a| {
            calls.push(a.route);
            if a.route == Route::World {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(calls, [Route::World, Route::Direct]);
        let d = Download::new();
        let err = d
            .transfer::<()>(|a| {
                assert_eq!(a.route, Route::World);
                Err(io::ErrorKind::InvalidData.into())
            })
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
