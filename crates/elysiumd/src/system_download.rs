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
    SwitchToWorld,
    SwitchToDirect,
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

#[derive(Clone, Copy, Default, Deserialize, PartialEq, Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Route {
    #[default]
    World,
    Direct,
}

struct Status {
    epoch: u64,
    phase: Phase,
    route: Route,
    fixed_channel: bool,
    interrupted: bool,
    received: u64,
    total: Option<u64>,
    samples: VecDeque<(Instant, u64)>,
}

impl Status {
    fn reconnect(&mut self) {
        self.samples.clear();
        self.phase = Phase::Connecting;
    }

    fn switch_route(&mut self, route: Route) -> bool {
        if self.fixed_channel
            || self.route == route
            || matches!(self.phase, Phase::Verifying | Phase::Cancelling)
        {
            return false;
        }
        self.route = route;
        if self.phase != Phase::Paused {
            self.reconnect();
        }
        true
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
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self::with_route(Route::default())
    }

    pub(crate) fn with_route(route: Route) -> Self {
        Self {
            status: Mutex::new(Status {
                epoch: 0,
                phase: Phase::Connecting,
                route,
                fixed_channel: false,
                interrupted: false,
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
            (Control::ResumeDownload, Phase::Paused) => s.reconnect(),
            (Control::SwitchToWorld, _) if s.switch_route(Route::World) => {}
            (Control::SwitchToDirect, _) if s.switch_route(Route::Direct) => {}
            (Control::CancelDownload, Phase::Connecting | Phase::Downloading | Phase::Paused) => {
                s.phase = Phase::Cancelling
            }
            _ => return false,
        }
        s.interrupted = false;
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
        if s.interrupted {
            task["transfer"]["interrupted"] = true.into();
        }
        if let Some(total) = s.total {
            task["totalBytes"] = total.into();
            task["downloadedBytes"] = s.received.min(total).into();
        }
    }

    // The installed development channel uses uclient-fetch with proxying disabled.
    pub(super) fn use_fixed_channel(&self) {
        let mut s = self.status.lock().unwrap();
        s.fixed_channel = true;
        s.route = Route::Direct;
    }

    pub(super) fn begin(&self, total: u64) {
        self.status.lock().unwrap().total = Some(total);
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

    // A pause or route change closes the current connection. The generation also
    // detects rapid changes between two worker polls, even back to the same route.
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
            // Keep the partial file and its lock until the user resumes or cancels.
            // No network error may silently change a selected route.
            if s.received > 0
                && result
                    .as_ref()
                    .is_err_and(|e| e.kind() == io::ErrorKind::ConnectionAborted)
            {
                s.phase = Phase::Paused;
                s.interrupted = true;
                self.wake.notify_all();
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
        d.begin(200);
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
        d.begin(1024);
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
        assert!(!d.control(SwitchToDirect));
    }

    fn snapshot(d: &Download) -> serde_json::Value {
        let mut task = serde_json::json!({});
        d.describe(&mut task);
        task
    }

    #[test]
    fn neither_route_falls_back_on_a_failed_connection() {
        assert_eq!(Route::default(), Route::World);
        for route in [Route::World, Route::Direct] {
            let d = Download::with_route(route);
            let mut attempts = 0;
            let error = d
                .transfer::<()>(|a| {
                    attempts += 1;
                    assert_eq!(attempts, 1);
                    assert_eq!(a.route, route);
                    Err(io::ErrorKind::ConnectionAborted.into())
                })
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
            assert_eq!(snapshot(&d)["transfer"]["route"], serde_json::json!(route));
        }
    }

    #[test]
    fn manual_switch_reconnects_and_resume_keeps_the_selected_route() {
        let d = Download::new();
        d.begin(64);
        let mut attempts = 0;
        d.transfer(|a| {
            attempts += 1;
            match attempts {
                1 => {
                    assert_eq!(a.route, Route::World);
                    assert!(!d.control(SwitchToWorld));
                    a.record(32);
                    assert!(d.control(SwitchToDirect));
                    let task = snapshot(&d);
                    assert_eq!(task["downloadedBytes"], 32);
                    assert_eq!(task["transfer"]["route"], "direct");
                    assert_eq!(task["transfer"]["phase"], "connecting");
                    assert!(d.status.lock().unwrap().samples.is_empty());
                }
                2 => {
                    assert_eq!(a.route, Route::Direct);
                    assert!(d.control(PauseDownload));
                    assert!(d.control(ResumeDownload));
                }
                3 => {
                    assert_eq!(a.route, Route::Direct);
                    assert!(d.control(SwitchToWorld));
                }
                4 => {
                    assert_eq!(a.route, Route::World);
                    return Ok(());
                }
                _ => panic!("unexpected retry"),
            }
            assert!(a.interrupted());
            Err(io::ErrorKind::ConnectionAborted.into())
        })
        .unwrap();
        assert_eq!(attempts, 4);
    }

    #[test]
    fn interrupted_body_waits_for_explicit_resume_even_after_switching() {
        for switch in [false, true] {
            let d = Download::with_route(Route::Direct);
            d.begin(64);
            std::thread::scope(|scope| {
                let worker = scope.spawn(|| {
                    let mut attempts = 0;
                    d.transfer(|a| {
                        attempts += 1;
                        if attempts == 1 {
                            assert_eq!(a.route, Route::Direct);
                            a.record(24);
                            return Err(io::ErrorKind::ConnectionAborted.into());
                        }
                        assert_eq!(attempts, 2);
                        Ok(a.route)
                    })
                });
                let (state, _) = d
                    .wake
                    .wait_timeout_while(d.status.lock().unwrap(), Duration::from_secs(3), |s| {
                        !s.interrupted
                    })
                    .unwrap();
                drop(state);
                let interrupted = snapshot(&d);
                let switched = switch && d.control(SwitchToWorld);
                let before_resume = snapshot(&d);
                let resumed = d.control(ResumeDownload);
                if !resumed {
                    d.control(CancelDownload);
                }
                let route = worker.join().unwrap().unwrap();
                assert_eq!(interrupted["downloadedBytes"], 24);
                assert_eq!(interrupted["transfer"]["phase"], "paused");
                assert_eq!(interrupted["transfer"]["route"], "direct");
                assert_eq!(interrupted["transfer"]["interrupted"], true);
                assert_eq!(switched, switch);
                assert_eq!(before_resume["transfer"]["phase"], "paused");
                assert_eq!(
                    before_resume["transfer"].get("interrupted").is_none(),
                    switch
                );
                assert!(resumed);
                assert_eq!(route, if switch { Route::World } else { Route::Direct });
                assert!(snapshot(&d)["transfer"].get("interrupted").is_none());
            });
        }
    }

    #[test]
    fn storage_and_invalid_data_errors_do_not_pause_or_retry() {
        for kind in [io::ErrorKind::StorageFull, io::ErrorKind::InvalidData] {
            let d = Download::new();
            let error = d
                .transfer::<()>(|a| {
                    a.record(32);
                    Err(kind.into())
                })
                .unwrap_err();
            assert_eq!(error.kind(), kind);
        }
    }

    #[test]
    fn fixed_channel_stays_direct_and_cancelling_rejects_switches() {
        let d = Download::new();
        d.use_fixed_channel();
        assert!(d.control(PauseDownload));
        assert!(!d.control(SwitchToWorld));
        assert!(d.control(ResumeDownload));
        assert!(!d.control(SwitchToWorld));
        assert_eq!(snapshot(&d)["transfer"]["route"], "direct");

        let d = Download::new();
        assert!(d.control(CancelDownload));
        assert!(!d.control(SwitchToDirect));
    }
}
