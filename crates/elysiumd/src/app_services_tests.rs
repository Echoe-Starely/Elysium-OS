//! In-memory procd and control-socket fixtures. No service commands or device I/O.
use super::*;
use Unit::{Bili, Qq, World};

#[derive(Default)]
struct Mock {
    live: Vec<(Unit, i32)>,
    commands: Vec<(Unit, String)>,
    pid: i32,
    no_health: Option<Unit>,
    fail_start: Option<Unit>,
    fail_stop: Option<Unit>,
    previous_peer: Option<i32>,
    changed_profile: bool,
    busy: usize,
    ticks: usize,
}

impl Mock {
    fn running(units: &[Unit]) -> Self {
        Self {
            live: units
                .iter()
                .enumerate()
                .map(|(i, u)| (*u, 20 + i as i32))
                .collect(),
            pid: 50,
            ..Self::default()
        }
    }
    fn has(&self, unit: Unit) -> bool {
        self.live.iter().any(|(u, _)| *u == unit)
    }
}
impl Runtime for Mock {
    fn state(&mut self, unit: Unit) -> Result<State> {
        Ok(self
            .live
            .iter()
            .find(|(u, _)| *u == unit)
            .map_or(State::Absent, |(_, pid)| State::Running(*pid)))
    }
    fn command(&mut self, unit: Unit, args: &[&str]) -> Result<()> {
        self.commands.push((unit, args.join(" ")));
        if args == ["stop"] {
            if self.fail_stop == Some(unit) {
                return Err(FAILED);
            }
            self.live.retain(|(u, _)| *u != unit);
        } else {
            assert_eq!(args, unit.start_args());
            assert_eq!(self.busy, 0, "start before old runner exited");
            if self.fail_start == Some(unit) {
                return Err(FAILED);
            }
            self.pid += 1;
            self.live.push((unit, self.pid));
        }
        Ok(())
    }
    fn exited(&mut self, _: Unit, _: Option<i32>) -> bool {
        if self.busy > 0 {
            self.busy -= 1;
            return false;
        }
        true
    }
    fn health(&mut self, unit: Unit, pid: i32) -> Option<Health> {
        if self.no_health == Some(unit) {
            return None;
        }
        let profile = (unit == World).then(|| {
            if self.changed_profile {
                "other"
            } else {
                "selected"
            }
            .into()
        });
        Some(Health {
            peer: self.previous_peer.unwrap_or(pid + 1000),
            profile,
        })
    }
    fn pause(&mut self) -> bool {
        self.ticks += 1;
        self.ticks <= 8
    }
}

#[test]
fn inactive_services_remain_inactive_on_activation_and_restore() {
    let mut rt = Mock::default();
    for units in [&[World][..], &[Bili, Qq][..]] {
        let plans = snapshot(&mut rt, units).unwrap();
        switch(&plans, &mut rt, false).unwrap();
        switch(&plans, &mut rt, true).unwrap();
    }
    assert!(rt.commands.is_empty());
}

#[test]
fn only_running_chat_components_restart_and_resume_preserves_the_boot_flag() {
    for unit in [Bili, Qq] {
        let mut rt = Mock::running(&[unit, World]);
        let plans = snapshot(&mut rt, &[Bili, Qq]).unwrap();
        rt.busy = 3;
        switch(&plans, &mut rt, false).unwrap();
        assert_eq!(
            rt.commands,
            vec![
                (unit, "stop".into()),
                (
                    unit,
                    if unit == Qq { "start resume" } else { "start" }.into()
                )
            ]
        );
        assert!(rt.has(World) && rt.has(unit));
        assert_eq!(rt.live.len(), 2);
    }
}

#[test]
fn a_missing_or_stale_controller_cannot_confirm_the_installed_code() {
    for case in 0..3 {
        let mut rt = Mock::running(&[World, Bili]);
        let plans = snapshot(&mut rt, &[World]).unwrap();
        match case {
            0 => rt.no_health = Some(World),
            1 => rt.previous_peer = Some(1020),
            _ => rt.changed_profile = true,
        }
        assert_eq!(switch(&plans, &mut rt, false), Err(FAILED));
        assert_eq!(
            rt.commands,
            [(World, "stop".into()), (World, "start".into())]
        );
        rt.no_health = None;
        rt.previous_peer = None;
        rt.changed_profile = false;
        rt.ticks = 0;
        switch(&plans, &mut rt, true).unwrap();
        assert_eq!(rt.commands.len(), 4);
        assert!(rt.commands.iter().all(|(u, _)| *u == World));
        assert_eq!(rt.state(Bili), Ok(State::Running(21)));
    }
}

#[test]
fn a_failed_second_start_restores_both_including_the_now_absent_qq_service() {
    let mut rt = Mock::running(&[Bili, Qq]);
    let plans = snapshot(&mut rt, &[Bili, Qq]).unwrap();
    rt.fail_start = Some(Qq);
    assert_eq!(switch(&plans, &mut rt, false), Err(FAILED));
    assert!(!rt.has(Qq));
    rt.fail_start = None;
    switch(&plans, &mut rt, true).unwrap();
    assert!(rt.has(Bili) && rt.has(Qq));
    assert_eq!(
        &rt.commands[4..],
        &[
            (Bili, "stop".into()),
            (Bili, "start".into()),
            (Qq, "start resume".into())
        ]
    );
}

#[test]
fn restoration_attempts_every_touched_service_even_if_one_fails() {
    let mut rt = Mock::running(&[Bili, Qq]);
    let plans = snapshot(&mut rt, &[Bili, Qq]).unwrap();
    rt.fail_start = Some(Qq);
    assert_eq!(switch(&plans, &mut rt, false), Err(FAILED));
    rt.fail_start = Some(Bili);
    assert_eq!(switch(&plans, &mut rt, true), Err(ROLLBACK));
    assert!(rt.has(Qq) && !rt.has(Bili));
}

#[test]
fn a_busy_stop_never_starts_a_second_runner_or_touches_the_next_unit() {
    for blocked in [true, false] {
        let mut rt = Mock::running(&[Bili, Qq]);
        let plans = snapshot(&mut rt, &[Bili, Qq]).unwrap();
        if blocked {
            rt.fail_stop = Some(Bili);
        } else {
            rt.busy = 100;
        }
        assert_eq!(switch(&plans, &mut rt, false), Err(FAILED));
        assert_eq!(rt.commands, [(Bili, "stop".into())]);
        rt.fail_stop = None;
        rt.busy = 0;
        rt.ticks = 0;
        switch(&plans, &mut rt, true).unwrap();
        assert!(rt.has(Bili));
        assert_eq!(rt.state(Qq), Ok(State::Running(21)));
    }
}

#[test]
fn prepare_refuses_unhealthy_instances_and_drift_precedes_any_restart() {
    let mut rt = Mock::running(&[Bili]);
    rt.no_health = Some(Bili);
    assert!(matches!(snapshot(&mut rt, &[Bili, Qq]), Err(BUSY)));
    rt.no_health = None;
    let plans = snapshot(&mut rt, &[Bili, Qq]).unwrap();
    rt.live.push((Qq, 42));
    assert_eq!(switch(&plans, &mut rt, false), Err(BUSY));
    switch(&plans, &mut rt, true).unwrap();
    assert!(rt.commands.is_empty());
}

#[test]
fn procd_requires_one_unambiguous_instance_and_valid_running_pid() {
    assert_eq!(parse_state(Qq, br#"{}"#), Ok(State::Absent));
    assert_eq!(
        parse_state(Qq, br#"{"elysium-chat":{"instances":[]}}"#),
        Ok(State::Absent)
    );
    assert_eq!(
        parse_state(
            Qq,
            br#"{"elysium-chat":{"instances":{"i":{"running":false}}}}"#
        ),
        Ok(State::Stopped)
    );
    assert_eq!(
        parse_state(
            World,
            br#"{"elysium-world":{"instances":{"i":{"running":true,"pid":420}}}}"#
        ),
        Ok(State::Running(420))
    );
    for raw in [
        r#"[]"#,
        r#"{"elysium-chat":null}"#,
        r#"{"elysium-chat":{"instances":{"i":{"running":true}}}}"#,
        r#"{"elysium-chat":{"instances":{"i":{"running":true,"pid":1}}}}"#,
        r#"{"elysium-chat":{"instances":{"i":{"running":false},"j":{"running":true,"pid":45}}}}"#,
    ] {
        assert_eq!(parse_state(Qq, raw.as_bytes()), Err(BUSY));
    }
}

#[test]
fn probes_accept_offline_accounts_but_not_transport_or_schema_failures() {
    let qq = br#"{"status":200,"body":{"enabled":false,"qq":{"phase":"offline"}}}"#;
    let bili = br#"{"status":200,"body":{"status":"signed_out"}}"#;
    let world = br#"{"result":{"active":"selected","diagnostics":{"nodes":123}}}"#;
    assert!(health_reply(Qq, 345, qq).is_some());
    assert!(health_reply(Bili, 456, bili).is_some());
    assert!(health_reply(World, 567, world).is_some());
    assert!(health_reply(Qq, 456, bili).is_none());
    assert!(health_reply(Bili, 345, qq).is_none());
    assert!(health_reply(World, 567, br#"{"result":{"active":""}}"#).is_none());
    assert!(health_reply(Qq, 345, br#"{"status":503,"body":{"enabled":true}}"#).is_none());
    for unit in [World, Bili, Qq] {
        assert!(health_reply(unit, 345, b"not json").is_none());
        assert!(health_reply(unit, 345, b"{}").is_none());
    }
}

#[test]
fn mock_sockets_confirm_only_the_expected_peer_and_a_complete_passive_reply() {
    let uid = unsafe { libc::geteuid() };
    let pid = std::process::id() as i32;
    let fixtures = [
        (
            World,
            "{\"op\":\"status\"}\n",
            "{\"result\":{\"active\":\"selected\"}}\n",
        ),
        (
            Qq,
            "{\"action\":\"reply-status\",\"data\":{}}\n",
            "{\"status\":200,\"body\":{\"enabled\":false}}\n",
        ),
        (
            Bili,
            "{\"action\":\"bilibili-auth\",\"data\":{\"op\":\"status\"}}\n",
            "{\"status\":200,\"body\":{\"status\":\"signed_out\"}}\n",
        ),
    ];
    for (unit, expected, response) in fixtures {
        let (client, mut server) = UnixStream::pair().unwrap();
        server.write_all(response.as_bytes()).unwrap();
        let reply = exchange_status(client, unit, uid, pid).unwrap();
        assert_eq!(reply.peer, pid);
        let mut request = String::new();
        server.read_to_string(&mut request).unwrap();
        assert_eq!(request, expected);
        let (client, mut server) = UnixStream::pair().unwrap();
        server.write_all(response.trim_end().as_bytes()).unwrap();
        server.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(exchange_status(client, unit, uid, pid).is_none());
        let (client, mut server) = UnixStream::pair().unwrap();
        server.write_all(response.as_bytes()).unwrap();
        assert!(exchange_status(client, unit, uid.wrapping_add(1), pid).is_none());
        if unit != Qq {
            let (client, mut server) = UnixStream::pair().unwrap();
            server.write_all(response.as_bytes()).unwrap();
            assert!(exchange_status(client, unit, uid, pid + 1).is_none());
        }
    }
}
