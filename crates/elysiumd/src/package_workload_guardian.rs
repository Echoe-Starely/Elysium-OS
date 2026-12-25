//! Independent pidfd watcher for an already admitted, sealed workload.
//! No caller-selected path/PID signaling, execution permit or automatic replay.
use crate::package_workload_handoff::Context;
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{self, Read, Write},
    os::{fd::AsRawFd, unix::net::UnixStream},
    time::Duration,
};

fn read_byte(channel: &mut UnixStream) -> io::Result<u8> {
    channel.set_read_timeout(Some(Duration::from_secs(1)))?;
    let mut byte = [0];
    channel.read_exact(&mut byte)?;
    Ok(byte[0])
}
fn watch_owner(
    owner: File,
    mut channel: UnixStream,
    mut disarm: impl FnMut() -> io::Result<()>,
    cleanup: impl FnOnce() -> io::Result<Value>,
) -> io::Result<Value> {
    if std::fs::read_link(format!("/proc/self/fd/{}", owner.as_raw_fd()))?.as_os_str()
        != "anon_inode:[pidfd]"
    {
        return Err(io::Error::other("guardian owner handle not pidfd"));
    }
    for fd in [owner.as_raw_fd(), channel.as_raw_fd()] {
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    channel.set_write_timeout(Some(Duration::from_secs(1)))?;
    // The owner may exit before readiness is sent. A broken control channel
    // must never bypass pidfd observation and cleanup of its admitted workload.
    let connected = channel.write_all(b"R").is_ok();
    let mut polling = [
        libc::pollfd {
            fd: owner.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: if connected { channel.as_raw_fd() } else { -1 },
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    let mut disarm_refusals = 0u64;
    loop {
        let result = unsafe { libc::poll(polling.as_mut_ptr(), 2, -1) };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if polling[0].revents & libc::POLLIN != 0 {
            return Ok(
                json!({"ownerDeathConfirmedByPidfd":true,"disarmRefusals":disarm_refusals,"cleanup":cleanup()?,"canExecute":false}),
            );
        }
        if polling[0].revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
            return Err(io::Error::other("invalid guardian pidfd poll"));
        }
        if polling[1].revents != 0 {
            if read_byte(&mut channel).ok() == Some(b'D') {
                // Normal disarm requires a kernel proof, not just a message.
                if disarm().is_ok() {
                    channel.write_all(b"D")?;
                    return Ok(
                        json!({"normalDisarm":true,"disarmRefusals":disarm_refusals,"canExecute":false}),
                    );
                }
                // Refuse an early/invalid disarm without losing protection if
                // the owner dies immediately afterwards. A live owner can retry.
                disarm_refusals = disarm_refusals.saturating_add(1);
                if channel.write_all(b"F").is_err() {
                    polling[1].fd = -1;
                }
                continue;
            }
            polling[1].fd = -1;
        }
    }
}
/// Run only in the independent trusted observer process, outside the workload.
/// On owner death, stop the original pinned workload and verify its quiescence.
/// A normal disarm is acknowledged only after original frozen/empty verification.
pub fn watch(owner: File, channel: UnixStream, context: Context) -> io::Result<Value> {
    context.verify_observer()?;
    watch_owner(
        owner,
        channel,
        || context.observe_stopped(),
        || {
            let proof = context.stop_owned()?;
            context.observe_stopped()?;
            drop(proof);
            Ok(
                json!({"scope":"persistedFrozenEmptyWorkload","pinnedIdentityVerified":true,
            "kernelQuiescent":true,"allGroupsRemoved":false,"canExecute":false}),
            )
        },
    )
}

/// Internal inherited-handle protocol, dispatched before starting server threads.
/// Root plus sealed admission/kernel identity is required; no path/PID input.
pub fn receive_inherited(arguments: &[String]) -> std::io::Result<serde_json::Value> {
    use std::{
        fs::File,
        io,
        os::{
            fd::{AsRawFd, OwnedFd},
            unix::net::UnixStream,
        },
    };
    if unsafe { libc::geteuid() } != 0
        || arguments.len() != 7
        || !crate::package_transaction::fingerprint(&arguments[0])
    {
        return Err(io::Error::other("internal guardian protocol required"));
    }
    let [owner, channel, transport, parent, worker, payload]: [File; 6] =
        crate::package_inherited_handles::duplicate(&arguments[1..])?;
    let mut socket_type = 0i32;
    let mut type_len = std::mem::size_of_val(&socket_type) as libc::socklen_t;
    let mut address: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut address_len = std::mem::size_of_val(&address) as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            channel.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut socket_type as *mut i32).cast(),
            &mut type_len,
        )
    } != 0
        || type_len as usize != std::mem::size_of_val(&socket_type)
        || socket_type != libc::SOCK_STREAM
        || unsafe {
            libc::getsockname(
                channel.as_raw_fd(),
                (&mut address as *mut libc::sockaddr_storage).cast(),
                &mut address_len,
            )
        } != 0
        || i32::from(address.ss_family) != libc::AF_UNIX
    {
        return Err(io::Error::other("guardian channel must be a Unix stream"));
    }
    let channel = UnixStream::from(OwnedFd::from(channel));
    channel.peer_addr()?;
    let context = crate::package_workload_handoff::Context::observer(
        &arguments[0],
        [transport, parent, worker, payload],
    )?;
    let mut report = crate::package_workload_guardian::watch(owner, channel, context)?;
    report["implementation"] = serde_json::json!("elysiumd");
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::fd::FromRawFd,
        process::{Child, Command},
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
            mpsc,
        },
    };
    struct Owner(Child);
    impl Drop for Owner {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    fn pidfd(pid: u32) -> File {
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        assert!(fd >= 0);
        unsafe { File::from_raw_fd(fd as i32) }
    }
    #[test]
    fn disarm_requires_validation_and_does_not_run_death_cleanup() {
        let owner = pidfd(std::process::id());
        let (mut peer, channel) = UnixStream::pair().unwrap();
        let checks = Arc::new(AtomicUsize::new(0));
        let checked = checks.clone();
        let watcher = std::thread::spawn(move || {
            watch_owner(
                owner,
                channel,
                || {
                    checked.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
                || panic!("live owner death cleanup"),
            )
        });
        assert_eq!(read_byte(&mut peer).unwrap(), b'R');
        peer.write_all(b"D").unwrap();
        assert_eq!(read_byte(&mut peer).unwrap(), b'D');
        assert_eq!(watcher.join().unwrap().unwrap()["normalDisarm"], true);
        assert_eq!(checks.load(Ordering::SeqCst), 1);
    }
    #[test]
    fn refused_disarm_keeps_watching_until_owner_dies() {
        let mut child = Owner(Command::new("/bin/sleep").arg("30").spawn().unwrap());
        let owner = pidfd(child.0.id());
        let (mut peer, channel) = UnixStream::pair().unwrap();
        let (sender, receiver) = mpsc::channel();
        let watcher = std::thread::spawn(move || {
            let result = watch_owner(
                owner,
                channel,
                || Err(io::Error::other("workload still active")),
                || Ok(json!({"called":true})),
            );
            sender.send(result).unwrap();
        });
        assert_eq!(read_byte(&mut peer).unwrap(), b'R');
        peer.write_all(b"D").unwrap();
        assert_eq!(read_byte(&mut peer).unwrap(), b'F');
        assert!(matches!(
            receiver.recv_timeout(Duration::from_millis(40)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        assert_eq!(
            receiver
                .recv_timeout(Duration::from_secs(2))
                .unwrap()
                .unwrap()["cleanup"]["called"],
            true
        );
        watcher.join().unwrap();
    }
    #[test]
    fn owner_death_before_readiness_still_cleans_up() {
        let mut child = Owner(Command::new("/bin/sleep").arg("30").spawn().unwrap());
        let owner = pidfd(child.0.id());
        let (peer, channel) = UnixStream::pair().unwrap();
        drop(peer);
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        let result = watch_owner(
            owner,
            channel,
            || panic!("unexpected disarm"),
            || Ok(json!({"called":true})),
        )
        .unwrap();
        assert_eq!(result["ownerDeathConfirmedByPidfd"], true);
        assert_eq!(result["cleanup"]["called"], true);
    }
    #[test]
    fn lost_channel_waits_for_original_owner_instead_of_forgetting_work() {
        let mut child = Owner(Command::new("/bin/sleep").arg("30").spawn().unwrap());
        let owner = pidfd(child.0.id());
        let (mut peer, channel) = UnixStream::pair().unwrap();
        let (sender, receiver) = mpsc::channel();
        let watcher = std::thread::spawn(move || {
            let result = watch_owner(
                owner,
                channel,
                || panic!("unexpected disarm"),
                || Ok(json!({"called":true})),
            );
            sender.send(result).unwrap();
        });
        assert_eq!(read_byte(&mut peer).unwrap(), b'R');
        drop(peer);
        assert!(matches!(
            receiver.recv_timeout(Duration::from_millis(40)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        assert_eq!(
            receiver
                .recv_timeout(Duration::from_secs(2))
                .unwrap()
                .unwrap()["cleanup"]["called"],
            true
        );
        watcher.join().unwrap();
    }
    #[test]
    fn non_pidfd_is_refused_before_readiness_or_cleanup() {
        let (mut peer, channel) = UnixStream::pair().unwrap();
        let result = watch_owner(
            File::open("/dev/null").unwrap(),
            channel,
            || panic!("disarm"),
            || panic!("cleanup"),
        );
        assert!(result.is_err());
        assert!(read_byte(&mut peer).is_err());
    }
}
