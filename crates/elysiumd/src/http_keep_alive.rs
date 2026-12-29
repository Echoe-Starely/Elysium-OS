//! A bounded wait set for HTTP/1.1. The listener thread waits for readiness,
//! so neither speculative browser connections nor keep-alive gaps own a worker.
use super::{Connection, PENDING, RECEIVE_TIMEOUT, workers};
use std::io::{self, Read, Write};
use std::net::TcpListener;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

const IDLE_LIMIT: usize = 32;
const IDLE_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const REQUEST_LIMIT: u8 = 64;

struct Waiting {
    connection: Connection,
    expires: Instant,
}

fn readable(socket: &impl AsRawFd) -> libc::pollfd {
    libc::pollfd {
        fd: socket.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    }
}

// One notification per returned connection. A full pipe already guarantees
// a wakeup. Neither a slow consumer nor an idle client can block the workers.
fn notify(mut wake: &UnixStream) {
    loop {
        match wake.write(&[1]) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            _ => return,
        }
    }
}

pub(super) fn serve(
    listener: TcpListener,
    handle: impl Fn(&mut Connection) -> io::Result<()> + Send + Sync + 'static,
) -> io::Result<()> {
    serve_while(listener, handle, || true)
}

fn serve_while(
    listener: TcpListener,
    handle: impl Fn(&mut Connection) -> io::Result<()> + Send + Sync + 'static,
    running: impl Fn() -> bool,
) -> io::Result<()> {
    let (mut notifications, wake) = UnixStream::pair()?;
    wake.set_nonblocking(true)?;
    listener.set_nonblocking(true)?;
    // Only this thread grants a slot. It travels with the connection through
    // the ready queue, handler and return queue. Even a panic releases it.
    let slots = Arc::new(());
    let (return_tx, returned) = mpsc::sync_channel(IDLE_LIMIT);
    let ready = workers(Arc::new(move |mut client| {
        client.reuse = false;
        match handle(&mut client) {
            Err(error) => eprintln!("elysiumd request failed: {error}"),
            Ok(()) if client.reuse => {
                client.served += 1;
                if return_tx.try_send(client).is_ok() {
                    notify(&wake);
                }
            }
            Ok(()) => {}
        }
    }))?;
    let mut idle = Vec::with_capacity(IDLE_LIMIT + PENDING);
    let mut fds = Vec::with_capacity(IDLE_LIMIT + PENDING + 2);
    let mut retry = None;
    while running() {
        let now = Instant::now();
        idle.retain(|entry: &Waiting| entry.expires > now);
        fds.clear();
        fds.push(readable(&listener));
        retry = retry.filter(|deadline| *deadline > now);
        if retry.is_some() {
            // A temporary accept failure must not stop the whole console or
            // spin on a readable listener while existing clients can progress.
            fds[0].fd = -1;
        }
        fds.push(readable(&notifications));
        fds.extend(idle.iter().map(|entry| readable(&entry.connection.stream)));
        let timeout = idle
            .iter()
            .map(|entry| entry.expires)
            .chain(retry)
            .min()
            .map_or(-1, |expires| {
                expires.saturating_duration_since(now).as_millis() as i32 + 1
            });
        // SAFETY: the listener, wake socket and all idle streams are owned
        // here and stay open for the call. fds is not resized during poll.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, timeout) };
        if n < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if n == 0 {
            continue;
        }
        let now = Instant::now();
        // Remove in reverse order so every index still matches its pollfd.
        for i in (0..idle.len()).rev() {
            let events = fds[i + 2].revents;
            if events == 0 {
                continue;
            }
            let Waiting {
                mut connection,
                expires,
            } = idle.swap_remove(i);
            if events & libc::POLLIN == 0 || expires <= now {
                continue;
            }
            // First request keeps its original accept deadline. Later requests
            // get a new input budget only when data arrives, before queueing.
            if connection.served != 0 {
                connection.accepted = now;
            }
            match ready.try_send(connection) {
                Ok(()) | Err(mpsc::TrySendError::Full(_)) => {}
                Err(mpsc::TrySendError::Disconnected(_)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "HTTP workers unavailable",
                    ));
                }
            }
        }
        if fds[1].revents != 0 {
            match notifications.read(&mut [0; 256]) {
                Ok(0) => return Err(io::ErrorKind::BrokenPipe.into()),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
                Ok(_) => {}
            }
            while let Ok(connection) = returned.try_recv() {
                idle.push(Waiting {
                    connection,
                    expires: now + IDLE_TIMEOUT,
                });
            }
        }
        if fds[0].revents != 0 {
            // Bound the accept batch so new TCP connections cannot starve
            // a ready request on an existing connection.
            let mut overflow = idle
                .iter()
                .filter(|entry| entry.connection.slot.is_none())
                .count();
            for _ in 0..PENDING {
                let stream = match listener.accept() {
                    Ok((stream, _)) => stream,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted
                        ) =>
                    {
                        continue;
                    }
                    Err(error) => {
                        eprintln!("elysiumd accept failed: {error}");
                        retry = Some(now + Duration::from_millis(100));
                        break;
                    }
                };
                let mut connection = Connection::new(stream);
                if Arc::strong_count(&slots) <= IDLE_LIMIT {
                    // One reference belongs to the listener. Other threads
                    // can only release slots, never claim one.
                    connection.slot = Some(Arc::clone(&slots));
                } else if overflow < PENDING {
                    // Allow fresh one-shot requests without evicting a socket
                    // whose next request could already be in flight.
                    overflow += 1;
                } else {
                    continue;
                }
                let expires = connection.accepted + RECEIVE_TIMEOUT;
                idle.push(Waiting {
                    connection,
                    expires,
                });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "http_keep_alive_tests.rs"]
mod tests;
