//! Fixed connection workers and bounded, deadline-aware HTTP input.
use std::{
    io::{self, BufRead, Read},
    net::{TcpListener, TcpStream},
    sync::{Arc, Mutex, mpsc},
    time::{Duration, Instant},
};

#[cfg(target_os = "linux")]
#[path = "http_keep_alive.rs"]
mod keep_alive;

pub(crate) const WORKERS: usize = 8;
pub(crate) const PENDING: usize = 8;
const RECEIVE_TIMEOUT: Duration = Duration::from_secs(2);

pub(crate) struct Connection {
    pub stream: TcpStream,
    pub accepted: Instant,
    pub reuse: bool,
    #[cfg(target_os = "linux")]
    served: u8,
    #[cfg(target_os = "linux")]
    slot: Option<Arc<()>>,
}

impl Connection {
    pub fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            accepted: Instant::now(),
            reuse: false,
            #[cfg(target_os = "linux")]
            served: 0,
            #[cfg(target_os = "linux")]
            slot: None,
        }
    }

    pub fn may_reuse(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.slot.is_some() && self.served + 1 < keep_alive::REQUEST_LIMIT
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }
}

pub(crate) fn serve(
    listener: TcpListener,
    handle: impl Fn(&mut Connection) -> io::Result<()> + Send + Sync + 'static,
) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        keep_alive::serve(listener, handle)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let connections = workers(Arc::new(move |mut connection| {
            if let Err(error) = handle(&mut connection) {
                eprintln!("elysiumd request failed: {error}");
            }
        }))?;
        for connection in listener.incoming() {
            match connection {
                Ok(stream) => {
                    if let Err(mpsc::TrySendError::Disconnected(_)) =
                        connections.try_send(Connection::new(stream))
                    {
                        return Err(io::ErrorKind::BrokenPipe.into());
                    }
                }
                Err(error) => eprintln!("elysiumd accept failed: {error}"),
            }
        }
        Ok(())
    }
}

pub(crate) fn workers(
    handle: Arc<dyn Fn(Connection) + Send + Sync>,
) -> io::Result<mpsc::SyncSender<Connection>> {
    let (send, receive) = mpsc::sync_channel::<Connection>(PENDING);
    let receive = Arc::new(Mutex::new(receive));
    for number in 0..WORKERS {
        let receive = Arc::clone(&receive);
        let handle = Arc::clone(&handle);
        std::thread::Builder::new()
            .name(format!("http-{number}"))
            .spawn(move || {
                loop {
                    let connection = match receive.lock() {
                        Ok(receive) => receive.recv(),
                        Err(_) => return,
                    };
                    let Ok(connection) = connection else {
                        return;
                    };
                    // A handler failure must not permanently reduce the fixed pool.
                    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handle(connection)))
                        .is_err()
                    {
                        eprintln!("elysiumd HTTP handler panicked");
                    }
                }
            })?;
    }
    Ok(send)
}

pub(crate) struct DeadlineReader<'a> {
    stream: &'a mut TcpStream,
    until: Instant,
    idle_timeout: Option<Duration>,
}

impl<'a> DeadlineReader<'a> {
    pub fn new(stream: &'a mut TcpStream, accepted: Instant) -> Self {
        Self {
            stream,
            until: accepted + RECEIVE_TIMEOUT,
            idle_timeout: None,
        }
    }

    #[cfg(target_os = "linux")]
    pub fn set_idle_timeout(&mut self, timeout: Duration) {
        self.idle_timeout = Some(timeout);
    }

    #[cfg(target_os = "linux")]
    pub fn set_deadline(&mut self, until: Instant) {
        self.until = until;
    }
}

impl Read for DeadlineReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let remaining = self
            .until
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::TimedOut, "HTTP input deadline exceeded")
            })?;
        self.stream
            .set_read_timeout(Some(remaining.min(self.idle_timeout.unwrap_or(remaining))))?;
        self.stream.read(buffer)
    }
}

/// Stop before allocating an arbitrary untrusted line, even without a newline.
pub(crate) fn line(reader: &mut impl BufRead, limit: usize) -> io::Result<String> {
    let mut text = String::new();
    reader.take(limit as u64 + 1).read_line(&mut text)?;
    if text.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP line is too large",
        ));
    }
    if !text.ends_with('\n') {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "incomplete HTTP line",
        ));
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufReader, Cursor, Write},
        net::TcpListener,
        sync::{
            Condvar,
            atomic::{AtomicUsize, Ordering},
        },
    };

    #[test]
    fn oversized_unterminated_lines_stop_at_the_limit_before_consuming_the_input() {
        let mut reader = BufReader::with_capacity(8, Cursor::new(vec![b'x'; 1024 * 1024]));
        assert_eq!(
            line(&mut reader, 32).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert!(reader.get_ref().position() <= 40);
        assert_eq!(line(&mut Cursor::new(b"abc\n"), 4).unwrap(), "abc\n");
        assert_eq!(
            line(&mut Cursor::new(b"abc"), 4).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn progress_does_not_renew_the_original_input_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let writer = std::thread::spawn(move || {
            for _ in 0..20 {
                if client.write_all(b"x").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(30));
            }
        });
        let started = Instant::now();
        let mut input = DeadlineReader {
            idle_timeout: None,
            stream: &mut server,
            until: started + Duration::from_millis(120),
        };
        let error = input.read_exact(&mut [0u8; 16]).unwrap_err();
        assert!(matches!(
            error.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        assert!(started.elapsed() < Duration::from_secs(2));
        drop(server);
        writer.join().unwrap();
    }

    #[test]
    fn fixed_workers_bound_active_and_pending_connections_and_survive_handler_panic() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut clients = vec![];
        let mut connection = || {
            clients.push(TcpStream::connect(listener.local_addr().unwrap()).unwrap());
            Connection::new(listener.accept().unwrap().0)
        };
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        struct Release(Arc<(Mutex<bool>, Condvar)>);
        impl Drop for Release {
            fn drop(&mut self) {
                let (lock, wake) = &*self.0;
                *lock.lock().unwrap() = true;
                wake.notify_all();
            }
        }
        let release = Release(gate.clone());
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = calls.clone();
        let (started, starts) = mpsc::channel();
        let (done, ends) = mpsc::channel();
        let send = workers(Arc::new(move |_| {
            let number = seen.fetch_add(1, Ordering::SeqCst);
            started.send(number).unwrap();
            if number == 0 {
                panic!("intentional handler panic");
            }
            let (lock, wake) = &*gate;
            let mut ready = lock.lock().unwrap();
            while !*ready {
                ready = wake.wait(ready).unwrap();
            }
            drop(ready);
            done.send(()).unwrap();
        }))
        .unwrap();
        assert!(send.try_send(connection()).is_ok());
        assert_eq!(starts.recv_timeout(Duration::from_secs(2)).unwrap(), 0);
        for _ in 0..WORKERS {
            assert!(send.try_send(connection()).is_ok());
        }
        for _ in 0..WORKERS {
            starts.recv_timeout(Duration::from_secs(2)).unwrap();
        }
        for _ in 0..PENDING {
            assert!(send.try_send(connection()).is_ok());
        }
        assert!(matches!(
            send.try_send(connection()),
            Err(mpsc::TrySendError::Full(_))
        ));
        assert_eq!(calls.load(Ordering::SeqCst), WORKERS + 1);
        drop(release);
        drop(send);
        for _ in 0..WORKERS + PENDING {
            ends.recv_timeout(Duration::from_secs(2)).unwrap();
        }
        assert_eq!(calls.load(Ordering::SeqCst), WORKERS + PENDING + 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn upload_idle_limit_releases_a_connection_before_its_long_total_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        let start = Instant::now();
        let mut reader = DeadlineReader::new(&mut stream, start);
        reader.set_deadline(start + Duration::from_secs(3));
        reader.set_idle_timeout(Duration::from_millis(100));
        let error = reader.read(&mut [0; 1]).unwrap_err();
        assert!(matches!(
            error.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ));
        assert!(start.elapsed() < Duration::from_secs(2));
        drop(client);
    }
}
