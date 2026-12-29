use super::*;
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};

struct Server {
    address: SocketAddr,
    running: Arc<AtomicBool>,
    task: Option<std::thread::JoinHandle<io::Result<()>>>,
}

impl Server {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let running = Arc::new(AtomicBool::new(true));
        let active = Arc::clone(&running);
        let task = std::thread::spawn(move || {
            serve_while(
                listener,
                |client| {
                    let mut byte = [0];
                    client.stream.read_exact(&mut byte)?;
                    client.reuse = client.may_reuse();
                    client.stream.write_all(&[byte[0], u8::from(client.reuse)])
                },
                || active.load(Ordering::Acquire),
            )
        });
        Self {
            address,
            running,
            task: Some(task),
        }
    }

    fn connect(&self) -> TcpStream {
        let client = TcpStream::connect(self.address).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        client
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Release);
        let _ = TcpStream::connect(self.address);
        self.task.take().unwrap().join().unwrap().unwrap();
    }
}

fn exchange(client: &mut TcpStream, value: u8, reusable: bool) {
    client.write_all(&[value]).unwrap();
    let mut result = [0; 2];
    client.read_exact(&mut result).unwrap();
    assert_eq!(result, [value, u8::from(reusable)]);
}

#[test]
fn speculative_connections_do_not_consume_workers_and_request_limit_closes() {
    let server = Server::start();
    let _idle: Vec<_> = (0..super::super::WORKERS + 1)
        .map(|_| server.connect())
        .collect();
    let mut client = server.connect();
    for n in 1..=REQUEST_LIMIT {
        exchange(&mut client, n, n < REQUEST_LIMIT);
    }
    assert_eq!(client.read(&mut [0]).unwrap(), 0);
}

#[test]
fn full_wait_set_serves_fresh_read_without_evicting_live_connections() {
    let server = Server::start();
    let mut clients: Vec<_> = (0..IDLE_LIMIT)
        .map(|n| {
            let mut client = server.connect();
            exchange(&mut client, n as u8, true);
            client
        })
        .collect();
    let mut overflow = server.connect();
    exchange(&mut overflow, 255, false);
    assert_eq!(overflow.read(&mut [0]).unwrap(), 0);
    for (n, client) in clients.iter_mut().enumerate() {
        exchange(client, n as u8, true);
    }
}
