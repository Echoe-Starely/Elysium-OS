#[cfg(unix)]
fn main() {
    use elysiumd::network_control::{
        DEFAULT_SOCKET_PATH, ProductionNetworkControlBackend, serve_unix_socket,
    };
    use std::io::{Read, Write};
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    if arguments.as_slice() == ["--recover"] {
        let mut backend = ProductionNetworkControlBackend::production();
        #[cfg(target_os = "linux")]
        let result = backend.recover_before_boot();
        #[cfg(not(target_os = "linux"))]
        let result = backend.recover_on_startup();
        if let Err(error) = result {
            eprintln!("elysium-networkd recovery failed: {error}");
            std::process::exit(1);
        }
        return;
    }
    if arguments.len() == 2 && arguments[0] == "--request" {
        let mut stream = UnixStream::connect(DEFAULT_SOCKET_PATH).unwrap_or_else(|error| {
            eprintln!("elysium-networkd request connection failed: {error}");
            std::process::exit(1);
        });
        stream
            .write_all(arguments[1].as_bytes())
            .unwrap_or_else(|error| {
                eprintln!("elysium-networkd request write failed: {error}");
                std::process::exit(1);
            });
        stream.write_all(b"\n").unwrap_or_else(|error| {
            eprintln!("elysium-networkd request write failed: {error}");
            std::process::exit(1);
        });
        stream.shutdown(Shutdown::Write).unwrap_or_else(|error| {
            eprintln!("elysium-networkd request shutdown failed: {error}");
            std::process::exit(1);
        });
        let mut response = String::new();
        stream
            .read_to_string(&mut response)
            .unwrap_or_else(|error| {
                eprintln!("elysium-networkd response read failed: {error}");
                std::process::exit(1);
            });
        print!("{response}");
        return;
    }
    if !arguments.is_empty() {
        eprintln!("usage: elysium-networkd [--recover | --request <json>]");
        std::process::exit(2);
    }
    if let Err(error) = serve_unix_socket(
        DEFAULT_SOCKET_PATH,
        ProductionNetworkControlBackend::production(),
    ) {
        eprintln!("elysium-networkd stopped: {error}");
        std::process::exit(1);
    }
}

#[cfg(not(unix))]
fn main() {
    eprintln!("elysium-networkd requires a Unix-compatible operating system");
    std::process::exit(2);
}
