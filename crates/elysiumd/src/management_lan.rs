//! Derive management endpoints from netifd's actual LAN, never a WAN address.
use std::{io, net::Ipv4Addr};

fn refused() -> io::Error {
    io::Error::other("LAN must have one usable private IPv4 address")
}

fn parse(bytes: &[u8]) -> io::Result<Ipv4Addr> {
    let status: serde_json::Value = serde_json::from_slice(bytes)?;
    if status["up"] != true {
        return Err(refused());
    }
    let addresses = status["ipv4-address"].as_array().ok_or_else(refused)?;
    if addresses.len() != 1 {
        return Err(refused());
    }
    let entry = &addresses[0];
    let address: Ipv4Addr = entry["address"]
        .as_str()
        .ok_or_else(refused)?
        .parse()
        .map_err(|_| refused())?;
    let prefix = entry["mask"].as_u64().ok_or_else(refused)?;
    if !address.is_private() || !(16..=30).contains(&prefix) {
        return Err(refused());
    }
    let host_mask = u32::MAX >> prefix;
    let host = u32::from(address) & host_mask;
    if host == 0 || host == host_mask {
        return Err(refused());
    }
    Ok(address)
}

#[cfg(target_os = "linux")]
pub fn address() -> io::Result<Ipv4Addr> {
    let mut command = std::process::Command::new("/bin/ubus");
    command
        .args(["-t", "1", "call", "network.interface.lan", "status"])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    let output = crate::package_command::capture(
        &mut command,
        64 * 1024,
        std::time::Duration::from_secs(2),
        false,
    )
    .map_err(io::Error::other)?;
    if !output.status.success() {
        return Err(refused());
    }
    parse(&output.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(address: &str, prefix: u8) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "up":true,"ipv4-address":[{"address":address,"mask":prefix}]
        }))
        .unwrap()
    }

    #[test]
    fn custom_private_lan_addresses_are_used_without_a_default_fallback() {
        for (address, prefix) in [("10.0.11.11", 24), ("192.168.8.1", 24), ("172.20.0.2", 30)] {
            assert_eq!(
                parse(&status(address, prefix)).unwrap().to_string(),
                address
            );
        }
    }

    #[test]
    fn absent_ambiguous_and_non_home_endpoints_fail_closed() {
        for bytes in [
            b"{}".as_slice(),
            br#"{"up":false,"ipv4-address":[{"address":"10.0.11.11","mask":24}]}"#,
            br#"{"up":true,"ipv4-address":[]}"#,
            br#"{"up":true,"ipv4-address":[{"address":"10.0.11.11","mask":24},{"address":"192.168.8.1","mask":24}]}"#,
            br#"{"up":true,"ipv4-address":[{"address":"192.168.8.1","mask":"24"}]}"#,
        ] {
            assert!(parse(bytes).is_err());
        }
        for (address, prefix) in [
            ("127.0.0.1", 24),
            ("0.0.0.0", 24),
            ("8.8.8.8", 24),
            ("224.0.0.1", 24),
            ("192.168.8.0", 24),
            ("192.168.8.255", 24),
            ("10.0.0.1", 15),
            ("10.0.0.1", 32),
            ("bad", 24),
        ] {
            assert!(parse(&status(address, prefix)).is_err());
        }
    }
}
