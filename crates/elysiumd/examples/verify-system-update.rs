//! Read-only developer inspection. This example has no installation or boot writes.
use elysiumd::system_update_bundle::{UpdatePolicy, verify};
use std::{fs::File, io::Read};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 3 {
        return Err("expected BUNDLE PUBLIC_KEY INSTALLED_COUNTER".into());
    }
    let mut key = [0u8; 32];
    let mut source = File::open(&args[1])?;
    source.read_exact(&mut key)?;
    if source.read(&mut [0])? != 0 {
        return Err("public key must be exactly 32 bytes".into());
    }
    let verified = verify(
        File::open(&args[0])?,
        &key,
        &UpdatePolicy {
            installed_counter: args[2].parse()?,
            allow_development: true,
        },
    )?;
    println!(
        "{}",
        serde_json::json!({"status":"VERIFIED","targetWrites":false,"manifest":verified.manifest(),"manifestSha256":verified.manifest_sha256()})
    );
    Ok(())
}
