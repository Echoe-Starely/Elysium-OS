//! Fresh role-specific registered allocation and fixed ext4 preparation only.
//! No existing-image formatter, device selection, mount or package authority.
use crate::{
    auth::{SecureRandom, SystemSecureRandom},
    package_command,
    package_workspace_image::Receipt as Allocation,
    package_workspace_registry::{Registry, Role},
};
use serde::Serialize;
use std::{
    fs::File,
    io,
    os::{fd::AsRawFd, unix::fs::FileExt},
    process::Command,
    time::Duration,
};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Filesystem {
    pub uuid: String,
    pub block_size: u32,
    pub inodes: u32,
    pub bytes: u64,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Receipt {
    pub scope: &'static str,
    pub reservation: Allocation,
    pub filesystem: Filesystem,
    pub can_execute: bool,
}
fn request(registry: &Registry, bytes: u64, role: Role) -> io::Result<()> {
    if registry.role() != role {
        return Err(io::Error::other(match role {
            Role::Candidate => "candidate preparation requires candidate registry",
            Role::Recovery => "recovery preparation requires recovery registry",
        }));
    }
    if !valid_size(bytes) {
        return Err(io::Error::other(match role {
            Role::Candidate => "invalid candidate preparation size",
            Role::Recovery => "invalid recovery preparation size",
        }));
    }
    Ok(())
}
pub(crate) fn valid_size(bytes: u64) -> bool {
    (32 * 1024 * 1024..=4 * 1024 * 1024 * 1024).contains(&bytes) && bytes.is_multiple_of(4096)
}
fn uuid(random: &[u8; 32]) -> String {
    let hex: String = random[..16].iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}
fn superblock(raw: &[u8; 1024], bytes: u64, expected: &[u8], role: Role) -> io::Result<Filesystem> {
    let u32_at = |offset| u32::from_le_bytes(raw[offset..offset + 4].try_into().unwrap());
    let inodes = u32_at(0);
    let block_size = 1024u32
        .checked_shl(u32_at(24))
        .filter(|v| [1024, 2048, 4096].contains(v))
        .ok_or_else(|| io::Error::other("invalid prepared filesystem block size"))?;
    if raw[56..58] != [0x53, 0xef]
        || u64::from(u32_at(4)) * u64::from(block_size) != bytes
        || u32_at(336) != 0
        || inodes == 0
        || (role == Role::Candidate && (block_size != 4096 || inodes < 16384))
        || u32_at(96) & 0x40 == 0
        || &raw[104..120] != expected
    {
        return Err(io::Error::other("prepared workspace filesystem differs"));
    }
    let mut identity = [0; 32];
    identity[..16].copy_from_slice(expected);
    Ok(Filesystem {
        uuid: uuid(&identity),
        block_size,
        inodes,
        bytes,
    })
}
fn format_fresh(
    image: &File,
    bytes: u64,
    identity: &[u8; 32],
    role: Role,
) -> io::Result<Filesystem> {
    let source = format!("/proc/{}/fd/{}", std::process::id(), image.as_raw_fd());
    let mut command = Command::new("/usr/sbin/mkfs.ext4");
    command
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .args(["-F", "-q", "-m", "0"]);
    if role == Role::Candidate {
        command.args(["-b", "4096", "-J", "size=4", "-N", "16384"]);
    }
    command.args([
        "-E",
        "nodiscard,lazy_itable_init=0,lazy_journal_init=0",
        "-U",
        &uuid(identity),
        &source,
    ]);
    let output = package_command::capture(&mut command, 16384, Duration::from_secs(30), false)
        .map_err(io::Error::other)?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "workspace formatter refused: {}",
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    image.sync_all()?;
    let mut raw = [0; 1024];
    image.read_exact_at(&mut raw, 1024)?;
    superblock(&raw, bytes, &identity[..16], role)
}
/// The service supplies an already locked candidate registry and byte budget.
/// A new service-generated identity is allocated before the only formatter call.
/// Catalog, image identity and complete allocation are revalidated by Registry.
/// Any failure retains the allocation/partial state; there is no reopen-format,
/// implicit adoption, automatic deletion, assignment or executable result.
pub fn candidate(registry: &mut Registry, bytes: u64) -> io::Result<Receipt> {
    prepare(registry, bytes, Role::Candidate)
}
/// New recovery allocations only. Uses the established recovery formatter defaults,
/// retaining capacity behavior; callers cannot supply a prior ID or formatter options.
/// No plan assignment, mounting or active-system recovery is authorized here.
pub fn recovery(registry: &mut Registry, bytes: u64) -> io::Result<Receipt> {
    prepare(registry, bytes, Role::Recovery)
}
fn prepare(registry: &mut Registry, bytes: u64, role: Role) -> io::Result<Receipt> {
    request(registry, bytes, role)?;
    let mut random = [0; 32];
    SystemSecureRandom.fill(&mut random)?;
    random[6] = (random[6] & 0x0f) | 0x40;
    random[8] = (random[8] & 0x3f) | 0x80;
    let id: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let reservation = registry.provision(&id, bytes)?;
    let filesystem = registry.with_image(&id, |image| format_fresh(image, bytes, &random, role))?;
    Ok(Receipt {
        scope: match role {
            Role::Candidate => "freshRegisteredCandidatePreparationOnly",
            Role::Recovery => "freshRegisteredRecoveryPreparationOnly",
        },
        reservation,
        filesystem,
        can_execute: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const BYTES: u64 = 128 * 1024 * 1024;
    fn fixture() -> [u8; 1024] {
        let mut raw = [0; 1024];
        for (offset, value) in [
            (0, 16384u32),
            (4, (BYTES / 4096) as u32),
            (24, 2),
            (96, 0x40),
        ] {
            raw[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        raw[56..58].copy_from_slice(&[0x53, 0xef]);
        raw[104..120].copy_from_slice(&[7; 16]);
        raw
    }
    #[test]
    fn readback_binds_filesystem_size_geometry_and_identity() {
        let report = superblock(&fixture(), BYTES, &[7; 16], Role::Candidate).unwrap();
        assert_eq!(report.bytes, BYTES);
        assert_eq!(report.inodes, 16384);
        assert_eq!(report.uuid, "07070707-0707-0707-0707-070707070707");
        assert!(superblock(&fixture(), BYTES + 4096, &[7; 16], Role::Candidate).is_err());
        assert!(superblock(&fixture(), BYTES, &[8; 16], Role::Candidate).is_err());
    }
    #[test]
    fn readback_rejects_wrong_magic_geometry_and_high_blocks() {
        for offset in [0, 4, 24, 56, 96, 104, 336] {
            let mut raw = fixture();
            raw[offset] ^= 1;
            // Extent support must actually be removed, not an unrelated feature toggled.
            if offset == 96 {
                raw[96] = 0;
            }
            if offset == 0 {
                raw[..4].copy_from_slice(&1u32.to_le_bytes());
            }
            assert!(
                superblock(&raw, BYTES, &[7; 16], Role::Candidate).is_err(),
                "{offset}"
            );
        }
    }
    #[test]
    fn recovery_readback_accepts_original_geometry_without_candidate_policy() {
        for (log, block_size) in [(0u32, 1024u64), (1, 2048), (2, 4096)] {
            let mut raw = fixture();
            raw[24..28].copy_from_slice(&log.to_le_bytes());
            raw[4..8].copy_from_slice(&((BYTES / block_size) as u32).to_le_bytes());
            raw[..4].copy_from_slice(&8192u32.to_le_bytes());
            let report = superblock(&raw, BYTES, &[7; 16], Role::Recovery).unwrap();
            assert_eq!(u64::from(report.block_size), block_size);
            assert_eq!(report.inodes, 8192);
            assert!(superblock(&raw, BYTES, &[7; 16], Role::Candidate).is_err());
            assert!(superblock(&raw, BYTES, &[8; 16], Role::Recovery).is_err());
            raw[..4].fill(0);
            assert!(superblock(&raw, BYTES, &[7; 16], Role::Recovery).is_err());
        }
        let mut raw = fixture();
        raw[24..28].copy_from_slice(&32u32.to_le_bytes());
        assert!(superblock(&raw, BYTES, &[7; 16], Role::Recovery).is_err());
    }
}
