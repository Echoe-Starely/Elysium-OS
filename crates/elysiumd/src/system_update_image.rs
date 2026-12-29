//! Signed capsule in the pre-partition gap of a bootable factory IMG.
//! Online installation copies authenticated kernel/root contents, never GPT or user data.
use super::*;
const OFFSET: u64 = 64 * 512;
const CAPSULE_BYTES: usize = 64 * 1024;
const MAGIC: &[u8; 8] = b"ELYIMG1\0";
const DOMAIN: &[u8] = b"Elysium OS system image v1\0";
pub const MAX_IMAGE_BYTES: u64 = 64 * 1024 * 1024 * 1024;
// Factory uploads include an EFI partition, the system and Data.
pub const MIN_IMAGE_BYTES: u64 = 2 * ROOT_BYTES;

fn valid_image_length(length: u64) -> bool {
    (ROOT_BYTES..=MAX_IMAGE_BYTES).contains(&length) && length.is_multiple_of(512)
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Range {
    pub offset: u64,
    pub bytes: u64,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Manifest {
    schema_version: u32,
    image_bytes: u64,
    image_sha256: String,
    update: UpdateManifest,
    kernel_ranges: Vec<Range>,
    rootfs_offset: u64,
}

pub(super) fn inspect(
    mut file: File,
    key: &[u8; 32],
    policy: &UpdatePolicy,
) -> Result<VerifiedBundle> {
    let length = file.metadata()?.len();
    if !valid_image_length(length) {
        return Err(Error::Refused("invalid system image length"));
    }
    file.seek(SeekFrom::Start(510))?;
    let mut boot = [0; 10];
    file.read_exact(&mut boot)?;
    if &boot[..2] != b"\x55\xaa" || &boot[2..] != b"EFI PART" {
        return Err(Error::Refused("GPT system image required"));
    }
    file.seek(SeekFrom::Start(OFFSET))?;
    let mut capsule = vec![0; CAPSULE_BYTES];
    file.read_exact(&mut capsule)?;
    if &capsule[..8] != MAGIC {
        return Err(Error::Refused("system image has no signed upgrade capsule"));
    }
    let encoded_length = u32::from_le_bytes(capsule[8..12].try_into().unwrap()) as usize;
    if encoded_length == 0
        || encoded_length > CAPSULE_BYTES - 76
        || capsule[76 + encoded_length..].iter().any(|b| *b != 0)
    {
        return Err(Error::Refused("invalid system image capsule"));
    }
    let encoded = &capsule[76..76 + encoded_length];
    let mut signed = DOMAIN.to_vec();
    signed.extend_from_slice(encoded);
    VerifyingKey::from_bytes(key)
        .map_err(|_| Error::Refused("invalid installed key"))?
        .verify_strict(
            &signed,
            &Signature::from_bytes(capsule[12..76].try_into().unwrap()),
        )
        .map_err(|_| Error::Refused("system image signature mismatch"))?;
    let manifest: Manifest = serde_json::from_slice(encoded)
        .map_err(|_| Error::Refused("invalid system image manifest"))?;
    validate_manifest(&manifest.update, policy, key)?;
    let end = manifest
        .rootfs_offset
        .checked_add(manifest.update.rootfs.bytes)
        .filter(|end| *end <= length)
        .ok_or(Error::Refused("root image outside file"))?;
    if manifest.schema_version != 1
        || manifest.image_bytes != length
        || !valid_digest(&manifest.image_sha256)
        || manifest.rootfs_offset < 1024 * 1024
        || !manifest.rootfs_offset.is_multiple_of(512)
        || manifest.kernel_ranges.is_empty()
        || manifest.kernel_ranges.len() > 256
    {
        return Err(Error::Refused("unsupported system image manifest"));
    }
    let mut previous = 1024 * 1024;
    let mut kernel_bytes = 0u64;
    for range in &manifest.kernel_ranges {
        let range_end = range
            .offset
            .checked_add(range.bytes)
            .filter(|last| *last <= length)
            .ok_or(Error::Refused("kernel outside image"))?;
        if range.bytes == 0
            || range.offset < previous
            || range.offset < end && range_end > manifest.rootfs_offset
        {
            return Err(Error::Refused("overlapping image payloads"));
        }
        previous = range_end;
        kernel_bytes = kernel_bytes
            .checked_add(range.bytes)
            .ok_or(Error::Refused("kernel length overflow"))?;
    }
    if kernel_bytes != manifest.update.kernel.bytes {
        return Err(Error::Refused("kernel map length mismatch"));
    }
    Ok(VerifiedBundle {
        file,
        manifest_sha256: hex_sha256(encoded),
        kernel_ranges: manifest.kernel_ranges,
        rootfs_offset: manifest.rootfs_offset,
        image_digest: Some(manifest.image_sha256),
        manifest: manifest.update,
    })
}

pub(super) fn check_digest(file: &mut File, expected: &str) -> Result<()> {
    file.seek(SeekFrom::Start(0))?;
    let mut hash = Sha256::new();
    let mut position = 0u64;
    let mut buffer = [0; 128 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        let start = OFFSET.max(position);
        let end = (OFFSET + CAPSULE_BYTES as u64).min(position + count as u64);
        if start < end {
            buffer[(start - position) as usize..(end - position) as usize].fill(0);
        }
        hash.update(&buffer[..count]);
        position += count as u64;
    }
    if format!("{:x}", hash.finalize()) != expected {
        return Err(Error::Refused("system image checksum mismatch"));
    }
    Ok(())
}

pub(super) struct RangeReader<'a> {
    file: &'a mut File,
    ranges: &'a [Range],
    index: usize,
    position: u64,
}
impl<'a> RangeReader<'a> {
    pub fn new(file: &'a mut File, ranges: &'a [Range]) -> Self {
        Self {
            file,
            ranges,
            index: 0,
            position: 0,
        }
    }
}
impl Read for RangeReader<'_> {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        let Some(range) = self.ranges.get(self.index) else {
            return Ok(0);
        };
        if self.position == 0 {
            self.file.seek(SeekFrom::Start(range.offset))?;
        }
        let limit = (range.bytes - self.position).min(output.len() as u64) as usize;
        let count = self.file.read(&mut output[..limit])?;
        self.position += count as u64;
        if self.position == range.bytes {
            self.index += 1;
            self.position = 0;
        }
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use std::fs::OpenOptions;

    #[test]
    fn image_length_accepts_larger_factory_layouts_with_sector_aligned_bounds() {
        let max = 64 * 1024 * 1024 * 1024;
        assert_eq!(MAX_IMAGE_BYTES, max);
        for length in [ROOT_BYTES, MIN_IMAGE_BYTES, 31 * 1024 * 1024 * 1024, max] {
            assert!(valid_image_length(length));
        }
        for length in [0, ROOT_BYTES - 512, max + 512, u64::MAX] {
            assert!(!valid_image_length(length));
        }
        assert!(!valid_image_length(31 * 1024 * 1024 * 1024 + 1));
    }

    struct Fixture(std::path::PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    fn capsule(file: &mut File, manifest: &Manifest, signer: &SigningKey) {
        let encoded = serde_json::to_vec(manifest).unwrap();
        let mut signed = DOMAIN.to_vec();
        signed.extend_from_slice(&encoded);
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&signer.sign(&signed).to_bytes());
        bytes.extend_from_slice(&encoded);
        bytes.resize(CAPSULE_BYTES, 0);
        file.seek(SeekFrom::Start(OFFSET)).unwrap();
        file.write_all(&bytes).unwrap();
    }
    #[test]
    fn same_img_verifies_whole_disk_and_extracts_only_authenticated_payloads() {
        let path = std::env::temp_dir().join(format!(
            "elysium-img-test-{}-{}.fixture",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _cleanup = Fixture(path.clone());
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        let length = 2 * 1024 * 1024 + ROOT_BYTES + 512;
        file.set_len(length).unwrap();
        file.seek(SeekFrom::Start(510)).unwrap();
        file.write_all(b"\x55\xaaEFI PART").unwrap();
        file.seek(SeekFrom::Start(1024 * 1024)).unwrap();
        file.write_all(b"a").unwrap();
        file.seek(SeekFrom::Start(1024 * 1024 + 1024)).unwrap();
        file.write_all(b"bc").unwrap();
        let signer = SigningKey::from_bytes(&[37; 32]);
        let key = signer.verifying_key().to_bytes();
        let mut zeros = Sha256::new();
        for _ in 0..4096 {
            zeros.update([0; 128 * 1024]);
        }
        let mut manifest = Manifest {
            schema_version: 1,
            image_bytes: length,
            image_sha256: String::new(),
            rootfs_offset: 2 * 1024 * 1024,
            kernel_ranges: vec![
                Range {
                    offset: 1024 * 1024,
                    bytes: 1,
                },
                Range {
                    offset: 1024 * 1024 + 1024,
                    bytes: 2,
                },
            ],
            update: UpdateManifest {
                schema_version: 1,
                application_api: None,
                product: "Elysium OS".into(),
                architecture: "x86_64".into(),
                layout: "elysium-ab-v1-development".into(),
                version: "0.2.0-r2000".into(),
                release_counter: 2000,
                configuration_schema: CONFIGURATION_SCHEMA,
                development: true,
                key_id: hex_sha256(&key),
                kernel: Payload {
                    bytes: 3,
                    sha256: hex_sha256(b"abc"),
                },
                rootfs: Payload {
                    bytes: ROOT_BYTES,
                    sha256: format!("{:x}", zeros.finalize()),
                },
            },
        };
        // Independent whole-image hash with the initially empty capsule gap.
        file.seek(SeekFrom::Start(0)).unwrap();
        let mut hash = Sha256::new();
        let mut buffer = [0; 128 * 1024];
        loop {
            let count = file.read(&mut buffer).unwrap();
            if count == 0 {
                break;
            }
            hash.update(&buffer[..count]);
        }
        manifest.image_sha256 = format!("{:x}", hash.finalize());
        capsule(&mut file, &manifest, &signer);
        let policy = UpdatePolicy {
            installed_counter: 1999,
            allow_development: true,
        };
        let mut verified = verify(file.try_clone().unwrap(), &key, &policy).unwrap();
        let mut kernel = Vec::new();
        verified
            .copy_payload(PayloadKind::Kernel, &mut kernel)
            .unwrap();
        assert_eq!(kernel, b"abc");
        assert!(
            inspect(
                file.try_clone().unwrap(),
                &key,
                &UpdatePolicy {
                    installed_counter: 2000,
                    allow_development: true
                }
            )
            .is_err()
        );
        assert!(
            inspect(
                file.try_clone().unwrap(),
                &SigningKey::from_bytes(&[38; 32]).verifying_key().to_bytes(),
                &policy
            )
            .is_err()
        );
        manifest.kernel_ranges[0].offset = manifest.rootfs_offset;
        capsule(&mut file, &manifest, &signer);
        assert!(inspect(file.try_clone().unwrap(), &key, &policy).is_err());
        manifest.kernel_ranges[0].offset = 1024 * 1024;
        capsule(&mut file, &manifest, &signer);
        // Corruption outside either extracted payload still invalidates the whole IMG.
        file.seek(SeekFrom::Start(1024 * 1024 + 333)).unwrap();
        file.write_all(b"x").unwrap();
        assert!(verify(file.try_clone().unwrap(), &key, &policy).is_err());
        file.set_len(length - 512).unwrap();
        assert!(inspect(file.try_clone().unwrap(), &key, &policy).is_err());
    }
}
