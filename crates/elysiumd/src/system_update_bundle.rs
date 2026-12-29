//! Signed U3 payload format. Verification holds the original descriptor; no target writes.
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
};

pub const MAGIC: &[u8; 8] = b"ELYUPD1\0";
pub const SIGNING_DOMAIN: &[u8] = b"Elysium OS system update v1\0";
// Legacy A/B payload and the minimum filesystem accepted by the single-root installer.
pub const ROOT_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_SINGLE_ROOT_BYTES: u64 = 32 * 1024 * 1024 * 1024;
pub const CONFIGURATION_SCHEMA: u32 = 2;
const MAX_MANIFEST_BYTES: u32 = 16 * 1024;
const MAX_KERNEL_BYTES: u64 = 20 * 1024 * 1024;
pub const MAX_BUNDLE_BYTES: u64 = 76 + MAX_MANIFEST_BYTES as u64 + MAX_KERNEL_BYTES + MAX_SINGLE_ROOT_BYTES;
#[path = "system_update_image.rs"]
mod image;
pub use image::{MAX_IMAGE_BYTES, MIN_IMAGE_BYTES};

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Payload {
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateManifest {
    pub schema_version: u32,
    /// Old readers deny unknown fields. They must never install an image
    /// requiring application migration with the pre-migration writer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_api: Option<u32>,
    pub product: String,
    pub architecture: String,
    pub layout: String,
    pub version: String,
    pub release_counter: u64,
    pub configuration_schema: u32,
    pub development: bool,
    pub key_id: String,
    pub kernel: Payload,
    pub rootfs: Payload,
}

/// Supplied by installed, trusted state, never by a download or its manifest.
pub struct UpdatePolicy {
    pub installed_counter: u64,
    pub allow_development: bool,
}

/// Authenticated discovery metadata. It never authorizes copying unverified payloads.
pub struct ReleaseHeader {
    pub manifest: UpdateManifest,
    pub manifest_sha256: String,
    pub bundle_bytes: u64,
}

pub fn inspect_release_header(
    bytes: &[u8],
    key: &[u8; 32],
    policy: &UpdatePolicy,
) -> Result<ReleaseHeader> {
    if bytes.len() < 76 || &bytes[..8] != MAGIC {
        return Err(Error::Refused("invalid release header"));
    }
    let length = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    if length == 0 || length > MAX_MANIFEST_BYTES || bytes.len() != 76 + length as usize {
        return Err(Error::Refused("invalid release header length"));
    }
    let encoded = &bytes[76..];
    let signature = bytes[12..76].try_into().unwrap();
    let manifest = authenticate(encoded, signature, key, policy)?;
    let bundle_bytes = bytes.len() as u64 + manifest.kernel.bytes + manifest.rootfs.bytes;
    Ok(ReleaseHeader {
        manifest,
        manifest_sha256: hex_sha256(encoded),
        bundle_bytes,
    })
}

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Refused(&'static str),
}
impl From<std::io::Error> for Error {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "update I/O: {error}"),
            Self::Refused(reason) => write!(f, "update refused: {reason}"),
        }
    }
}
impl std::error::Error for Error {}
type Result<T> = std::result::Result<T, Error>;

pub fn hex_sha256(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn valid_single_payload(bytes: u64) -> bool {
    (ROOT_BYTES..=MAX_SINGLE_ROOT_BYTES).contains(&bytes) && bytes.is_multiple_of(1024 * 1024)
}

fn validate_manifest(
    manifest: &UpdateManifest,
    policy: &UpdatePolicy,
    key: &[u8; 32],
) -> Result<()> {
    if manifest.application_api.is_some_and(|api| api != 1)
        || (manifest.layout == "elysium-single-v1-development"
            && manifest.release_counter >= 1282 && manifest.application_api != Some(1))
    {
        return Err(Error::Refused("incompatible application interface"));
    }
    if manifest.schema_version != 1
        || manifest.product != "Elysium OS"
        || manifest.architecture != "x86_64"
        || !matches!(manifest.layout.as_str(), "elysium-ab-v1-development" | "elysium-single-v1-development")
        || manifest.configuration_schema != CONFIGURATION_SCHEMA
    {
        return Err(Error::Refused(
            "unsupported product, architecture, layout or schema",
        ));
    }
    if !manifest.development || !policy.allow_development {
        return Err(Error::Refused(
            "development format requires installed development policy",
        ));
    }
    if manifest.version.is_empty()
        || manifest.version.len() > 64
        || !manifest
            .version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_+".contains(&b))
        || manifest.release_counter <= policy.installed_counter
    {
        return Err(Error::Refused(
            "invalid version or non-increasing release counter",
        ));
    }
    if manifest.key_id != hex_sha256(key)
        || !valid_digest(&manifest.kernel.sha256)
        || !valid_digest(&manifest.rootfs.sha256)
        || manifest.kernel.bytes == 0
        || manifest.kernel.bytes > MAX_KERNEL_BYTES
        || (manifest.rootfs.bytes != ROOT_BYTES
            && (manifest.layout != "elysium-single-v1-development"
                || manifest.application_api != Some(1)
                || !valid_single_payload(manifest.rootfs.bytes)))
    {
        return Err(Error::Refused(
            "invalid signing key identity or payload bounds",
        ));
    }
    Ok(())
}

fn authenticate(
    bytes: &[u8],
    signature: &[u8; 64],
    key: &[u8; 32],
    policy: &UpdatePolicy,
) -> Result<UpdateManifest> {
    let key = VerifyingKey::from_bytes(key)
        .map_err(|_| Error::Refused("invalid installed public key"))?;
    let mut message = Vec::with_capacity(SIGNING_DOMAIN.len() + bytes.len());
    message.extend_from_slice(SIGNING_DOMAIN);
    message.extend_from_slice(bytes);
    key.verify_strict(&message, &Signature::from_bytes(signature))
        .map_err(|_| Error::Refused("release signature mismatch"))?;
    let manifest: UpdateManifest =
        serde_json::from_slice(bytes).map_err(|_| Error::Refused("invalid release manifest"))?;
    validate_manifest(&manifest, policy, key.as_bytes())?;
    Ok(manifest)
}

#[derive(Clone, Copy)]
pub enum PayloadKind {
    Kernel,
    Rootfs,
}

/// The descriptor remains private to avoid path substitution after verification.
pub struct VerifiedBundle {
    file: File,
    manifest: UpdateManifest,
    kernel_ranges: Vec<image::Range>,
    rootfs_offset: u64,
    image_digest: Option<String>,
    manifest_sha256: String,
}
impl VerifiedBundle {
    #[cfg(target_os = "linux")]
    pub(crate) fn is_system_image(&self) -> bool {
        self.image_digest.is_some()
    }
    pub fn manifest(&self) -> &UpdateManifest {
        &self.manifest
    }
    pub fn manifest_sha256(&self) -> &str {
        &self.manifest_sha256
    }

    /// Rehash while copying: a changed source must never be armed for boot.
    pub fn copy_payload(&mut self, kind: PayloadKind, output: &mut impl Write) -> Result<()> {
        let root = [image::Range {
            offset: self.rootfs_offset,
            bytes: self.manifest.rootfs.bytes,
        }];
        let (ranges, payload) = match kind {
            PayloadKind::Kernel => (self.kernel_ranges.as_slice(), &self.manifest.kernel),
            PayloadKind::Rootfs => (root.as_slice(), &self.manifest.rootfs),
        };
        checked_copy(
            &mut image::RangeReader::new(&mut self.file, ranges),
            output,
            payload,
        )
    }
}

fn checked_copy(input: &mut impl Read, output: &mut impl Write, payload: &Payload) -> Result<()> {
    let mut remaining = payload.bytes;
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 128 * 1024];
    while remaining > 0 {
        let request = remaining.min(buffer.len() as u64) as usize;
        input.read_exact(&mut buffer[..request])?;
        hash.update(&buffer[..request]);
        output.write_all(&buffer[..request])?;
        remaining -= request as u64;
    }
    if format!("{:x}", hash.finalize()) != payload.sha256 {
        return Err(Error::Refused("payload checksum mismatch"));
    }
    Ok(())
}

fn verify_header(mut file: File, key: &[u8; 32], policy: &UpdatePolicy) -> Result<VerifiedBundle> {
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(Error::Refused("bundle must be a regular file"));
    }
    file.seek(SeekFrom::Start(0))?;
    let mut header = [0u8; 12];
    file.read_exact(&mut header)?;
    if &header[..8] != MAGIC {
        return image::inspect(file, key, policy);
    }
    let manifest_length = u32::from_le_bytes(header[8..12].try_into().unwrap());
    if manifest_length == 0 || manifest_length > MAX_MANIFEST_BYTES {
        return Err(Error::Refused("manifest length exceeds limit"));
    }
    let mut signature = [0u8; 64];
    file.read_exact(&mut signature)?;
    let mut manifest_bytes = vec![0; manifest_length as usize];
    file.read_exact(&mut manifest_bytes)?;
    let manifest = authenticate(&manifest_bytes, &signature, key, policy)?;
    let kernel_offset = 12 + 64 + u64::from(manifest_length);
    let expected = kernel_offset + manifest.kernel.bytes + manifest.rootfs.bytes;
    if expected != metadata.len() {
        return Err(Error::Refused(
            "truncated bundle or unrecognized trailing bytes",
        ));
    }
    Ok(VerifiedBundle {
        file,
        kernel_ranges: vec![image::Range {
            offset: kernel_offset,
            bytes: manifest.kernel.bytes,
        }],
        rootfs_offset: kernel_offset + manifest.kernel.bytes,
        image_digest: None,
        manifest,
        manifest_sha256: hex_sha256(&manifest_bytes),
    })
}

#[cfg(target_os = "linux")]
pub(crate) fn inspect_header(
    file: File,
    key: &[u8; 32],
    policy: &UpdatePolicy,
) -> Result<(UpdateManifest, String)> {
    let checked = verify_header(file, key, policy)?;
    Ok((checked.manifest, checked.manifest_sha256))
}

pub fn verify(file: File, key: &[u8; 32], policy: &UpdatePolicy) -> Result<VerifiedBundle> {
    let mut bundle = verify_header(file, key, policy)?;
    if let Some(expected) = &bundle.image_digest {
        image::check_digest(&mut bundle.file, expected)?;
    }
    bundle.copy_payload(PayloadKind::Kernel, &mut std::io::sink())?;
    bundle.copy_payload(PayloadKind::Rootfs, &mut std::io::sink())?;
    Ok(bundle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn manifest(key: &[u8; 32]) -> UpdateManifest {
        UpdateManifest {
            schema_version: 1,
            application_api: None,
            product: "Elysium OS".into(),
            architecture: "x86_64".into(),
            layout: "elysium-ab-v1-development".into(),
            version: "0.1.0-r1040".into(),
            release_counter: 1040,
            configuration_schema: CONFIGURATION_SCHEMA,
            development: true,
            key_id: hex_sha256(key),
            kernel: Payload {
                bytes: 3,
                sha256: hex_sha256(b"abc"),
            },
            rootfs: Payload {
                bytes: ROOT_BYTES,
                sha256: "a".repeat(64),
            },
        }
    }
    fn policy() -> UpdatePolicy {
        UpdatePolicy {
            installed_counter: 1039,
            allow_development: true,
        }
    }

    #[test]
    fn single_root_os_cannot_skip_or_change_the_application_contract() {
        let key = [1;32];
        let mut m = manifest(&key);
        m.layout = "elysium-single-v1-development".into();
        m.release_counter = 1281;
        assert!(validate_manifest(&m, &policy(), &key).is_ok());
        m.release_counter = 1282;
        assert!(validate_manifest(&m, &policy(), &key).is_err());
        m.application_api = Some(2);
        assert!(validate_manifest(&m, &policy(), &key).is_err());
        m.application_api = Some(1);
        assert!(validate_manifest(&m, &policy(), &key).is_ok());
    }

    #[test]
    fn only_single_root_can_use_larger_signed_payloads() {
        let key = [1; 32];
        let mut m = manifest(&key);
        m.rootfs.bytes = ROOT_BYTES + (16 << 20);
        m.application_api = Some(1);
        assert!(validate_manifest(&m, &policy(), &key).is_err());
        m.layout = "elysium-single-v1-development".into();
        m.application_api = None;
        assert!(validate_manifest(&m, &policy(), &key).is_err());
        m.application_api = Some(1);
        for bytes in [ROOT_BYTES, ROOT_BYTES + (1 << 20), 640 << 20, 2 << 30, MAX_SINGLE_ROOT_BYTES] {
            m.rootfs.bytes = bytes;
            assert!(validate_manifest(&m, &policy(), &key).is_ok());
        }
        for bytes in [0, ROOT_BYTES - 1, ROOT_BYTES + 1, MAX_SINGLE_ROOT_BYTES + (1 << 20), u64::MAX] {
            m.rootfs.bytes = bytes;
            assert!(validate_manifest(&m, &policy(), &key).is_err());
        }
    }

    #[test]
    fn discovery_uses_the_exact_signed_bundle_header_without_payload_authority() {
        let signer = SigningKey::from_bytes(&[7; 32]);
        let key = signer.verifying_key().to_bytes();
        let encoded = serde_json::to_vec(&manifest(&key)).unwrap();
        let mut message = SIGNING_DOMAIN.to_vec();
        message.extend_from_slice(&encoded);
        let mut header = MAGIC.to_vec();
        header.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
        header.extend_from_slice(&signer.sign(&message).to_bytes());
        header.extend_from_slice(&encoded);
        let release = inspect_release_header(&header, &key, &policy()).unwrap();
        assert_eq!(release.manifest, manifest(&key));
        assert_eq!(release.manifest_sha256, hex_sha256(&encoded));
        assert_eq!(release.bundle_bytes, header.len() as u64 + 3 + ROOT_BYTES);
        let mut extra = header.clone();
        extra.push(0);
        assert!(inspect_release_header(&extra, &key, &policy()).is_err());
        assert!(inspect_release_header(&header[..header.len() - 1], &key, &policy()).is_err());
        header[12] ^= 1;
        assert!(inspect_release_header(&header, &key, &policy()).is_err());
    }
    #[test]
    fn signed_bytes_are_bound_to_domain_key_and_exact_manifest() {
        let signer = SigningKey::from_bytes(&[7; 32]);
        let key = signer.verifying_key().to_bytes();
        let bytes = serde_json::to_vec(&manifest(&key)).unwrap();
        let mut message = SIGNING_DOMAIN.to_vec();
        message.extend_from_slice(&bytes);
        let signature = signer.sign(&message).to_bytes();
        assert_eq!(
            authenticate(&bytes, &signature, &key, &policy()).unwrap(),
            manifest(&key)
        );
        let mut changed = bytes.clone();
        changed.push(b' ');
        assert!(authenticate(&changed, &signature, &key, &policy()).is_err());
        assert!(
            authenticate(
                &bytes,
                &signature,
                &SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes(),
                &policy()
            )
            .is_err()
        );
        assert!(authenticate(&bytes, &signer.sign(&bytes).to_bytes(), &key, &policy()).is_err());
    }

    #[test]
    fn authentic_but_incompatible_or_downgrade_releases_are_rejected() {
        let key = SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes();
        let good = manifest(&key);
        let mut invalid = Vec::new();
        let mut m = good.clone();
        m.architecture = "aarch64".into();
        invalid.push(m);
        let mut m = good.clone();
        m.product = "other".into();
        invalid.push(m);
        let mut m = good.clone();
        m.layout = "other".into();
        invalid.push(m);
        let mut m = good.clone();
        m.configuration_schema = 1;
        invalid.push(m);
        let mut m = good.clone();
        m.release_counter = 1039;
        invalid.push(m);
        let mut m = good.clone();
        m.rootfs.bytes -= 1;
        invalid.push(m);
        let mut m = good.clone();
        m.kernel.bytes = MAX_KERNEL_BYTES + 1;
        invalid.push(m);
        let mut m = good.clone();
        m.kernel.sha256 = "A".repeat(64);
        invalid.push(m);
        let mut m = good.clone();
        m.key_id = "b".repeat(64);
        invalid.push(m);
        let mut m = good.clone();
        m.version = "../bad".into();
        invalid.push(m);
        assert!(validate_manifest(&good, &policy(), &key).is_ok());
        for value in invalid {
            assert!(validate_manifest(&value, &policy(), &key).is_err());
        }
        assert!(
            validate_manifest(
                &good,
                &UpdatePolicy {
                    installed_counter: 1,
                    allow_development: false
                },
                &key
            )
            .is_err()
        );
    }

    #[test]
    fn duplicate_or_unknown_manifest_fields_are_rejected_after_signature() {
        let signer = SigningKey::from_bytes(&[7; 32]);
        let key = signer.verifying_key().to_bytes();
        let bytes = serde_json::to_string(&manifest(&key)).unwrap();
        for extra in [r#","version":"other"}"#, r#","surprise":true}"#] {
            let value = format!("{}{extra}", &bytes[..bytes.len() - 1]);
            let mut message = SIGNING_DOMAIN.to_vec();
            message.extend_from_slice(value.as_bytes());
            assert!(
                authenticate(
                    value.as_bytes(),
                    &signer.sign(&message).to_bytes(),
                    &key,
                    &policy()
                )
                .is_err()
            );
        }
    }

    #[test]
    fn copying_detects_corruption_and_truncation() {
        let payload = Payload {
            bytes: 3,
            sha256: hex_sha256(b"abc"),
        };
        let mut output = Vec::new();
        checked_copy(&mut &b"abc"[..], &mut output, &payload).unwrap();
        assert_eq!(output, b"abc");
        assert!(checked_copy(&mut &b"abd"[..], &mut Vec::new(), &payload).is_err());
        assert!(checked_copy(&mut &b"ab"[..], &mut Vec::new(), &payload).is_err());
    }
}
