//! Verify a Docker-save archive without extracting it on the router.
use flate2::read::MultiGzDecoder;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read, Seek, SeekFrom},
    time::Instant,
};

const MAX_ARCHIVE: u64 = 1024 * 1024 * 1024;
const MAX_EXPANDED: u64 = 8 * 1024 * 1024 * 1024;
const MAX_JSON: u64 = 256 * 1024;
const MAX_ENTRIES: usize = 128;
const BLOB: &str = "blobs/sha256/";

#[derive(Debug)]
pub(crate) enum Error {
    InvalidArchive,
    HashMismatch,
    UnsupportedPlatform,
    SizeLimit,
    TimedOut,
    Read(io::Error),
}

#[derive(Debug)]
pub(crate) struct VerifiedArchive {
    pub image_id: String,
    pub tags: Vec<String>,
    pub archive_bytes: u64,
    pub expanded_layer_bytes: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct DockerItem {
    config: String,
    repo_tags: Option<Vec<String>>,
    layers: Vec<String>,
}

#[derive(Deserialize)]
struct ImageConfig {
    os: String,
    architecture: String,
    rootfs: RootFilesystem,
}

#[derive(Deserialize)]
struct RootFilesystem {
    #[serde(rename = "type")]
    kind: String,
    diff_ids: Vec<String>,
}

#[derive(Clone, Copy)]
struct Member {
    offset: u64,
    size: u64,
}

fn valid_digest(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn blob_digest(name: &str) -> Option<&str> {
    name.strip_prefix(BLOB).filter(|value| valid_digest(value))
}

fn check_time(deadline: Instant) -> Result<(), Error> {
    if Instant::now() >= deadline {
        return Err(Error::TimedOut);
    }
    Ok(())
}

fn read_hash(
    reader: &mut impl Read,
    limit: u64,
    deadline: Instant,
) -> Result<(u64, String), Error> {
    let mut bytes = [0_u8; 64 * 1024];
    let mut consumed = 0;
    let mut hash = Sha256::new();
    loop {
        check_time(deadline)?;
        let count = reader.read(&mut bytes).map_err(Error::Read)?;
        if count == 0 {
            return Ok((consumed, format!("{:x}", hash.finalize())));
        }
        consumed += count as u64;
        if consumed > limit {
            return Err(Error::SizeLimit);
        }
        hash.update(&bytes[..count]);
    }
}

fn scan(
    reader: &mut (impl Read + Seek),
    raw_bytes: u64,
    deadline: Instant,
) -> Result<BTreeMap<String, Member>, Error> {
    let mut files = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut member_end = 0;
    reader.seek(SeekFrom::Start(0)).map_err(Error::Read)?;
    {
        let mut archive = tar::Archive::new(&mut *reader);
        let entries = archive.entries_with_seek().map_err(Error::Read)?.raw(true);
        for (index, entry) in entries.enumerate() {
            check_time(deadline)?;
            if index >= MAX_ENTRIES {
                return Err(Error::SizeLimit);
            }
            let entry = entry.map_err(|_| Error::InvalidArchive)?;
            let path = entry.path_bytes();
            let name = std::str::from_utf8(&path).map_err(|_| Error::InvalidArchive)?;
            let kind = entry.header().entry_type();
            let name = if kind.is_dir() {
                name.trim_end_matches('/')
            } else {
                name
            };
            if !seen.insert(name.to_owned()) || entry.raw_header_position() != member_end {
                return Err(Error::InvalidArchive);
            }
            let offset = entry.raw_file_position();
            let size = entry.size();
            member_end = offset
                .checked_add(size.checked_add(511).ok_or(Error::InvalidArchive)? & !511)
                .filter(|value| *value <= raw_bytes)
                .ok_or(Error::InvalidArchive)?;
            if kind.is_dir() && size == 0 && matches!(name, "blobs" | "blobs/sha256") {
                continue;
            }
            if !kind.is_file()
                || !(matches!(
                    name,
                    "manifest.json" | "index.json" | "oci-layout" | "repositories"
                ) || blob_digest(name).is_some())
            {
                return Err(Error::InvalidArchive);
            }
            files.insert(name.to_owned(), Member { offset, size });
        }
    }
    if raw_bytes < member_end + 1024 || raw_bytes - member_end > 10240 {
        return Err(Error::InvalidArchive);
    }
    reader
        .seek(SeekFrom::Start(member_end))
        .map_err(Error::Read)?;
    let mut end_marker = Vec::with_capacity(10240);
    (&mut *reader)
        .take(raw_bytes - member_end)
        .read_to_end(&mut end_marker)
        .map_err(Error::Read)?;
    if end_marker.len() as u64 != raw_bytes - member_end
        || end_marker.iter().any(|&value| value != 0)
    {
        return Err(Error::InvalidArchive);
    }
    Ok(files)
}

fn json_member(
    reader: &mut (impl Read + Seek),
    files: &BTreeMap<String, Member>,
    name: &str,
) -> Result<Vec<u8>, Error> {
    let segment = files.get(name).ok_or(Error::InvalidArchive)?;
    if segment.size == 0 || segment.size > MAX_JSON {
        return Err(Error::SizeLimit);
    }
    reader
        .seek(SeekFrom::Start(segment.offset))
        .map_err(Error::Read)?;
    let mut bytes = vec![0; segment.size as usize];
    reader.read_exact(&mut bytes).map_err(Error::Read)?;
    Ok(bytes)
}

pub(crate) fn normalized_tag(tag: &str) -> Option<String> {
    let (name, version) = tag.rsplit_once(':')?;
    if name.len() > 220
        || version.is_empty()
        || version.len() > 128
        || !version.as_bytes()[0].is_ascii_alphanumeric()
        || !version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        || name.split('/').any(|part| {
            part.is_empty()
                || !part.as_bytes()[0].is_ascii_alphanumeric()
                || !part
                    .as_bytes()
                    .last()
                    .is_some_and(u8::is_ascii_alphanumeric)
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.-".contains(&b))
        })
    {
        return None;
    }
    let (domain, path) = match name.split_once('/') {
        Some(("docker.io" | "index.docker.io", path)) => ("docker.io", path),
        Some((host, path)) if host.contains('.') || host == "localhost" => (host, path),
        _ => ("docker.io", name),
    };
    let shorthand = if domain == "docker.io" && !path.contains('/') {
        "library/"
    } else {
        ""
    };
    Some(format!("{domain}/{shorthand}{path}:{version}"))
}

pub(crate) fn verify(
    reader: &mut (impl Read + Seek),
    raw_bytes: u64,
    expected_sha256: &str,
    deadline: Instant,
) -> Result<VerifiedArchive, Error> {
    if !(1024..=MAX_ARCHIVE).contains(&raw_bytes) || !raw_bytes.is_multiple_of(512) {
        return Err(Error::SizeLimit);
    }
    reader.seek(SeekFrom::Start(0)).map_err(Error::Read)?;
    let (consumed, digest) = read_hash(reader, raw_bytes, deadline)?;
    if consumed != raw_bytes || digest != expected_sha256 {
        return Err(Error::HashMismatch);
    }
    let files = scan(reader, raw_bytes, deadline)?;
    let manifest = json_member(reader, &files, "manifest.json")?;
    let manifest: [DockerItem; 1] =
        serde_json::from_slice(&manifest).map_err(|_| Error::InvalidArchive)?;
    let [item] = manifest;
    let tags = item.repo_tags.unwrap_or_default();
    if tags.len() > 16 {
        return Err(Error::SizeLimit);
    }
    let mut normalized = BTreeSet::new();
    for tag in &tags {
        let tag = normalized_tag(tag).ok_or(Error::InvalidArchive)?;
        if !normalized.insert(tag) {
            return Err(Error::InvalidArchive);
        }
    }
    let expected_config = blob_digest(&item.config).ok_or(Error::InvalidArchive)?;
    let config = json_member(reader, &files, &item.config)?;
    let actual_config = crate::system_update_bundle::hex_sha256(&config);
    if actual_config != expected_config {
        return Err(Error::HashMismatch);
    }
    let parsed: ImageConfig = serde_json::from_slice(&config).map_err(|_| Error::InvalidArchive)?;
    if parsed.os != "linux" || parsed.architecture != "amd64" {
        return Err(Error::UnsupportedPlatform);
    }
    if parsed.rootfs.kind != "layers"
        || item.layers.len() > 64
        || item.layers.len() != parsed.rootfs.diff_ids.len()
    {
        return Err(Error::InvalidArchive);
    }
    let mut expanded_layer_bytes = 0;
    for (name, diff) in item.layers.iter().zip(&parsed.rootfs.diff_ids) {
        let expected_blob = blob_digest(name).ok_or(Error::InvalidArchive)?;
        let member = files.get(name).ok_or(Error::InvalidArchive)?;
        let expected_diff = diff
            .strip_prefix("sha256:")
            .filter(|value| valid_digest(value))
            .ok_or(Error::InvalidArchive)?;
        if name == &item.config || member.size < 2 {
            return Err(Error::InvalidArchive);
        }
        reader
            .seek(SeekFrom::Start(member.offset))
            .map_err(Error::Read)?;
        let (size, digest) =
            read_hash(&mut (&mut *reader).take(member.size), member.size, deadline)?;
        if size != member.size || digest != expected_blob {
            return Err(Error::HashMismatch);
        }
        reader
            .seek(SeekFrom::Start(member.offset))
            .map_err(Error::Read)?;
        let mut magic = [0; 2];
        reader.read_exact(&mut magic).map_err(Error::Read)?;
        let remaining = MAX_EXPANDED
            .checked_sub(expanded_layer_bytes)
            .ok_or(Error::SizeLimit)?;
        let size = if magic == [0x1f, 0x8b] {
            reader
                .seek(SeekFrom::Start(member.offset))
                .map_err(Error::Read)?;
            let mut compressed = MultiGzDecoder::new((&mut *reader).take(member.size));
            let (size, digest) = read_hash(&mut compressed, remaining, deadline)?;
            if digest != expected_diff {
                return Err(Error::HashMismatch);
            }
            size
        } else {
            if expected_diff != expected_blob || member.size > remaining {
                return Err(Error::InvalidArchive);
            }
            member.size
        };
        expanded_layer_bytes += size;
    }
    reader.seek(SeekFrom::Start(0)).map_err(Error::Read)?;
    Ok(VerifiedArchive {
        image_id: format!("sha256:{actual_config}"),
        tags,
        archive_bytes: raw_bytes,
        expanded_layer_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};
    use std::io::{Cursor, Write};
    use std::time::Duration;

    fn append(builder: &mut tar::Builder<Vec<u8>>, name: &str, bytes: &[u8]) {
        let mut header = tar::Header::new_ustar();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o600);
        builder.append_data(&mut header, name, bytes).unwrap();
    }

    fn image(architecture: &str, tags: &[&str]) -> Vec<u8> {
        let mut layer = tar::Builder::new(Vec::new());
        append(&mut layer, "sample.txt", b"payload");
        let layer = layer.into_inner().unwrap();
        let mut compressed = GzEncoder::new(Vec::new(), Compression::default());
        compressed.write_all(&layer).unwrap();
        let compressed = compressed.finish().unwrap();
        let layer_name = format!("{BLOB}{:x}", Sha256::digest(&compressed));
        let config = serde_json::to_vec(&serde_json::json!({
            "architecture":architecture,"os":"linux",
            "rootfs":{"type":"layers","diff_ids":[format!("sha256:{:x}", Sha256::digest(&layer))]}
        }))
        .unwrap();
        let config_name = format!("{BLOB}{:x}", Sha256::digest(&config));
        let manifest = serde_json::to_vec(
            &serde_json::json!([{"Config":config_name,"RepoTags":tags,"Layers":[layer_name]}]),
        )
        .unwrap();
        let mut archive = tar::Builder::new(Vec::new());
        append(&mut archive, &config_name, &config);
        append(&mut archive, &layer_name, &compressed);
        append(&mut archive, "manifest.json", &manifest);
        archive.into_inner().unwrap()
    }

    fn check(bytes: &[u8], expected: &str) -> Result<VerifiedArchive, Error> {
        verify(
            &mut Cursor::new(bytes),
            bytes.len() as u64,
            expected,
            Instant::now() + Duration::from_secs(30),
        )
    }

    #[test]
    fn verifies_image_and_expanded_layers_and_refuses_wrong_platform() {
        let raw = image("amd64", &["elysium-test:stable"]);
        let checked = check(&raw, &format!("{:x}", Sha256::digest(&raw))).unwrap();
        assert!(checked.image_id.starts_with("sha256:"));
        assert_eq!(checked.archive_bytes, raw.len() as u64);
        assert_eq!(checked.expanded_layer_bytes, 2048);
        assert!(matches!(
            check(&raw, &"0".repeat(64)),
            Err(Error::HashMismatch)
        ));

        let raw = image("arm64", &[]);
        assert!(matches!(
            check(&raw, &format!("{:x}", Sha256::digest(&raw))),
            Err(Error::UnsupportedPlatform)
        ));
    }

    #[test]
    fn aliases_are_compared_by_the_engine_reference_and_trailing_entries_fail() {
        let raw = image("amd64", &["test:stable", "docker.io/library/test:stable"]);
        assert!(matches!(
            check(&raw, &format!("{:x}", Sha256::digest(&raw))),
            Err(Error::InvalidArchive)
        ));
        let mut raw = image("amd64", &[]);
        raw.extend([1_u8; 512]);
        assert!(matches!(
            check(&raw, &format!("{:x}", Sha256::digest(&raw))),
            Err(Error::InvalidArchive)
        ));
        assert_eq!(
            normalized_tag("elysium/chat:0.1.55").as_deref(),
            Some("docker.io/elysium/chat:0.1.55")
        );
    }
}
