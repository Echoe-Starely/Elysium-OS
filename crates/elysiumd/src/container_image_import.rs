//! A single authorized import into the already running local Docker engine.
use super::*;
use crate::{
    container_archive_preflight::{self as archive, VerifiedArchive},
    storage_file_policy::MAX_BYTES,
};
use std::{collections::BTreeSet, os::unix::fs::MetadataExt};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Receipt {
    image_id: String,
    tags: Vec<String>,
    archive_bytes: u64,
    expanded_layer_bytes: u64,
    already_present: bool,
}

fn same_file(first: &fs::Metadata, after: &fs::Metadata) -> bool {
    first.dev() == after.dev()
        && first.ino() == after.ino()
        && first.len() == after.len()
        && first.mtime() == after.mtime()
        && first.mtime_nsec() == after.mtime_nsec()
        && first.ctime() == after.ctime()
        && first.ctime_nsec() == after.ctime_nsec()
        && first.nlink() == 1
        && after.nlink() == 1
}

fn archive_error(error: archive::Error) -> &'static str {
    match error {
        archive::Error::InvalidArchive => "invalid_container_image_archive",
        archive::Error::HashMismatch => "container_image_archive_digest_mismatch",
        archive::Error::UnsupportedPlatform => "container_image_platform_unsupported",
        archive::Error::SizeLimit => "container_image_archive_limit",
        archive::Error::TimedOut => "container_image_verification_timed_out",
        archive::Error::Read(error) if error.kind() == io::ErrorKind::InvalidData => {
            "invalid_container_image_archive"
        }
        archive::Error::Read(_) => "container_image_archive_unavailable",
    }
}

pub(crate) fn perform(
    token: &str,
    expected_sha: &str,
    authorized: impl Fn() -> bool,
    stage: impl Fn(&'static str),
) -> Result<Receipt, &'static str> {
    let mut input =
        storage_files::open_user_file(token, MAX_BYTES).map_err(|error| match error {
            storage_files::FilesError::InvalidPath => "invalid_storage_file",
            storage_files::FilesError::DirectoryNotFound => "container_image_archive_absent",
            storage_files::FilesError::FileTooLarge => "container_image_archive_limit",
            _ => "container_image_archive_unavailable",
        })?;
    let before = input
        .file
        .metadata()
        .map_err(|_| "container_image_archive_unavailable")?;
    stage("verifying");
    let verified = archive::verify(
        &mut input.file,
        input.size_bytes,
        expected_sha,
        Instant::now() + Duration::from_secs(180),
    )
    .map_err(archive_error)?;
    let guard = crate::system_mutation::Shared::acquire().map_err(|error| {
        if error.kind() == io::ErrorKind::WouldBlock {
            "container_operation_busy"
        } else {
            "container_engine_unavailable"
        }
    })?;
    let _management = lock_ready().map_err(|error| match error {
        Error::Busy => "container_operation_busy",
        _ => "container_engine_unavailable",
    })?;
    if boot_mode::containers_suppressed().map_err(|_| "container_engine_unavailable")? {
        return Err("container_operation_busy");
    }
    stage("checkingSpaceAndTags");
    let preflight_deadline = Instant::now() + Duration::from_secs(10);
    let ids = creation::image_ids(preflight_deadline)
        .map_err(|_| "container_image_inventory_unavailable")?;
    let images = creation::inspect_images(&ids, preflight_deadline)
        .map_err(|_| "container_image_inventory_unavailable")?;
    let tags = verified
        .tags
        .iter()
        .filter_map(|tag| archive::normalized_tag(tag))
        .collect::<BTreeSet<_>>();
    let matching = |image: &creation::Image| {
        image
            .tags
            .iter()
            .filter_map(|tag| archive::normalized_tag(tag))
            .collect::<BTreeSet<_>>()
    };
    if images
        .iter()
        .any(|image| image.id != verified.image_id && !matching(image).is_disjoint(&tags))
    {
        return Err("container_image_tag_conflict");
    }
    if !authorized() {
        return Err("container_image_authorization_changed");
    }
    if images
        .iter()
        .any(|image| image.id == verified.image_id && tags.is_subset(&matching(image)))
    {
        return Ok(receipt(verified, true));
    }
    let reserve_bytes = verified
        .archive_bytes
        .checked_add(verified.expanded_layer_bytes)
        .and_then(|bytes| bytes.checked_add(256 * 1024 * 1024))
        .ok_or("container_image_archive_limit")?;
    let _reservation =
        file_upload::reserve_application_import(reserve_bytes).map_err(|error| match error {
            file_upload::UploadError::InsufficientSpace
            | file_upload::UploadError::SpaceReserved
            | file_upload::UploadError::ReserveProtected => "container_image_insufficient_space",
            _ => "container_image_storage_unavailable",
        })?;
    let after = input
        .file
        .metadata()
        .map_err(|_| "container_image_archive_unavailable")?;
    if !same_file(&before, &after) {
        return Err("container_image_archive_changed");
    }
    guard.validate().map_err(|_| "container_operation_busy")?;
    if !authorized() {
        return Err("container_image_authorization_changed");
    }
    // The daemon keeps the verified regular file open until the trusted client returns.
    let path = format!("/proc/{}/fd/{}", std::process::id(), input.file.as_raw_fd());
    stage("loading");
    run(
        &[
            "image",
            "load",
            "--quiet",
            "--platform",
            "linux/amd64",
            "--input",
            &path,
        ],
        16 * 1024,
        Instant::now() + Duration::from_secs(600),
        Duration::from_secs(600),
    )
    .map_err(|_| "container_image_load_unconfirmed")?;
    stage("confirming");
    let selected = BTreeSet::from([verified.image_id.clone()]);
    let images = creation::inspect_images(&selected, Instant::now() + Duration::from_secs(5))
        .map_err(|_| "container_image_load_unconfirmed")?;
    if images.len() != 1 || !tags.is_subset(&matching(&images[0])) {
        return Err("container_image_load_unconfirmed");
    }
    Ok(receipt(verified, false))
}

fn receipt(verified: VerifiedArchive, already_present: bool) -> Receipt {
    Receipt {
        image_id: verified.image_id,
        tags: verified.tags,
        archive_bytes: verified.archive_bytes,
        expanded_layer_bytes: verified.expanded_layer_bytes,
        already_present,
    }
}
