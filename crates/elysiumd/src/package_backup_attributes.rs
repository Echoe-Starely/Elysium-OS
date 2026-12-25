//! Bounded Linux xattrs for regular files/directories in private backup trees.
use serde::{Deserialize, Serialize};
use std::{ffi::CString, fs::File, os::fd::AsRawFd};
type Result<T> = std::result::Result<T, &'static str>;
pub(crate) const MAX_TOTAL: usize = 65536;
pub(crate) const MAX_COUNT: usize = 64;
pub(crate) const MAX_NAME: usize = 255;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExtendedAttribute {
    pub name: String,
    pub value: Vec<u8>,
}

fn supported(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME
        && !name.chars().any(char::is_control)
        && (name
            .strip_prefix("user.")
            .is_some_and(|suffix| !suffix.is_empty())
            || matches!(
                name,
                "system.posix_acl_access" | "system.posix_acl_default" | "security.capability"
            ))
}

pub(crate) fn validate(attributes: &[ExtendedAttribute]) -> Result<u64> {
    if attributes.len() > MAX_COUNT {
        return Err("backupAttributesTooLarge");
    }
    let mut previous: Option<&str> = None;
    let mut total = 0usize;
    for attribute in attributes {
        if !supported(&attribute.name)
            || previous.is_some_and(|name| name >= attribute.name.as_str())
        {
            return Err("unsupportedBackupAttributes");
        }
        total = total
            .checked_add(attribute.name.len() + 1)
            .and_then(|n| n.checked_add(attribute.value.len()))
            .ok_or("backupAttributesTooLarge")?;
        if total > MAX_TOTAL {
            return Err("backupAttributesTooLarge");
        }
        previous = Some(&attribute.name);
    }
    Ok(total as u64)
}

pub(crate) fn read(file: &File) -> Result<Vec<ExtendedAttribute>> {
    let length = unsafe { libc::flistxattr(file.as_raw_fd(), std::ptr::null_mut(), 0) };
    if length < 0 {
        return Err("backupAttributesUnavailable");
    }
    if length as usize > MAX_TOTAL {
        return Err("backupAttributesTooLarge");
    }
    let mut names = vec![0u8; length as usize];
    if unsafe { libc::flistxattr(file.as_raw_fd(), names.as_mut_ptr().cast(), names.len()) }
        != length
    {
        return Err("backupSourceChanged");
    }
    if names.is_empty() {
        return Ok(vec![]);
    }
    if names.last() != Some(&0) {
        return Err("unsupportedBackupAttributes");
    }
    let mut attributes = vec![];
    let mut total = names.len();
    for raw in names[..names.len() - 1].split(|byte| *byte == 0) {
        let name = std::str::from_utf8(raw).map_err(|_| "unsupportedBackupAttributes")?;
        if !supported(name) || attributes.len() >= MAX_COUNT {
            return Err("unsupportedBackupAttributes");
        }
        let key = CString::new(name).map_err(|_| "unsupportedBackupAttributes")?;
        let size =
            unsafe { libc::fgetxattr(file.as_raw_fd(), key.as_ptr(), std::ptr::null_mut(), 0) };
        if size < 0 {
            return Err("backupAttributesUnavailable");
        }
        total = total
            .checked_add(size as usize)
            .ok_or("backupAttributesTooLarge")?;
        if total > MAX_TOTAL {
            return Err("backupAttributesTooLarge");
        }
        let mut value = vec![0u8; size as usize];
        if unsafe {
            libc::fgetxattr(
                file.as_raw_fd(),
                key.as_ptr(),
                value.as_mut_ptr().cast(),
                value.len(),
            )
        } != size
        {
            return Err("backupSourceChanged");
        }
        attributes.push(ExtendedAttribute {
            name: name.to_owned(),
            value,
        });
    }
    attributes.sort_by(|a, b| a.name.cmp(&b.name));
    validate(&attributes)?;
    Ok(attributes)
}

pub(crate) fn apply(file: &File, attributes: &[ExtendedAttribute]) -> Result<()> {
    validate(attributes)?;
    // New objects can inherit access/default ACLs from the destination parent.
    // Remove only recognized inherited attributes, then restore the exact set.
    for existing in read(file)? {
        if !attributes
            .iter()
            .any(|attribute| attribute.name == existing.name)
        {
            let name = CString::new(existing.name).map_err(|_| "unsupportedBackupAttributes")?;
            if unsafe { libc::fremovexattr(file.as_raw_fd(), name.as_ptr()) } != 0 {
                return Err("restoreAttributesFailed");
            }
        }
    }
    for attribute in attributes {
        let name =
            CString::new(attribute.name.as_str()).map_err(|_| "unsupportedBackupAttributes")?;
        if unsafe {
            libc::fsetxattr(
                file.as_raw_fd(),
                name.as_ptr(),
                attribute.value.as_ptr().cast(),
                attribute.value.len(),
                0,
            )
        } != 0
        {
            return Err("restoreAttributesFailed");
        }
    }
    if read(file)? != attributes {
        return Err("restoreAttributesMismatch");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refuses_unsupported_duplicate_unsorted_and_oversized_attributes() {
        let attribute = |name: &str, value: Vec<u8>| ExtendedAttribute {
            name: name.into(),
            value,
        };
        for name in [
            "trusted.overlay.opaque",
            "security.selinux",
            "system.unknown",
            "user.",
            "user.x\0suffix",
        ] {
            assert!(validate(&[attribute(name, vec![])]).is_err());
        }
        assert!(validate(&[attribute("user.a", vec![]), attribute("user.a", vec![])]).is_err());
        assert!(validate(&[attribute("user.b", vec![]), attribute("user.a", vec![])]).is_err());
        assert!(validate(&[attribute("user.a", vec![0; MAX_TOTAL])]).is_err());
        assert!(validate(&[]).is_ok());
        assert!(
            validate(&[
                attribute("user.empty", vec![]),
                attribute("user.raw", vec![0, 255])
            ])
            .is_ok()
        );
    }
}
