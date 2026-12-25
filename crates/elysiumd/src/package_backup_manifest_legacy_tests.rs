//! Original142 models for cfg(test) decoder comparison only.
use crate::package_backup_attributes::ExtendedAttribute;
use serde::{Deserialize, Serialize};
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Attributes {
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: i64,
    mtime_nsec: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    extended: Vec<ExtendedAttribute>,
    #[serde(default, skip_serializing_if = "zero_flags")]
    file_flags: u32,
}
fn zero_flags(flags: &u32) -> bool {
    *flags == 0
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
enum Object {
    Missing,
    Symlink {
        attributes: Attributes,
        target: Vec<u8>,
    },
    Hardlink {
        target: String,
    },
    Directory {
        attributes: Attributes,
    },
    File {
        attributes: Attributes,
        bytes: u64,
        sha256: String,
        #[serde(default = "one_link", skip_serializing_if = "is_one_link")]
        links: u64,
    },
}
fn one_link() -> u64 {
    1
}
fn is_one_link(links: &u64) -> bool {
    *links == 1
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Entry {
    path: String,
    object: Object,
}

pub(super) fn normalized_object(bytes: &[u8]) -> Option<serde_json::Value> {
    serde_json::from_slice::<Object>(bytes)
        .ok()
        .map(|x| serde_json::to_value(x).unwrap())
}
