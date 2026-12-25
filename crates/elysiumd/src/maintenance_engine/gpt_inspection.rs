use super::*;

// All public fields below are fixed labels. Disk contents, names, IDs and device paths
// cannot enter either the HTTP response or the durable maintenance result.
#[derive(Debug, Serialize)]
pub(super) struct Mismatch {
    status: &'static str,
    location: &'static str,
    field: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    partition: Option<&'static str>,
}
impl std::fmt::Display for Mismatch {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "GPT check: {} {}", self.location, self.field)?;
        if let Some(partition) = self.partition {
            write!(out, " ({partition})")?;
        }
        Ok(())
    }
}
impl std::error::Error for Mismatch {}
pub(super) fn is_unused_tail(error: &io::Error) -> bool {
    error.get_ref().and_then(|e| e.downcast_ref::<Mismatch>())
        .is_some_and(|issue| issue.location == "physicalTail" && issue.field == "signature")
}
pub(super) fn mismatch(
    location: &'static str,
    field: &'static str,
    partition: Option<&'static str>,
) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        Mismatch {
            status: "mismatch",
            location,
            field,
            partition,
        },
    )
}

pub(super) fn protective_span(
    mbr: &[u8; 512],
    physical: u64,
    compact: Option<u64>,
) -> io::Result<()> {
    let span = u32::from_le_bytes(mbr[458..462].try_into().unwrap()) as u64;
    let field = if mbr[510..] != [0x55, 0xaa] {
        "signature"
    } else if !matches!(mbr[446], 0 | 0x80) {
        "bootIndicator"
    } else if mbr[450] != 0xee {
        "partitionType"
    } else if mbr[454..458] != 1u32.to_le_bytes() {
        "startLba"
    } else if mbr[462..510].iter().any(|&n| n != 0) {
        "additionalEntry"
    } else if span != physical.min(u32::MAX as u64) && compact != Some(span) {
        "protectiveSpan"
    } else {
        return Ok(());
    };
    Err(mismatch("protectiveMbr", field, None))
}

pub(super) fn compare_copy(
    roles: &[&'static str],
    location: &'static str,
    actual: &[u8; 512],
    entries: &[u8],
    expected: &[u8; 512],
    wanted_entries: &[u8],
) -> io::Result<()> {
    if actual == expected && entries == wanted_entries {
        return Ok(());
    }
    for (range, label) in [
        (0..8, "signature"),
        (8..12, "revision"),
        (12..16, "headerSize"),
    ] {
        if actual[range.clone()] != expected[range] {
            return Err(mismatch(location, label, None));
        }
    }
    let mut h = *actual;
    h[16..20].fill(0);
    let crc = |bytes: &[u8]| {
        let mut c = flate2::Crc::new();
        c.update(bytes);
        c.sum().to_le_bytes()
    };
    if actual[16..20] != crc(&h[..92]) {
        return Err(mismatch(location, "headerCrc", None));
    }
    for (range, label) in [
        (20..24, "reserved"),
        (24..32, "currentLba"),
        (32..40, "alternateLba"),
        (40..48, "firstUsableLba"),
        (48..56, "lastUsableLba"),
        (56..72, "diskGuid"),
        (72..80, "entriesLba"),
        (80..84, "entryCount"),
        (84..88, "entrySize"),
        (92..512, "reserved"),
    ] {
        if actual[range.clone()] != expected[range] {
            return Err(mismatch(location, label, None));
        }
    }
    if actual[88..92] != crc(entries) {
        return Err(mismatch(location, "entriesCrc", None));
    }
    for (index, (actual, expected)) in entries
        .chunks_exact(128)
        .zip(wanted_entries.chunks_exact(128))
        .enumerate()
    {
        if actual == expected {
            continue;
        }
        let Some(partition) = std::iter::once("efi")
            .chain(roles.iter().copied())
            .nth(index)
        else {
            return Err(mismatch(location, "additionalEntry", Some("extra")));
        };
        for (range, label) in [
            (0..16, "partitionType"),
            (16..32, "partitionGuid"),
            (32..40, "startLba"),
            (40..48, "endLba"),
            (48..56, "attributes"),
            (56..128, "name"),
        ] {
            if actual[range.clone()] != expected[range] {
                return Err(mismatch(location, label, Some(partition)));
            }
        }
    }
    Err(mismatch(location, "contents", None))
}

/// The old compact primary and backup have already been verified. Distinguish
/// damaged metadata at the physical end from an intact but unrecognized layout.
pub(super) fn tail_error(header: &[u8; 512], entries: &[u8], last: u64) -> io::Error {
    let crc = |bytes: &[u8]| {
        let mut crc = flate2::Crc::new();
        crc.update(bytes);
        crc.sum().to_le_bytes()
    };
    let mut h = *header;
    h[16..20].fill(0);
    let field = if &header[..8] != b"EFI PART" {
        "signature"
    } else if header[8..12] != 65536u32.to_le_bytes() {
        "revision"
    } else if header[12..16] != 92u32.to_le_bytes() {
        "headerSize"
    } else if header[16..20] != crc(&h[..92]) {
        "headerCrc"
    } else if header[24..32] != last.to_le_bytes() {
        "currentLba"
    } else if header[32..40] != 1u64.to_le_bytes() {
        "alternateLba"
    } else if header[72..80] != (last - 32).to_le_bytes() {
        "entriesLba"
    } else if header[80..84] != 128u32.to_le_bytes() {
        "entryCount"
    } else if header[84..88] != 128u32.to_le_bytes() {
        "entrySize"
    } else if header[88..92] != crc(entries) {
        "entriesCrc"
    } else {
        "unrecognizedBackup"
    };
    mismatch("physicalTail", field, None)
}
