//! Bounded JSON output requests. Callers retain policy; not whole RAM admission.
use serde::Serialize;
use std::io;

#[derive(Default)]
struct Writer<const MAXIMUM: usize> {
    bytes: Vec<u8>,
    exceeded: bool,
    allocation_failed: bool,
}
impl<const MAXIMUM: usize> io::Write for Writer<MAXIMUM> {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        let Some(needed) = self
            .bytes
            .len()
            .checked_add(input.len())
            .filter(|n| *n <= MAXIMUM)
        else {
            self.exceeded = true;
            return Err(io::Error::from_raw_os_error(libc::EFBIG));
        };
        if needed > self.bytes.capacity() {
            let capacity = self
                .bytes
                .capacity()
                .max(128)
                .saturating_mul(2)
                .max(needed)
                .min(MAXIMUM);
            self.bytes
                .try_reserve_exact(capacity - self.bytes.len())
                .map_err(|_| {
                    self.allocation_failed = true;
                    io::Error::from_raw_os_error(libc::ENOMEM)
                })?;
        }
        self.bytes.extend_from_slice(input);
        Ok(input.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Debug)]
pub(crate) enum EncodingError {
    Limit,
    Allocation,
    Serialization(serde_json::Error),
}
impl EncodingError {
    // Each caller retains its original size policy and refusal semantics.
    pub(crate) fn into_io(self, kind: io::ErrorKind, message: &'static str) -> io::Error {
        match self {
            Self::Limit => io::Error::new(kind, message),
            Self::Allocation => io::Error::from_raw_os_error(libc::ENOMEM),
            Self::Serialization(error) => io::Error::other(error),
        }
    }
}
pub(crate) fn encode<const MAXIMUM: usize>(
    value: &impl Serialize,
) -> Result<Vec<u8>, EncodingError> {
    let mut output = Writer::<MAXIMUM>::default();
    if let Err(error) = serde_json::to_writer(&mut output, value) {
        return Err(if output.exceeded {
            EncodingError::Limit
        } else if output.allocation_failed {
            EncodingError::Allocation
        } else {
            EncodingError::Serialization(error)
        });
    }
    Ok(output.bytes)
}

#[cfg(test)]
pub(crate) struct FailureStats {
    pub(crate) failed: bool,
    pub(crate) retained_output_bytes: usize,
    pub(crate) requested_capacity: usize,
    pub(crate) exceeded: bool,
    pub(crate) allocation_failed: bool,
}
#[cfg(test)]
pub(crate) fn failure_stats<const MAXIMUM: usize>(value: &impl Serialize) -> FailureStats {
    let mut writer = Writer::<MAXIMUM>::default();
    let failed = serde_json::to_writer(&mut writer, value).is_err();
    FailureStats {
        failed,
        retained_output_bytes: writer.bytes.len(),
        requested_capacity: writer.bytes.capacity(),
        exceeded: writer.exceeded,
        allocation_failed: writer.allocation_failed,
    }
}
