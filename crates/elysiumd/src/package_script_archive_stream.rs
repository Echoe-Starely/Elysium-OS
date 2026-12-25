//! One gzip member, bounded decompressed bytes and complete zero tar trailer.
//! No decompressed-archive or script-body buffer is retained by this reader.
use flate2::bufread::GzDecoder;
use sha2::{Digest, Sha256};
use std::io::{self, BufRead, Read};
pub(super) const SCRATCH_BYTES: usize = 8192;
pub(super) struct Stream<R: BufRead> {
    decoder: GzDecoder<R>,
    bytes: usize,
    over_limit: bool,
}
impl<R: BufRead> Stream<R> {
    pub(super) fn new(compressed: R) -> Self {
        Self {
            decoder: GzDecoder::new(compressed),
            bytes: 0,
            over_limit: false,
        }
    }
    pub(super) fn finish(mut self) -> Result<R, &'static str> {
        let start = self.bytes;
        let mut zeros = true;
        let mut scratch = [0u8; SCRATCH_BYTES];
        loop {
            match self.read(&mut scratch) {
                Ok(0) => break,
                Ok(n) => zeros &= scratch[..n].iter().all(|b| *b == 0),
                Err(_) if self.over_limit => return Err("scriptInventoryTooLarge"),
                Err(_) => return Err("invalidScriptArchive"),
            }
        }
        if self.bytes < 1024
            || !self.bytes.is_multiple_of(512)
            || self.bytes - start < 512
            || !zeros
        {
            return Err("invalidScriptArchive");
        }
        let mut source = self.decoder.into_inner();
        if !source
            .fill_buf()
            .map_err(|_| "invalidScriptArchive")?
            .is_empty()
        {
            return Err("invalidScriptArchive");
        }
        Ok(source)
    }
}
impl<R: BufRead> Read for Stream<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let allowed = (super::MAX_ARCHIVE + 1).saturating_sub(self.bytes);
        if allowed == 0 || self.over_limit {
            self.over_limit = true;
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        let length = buffer.len().min(allowed);
        let n = self.decoder.read(&mut buffer[..length])?;
        self.bytes += n;
        if self.bytes > super::MAX_ARCHIVE {
            self.over_limit = true;
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        Ok(n)
    }
}
pub(super) fn body(reader: &mut impl Read, expected: u64) -> Result<(usize, String), &'static str> {
    let mut scratch = [0u8; SCRATCH_BYTES];
    let mut bytes = 0usize;
    let mut sha = Sha256::new();
    loop {
        let n = match reader.read(&mut scratch) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err("invalidScriptArchive"),
        };
        bytes = bytes
            .checked_add(n)
            .filter(|n| *n as u64 <= expected)
            .ok_or("invalidScriptArchive")?;
        sha.update(&scratch[..n]);
    }
    if bytes as u64 != expected {
        return Err("invalidScriptArchive");
    }
    Ok((bytes, format!("{:x}", sha.finalize())))
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};
    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut value = flate2::write::GzEncoder::new(vec![], flate2::Compression::default());
        value.write_all(bytes).unwrap();
        value.finish().unwrap()
    }
    #[test]
    fn trailer_requires_second_zero_block_alignment_and_one_complete_gzip_member() {
        let compressed = gzip(&[0; 1024]);
        let mut reader = Stream::new(compressed.as_slice());
        let mut first = [0u8; 512];
        reader.read_exact(&mut first).unwrap();
        reader.finish().unwrap();
        for length in [0, 1, 511, 512, 513, 1023, 1025, 1535] {
            let c = gzip(&vec![0; length]);
            let mut r = Stream::new(c.as_slice());
            let consumed = length.min(512);
            let mut prefix = vec![0; consumed];
            r.read_exact(&mut prefix).unwrap();
            assert!(r.finish().is_err(), "length={length}");
        }
        let mut nonzero = vec![0; 1024];
        nonzero[1023] = 1;
        let c = gzip(&nonzero);
        let mut r = Stream::new(c.as_slice());
        r.read_exact(&mut first).unwrap();
        assert!(r.finish().is_err());
        for suffix in [vec![0], compressed.clone()] {
            let mut c = compressed.clone();
            c.extend(suffix);
            let mut r = Stream::new(c.as_slice());
            r.read_exact(&mut first).unwrap();
            assert!(r.finish().is_err());
        }
        for index in [compressed.len() - 8, compressed.len() - 4] {
            let mut c = compressed.clone();
            c[index] ^= 1;
            let mut r = Stream::new(c.as_slice());
            let prefix = r.read_exact(&mut first);
            assert!(prefix.is_err() || r.finish().is_err());
        }
        for cut in [1, 4, 8] {
            let c = &compressed[..compressed.len() - cut];
            let mut r = Stream::new(c);
            let prefix = r.read_exact(&mut first);
            assert!(prefix.is_err() || r.finish().is_err());
        }
    }
    #[test]
    fn body_hashes_exact_streamed_bytes_and_refuses_declared_length_changes() {
        for length in [0, 1, 8191, 8192, 8193, 1024 * 1024] {
            let bytes = vec![7; length];
            let observed = body(&mut Cursor::new(&bytes), length as u64).unwrap();
            assert_eq!(observed, (length, format!("{:x}", Sha256::digest(&bytes))));
            if length > 0 {
                assert!(body(&mut Cursor::new(&bytes), length as u64 - 1).is_err());
            }
            assert!(body(&mut Cursor::new(&bytes), length as u64 + 1).is_err());
        }
    }
    #[test]
    fn decompression_limit_is_charged_during_reads_including_zero_tail() {
        for (length, ok) in [
            (super::super::MAX_ARCHIVE, true),
            (super::super::MAX_ARCHIVE + 1, false),
        ] {
            let c = gzip(&vec![0; length]);
            let mut r = Stream::new(c.as_slice());
            let mut first = [0; 512];
            r.read_exact(&mut first).unwrap();
            let result = r.finish();
            if ok {
                result.unwrap();
            } else {
                assert_eq!(result.unwrap_err(), "scriptInventoryTooLarge");
            }
        }
    }
}
