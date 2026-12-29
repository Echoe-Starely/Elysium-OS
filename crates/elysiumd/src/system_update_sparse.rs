//! Stream into the new, private staging file. Skipped bytes are logical
//! zeros, so the original signed length, digest and HTTP resume offsets hold.
use super::*;

pub(super) fn free_bytes(file: &File) -> io::Result<u64> {
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::fstatvfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let stat = unsafe { stat.assume_init() };
    Ok(stat.f_bavail.saturating_mul(stat.f_frsize))
}

// Callers append only, starting at EOF or explicitly truncating on an HTTP
// restart. Group adjacent data and zero blocks instead of issuing one system
// call per block. Never skip over old file contents.
pub(crate) fn append_sparse(file: &mut File, bytes: &[u8], reserve: u64) -> io::Result<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    const BLOCK: usize = 4096;
    let required = reserve
        .saturating_add(bytes.len() as u64)
        .saturating_add(2 * BLOCK as u64);
    if free_bytes(file)? < required {
        return Err(io::Error::from_raw_os_error(libc::ENOSPC));
    }
    let mut start = 0;
    let mut holes = 0;
    for (index, block) in bytes.chunks(BLOCK).enumerate() {
        let offset = index * BLOCK;
        if block.iter().all(|&b| b == 0) {
            if start < offset {
                file.write_all(&bytes[start..offset])?;
            }
            holes += block.len();
            start = offset + block.len();
        } else if holes != 0 {
            file.seek(SeekFrom::Current(holes as i64))?;
            holes = 0;
        }
    }
    if holes == 0 {
        file.write_all(&bytes[start..])?;
    } else {
        // A seek alone does not extend the file. Resumes use the length on
        // disk, including a zero tail received before a network interruption.
        let length = file.seek(SeekFrom::Current(holes as i64))?;
        file.set_len(length)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unaligned_stream_keeps_the_prefix_and_sparse_tail_at_every_resume_boundary() {
        let path =
            std::env::temp_dir().join(format!("elysium-sparse-chunks-{}", std::process::id()));
        let mut file = File::create_new(&path).unwrap();
        fs::remove_file(path).unwrap();
        let mut expected = vec![];
        for (n, byte) in [
            (5, 1),
            (77_101, 0),
            (3, 9),
            (128 * 1024, 0),
            (1025, 8),
            (16_321, 0),
        ] {
            let chunk = vec![byte; n];
            append_sparse(&mut file, &chunk, 0).unwrap();
            expected.extend(chunk);
            let stored = file.metadata().unwrap();
            assert_eq!(stored.len(), expected.len() as u64);
            assert_eq!(file.stream_position().unwrap(), stored.len());
        }
        assert!(file.metadata().unwrap().blocks() * 512 < expected.len() as u64 / 2);
        let err = append_sparse(&mut file, b"refused", u64::MAX).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENOSPC));
        file.rewind().unwrap();
        let mut actual = Vec::new();
        file.read_to_end(&mut actual).unwrap();
        assert_eq!(actual, expected);
    }
}
