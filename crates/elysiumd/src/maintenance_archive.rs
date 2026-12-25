//! Write a Linux newc initramfs from a private staging directory. Symlinks are
//! archived as links. Only the installed recovery tools enter this directory.
use std::{
    fs,
    io::{self, Write},
    os::unix::fs::MetadataExt,
    path::Path,
};

fn entry(out: &mut dyn Write, ino: u32, mode: u32, name: &[u8], data: &[u8]) -> io::Result<()> {
    let namesize = u32::try_from(name.len() + 1).map_err(io::Error::other)?;
    let size = u32::try_from(data.len()).map_err(io::Error::other)?;
    write!(
        out,
        "070701{ino:08x}{mode:08x}{:08x}{:08x}{:08x}{:08x}{size:08x}{:08x}{:08x}{:08x}{:08x}{namesize:08x}{:08x}",
        0, 0, 1, 0, 0, 0, 0, 0, 0
    )?;
    out.write_all(name)?;
    out.write_all(&[0])?;
    out.write_all(&[0; 3][..(4 - (110 + namesize as usize) % 4) % 4])?;
    out.write_all(data)?;
    out.write_all(&[0; 3][..(4 - data.len() % 4) % 4])
}

fn directory(root: &Path, dir: &Path, out: &mut dyn Write, ino: &mut u32) -> io::Result<()> {
    let mut items = fs::read_dir(dir)?.collect::<io::Result<Vec<_>>>()?;
    items.sort_by_key(|item| item.file_name());
    for item in items {
        let path = item.path();
        let meta = fs::symlink_metadata(&path)?;
        let name = path
            .strip_prefix(root)
            .map_err(io::Error::other)?
            .as_os_str()
            .as_encoded_bytes();
        *ino += 1;
        if meta.is_dir() {
            entry(out, *ino, meta.mode(), name, &[])?;
            directory(root, &path, out, ino)?;
        } else if meta.is_symlink() {
            entry(
                out,
                *ino,
                meta.mode(),
                name,
                fs::read_link(path.as_path())?
                    .as_os_str()
                    .as_encoded_bytes(),
            )?;
        } else if meta.is_file() && meta.len() <= 64 << 20 {
            entry(out, *ino, meta.mode(), name, &fs::read(&path)?)?;
        } else {
            return Err(io::Error::other("unexpected file in maintenance RAM image"));
        }
    }
    Ok(())
}

pub(super) fn write(root: &Path, output: fs::File) -> io::Result<()> {
    let mut gzip = flate2::write::GzEncoder::new(output, flate2::Compression::fast());
    let mut ino = 0;
    directory(root, root, &mut gzip, &mut ino)?;
    entry(&mut gzip, ino + 1, 0, b"TRAILER!!!", &[])?;
    gzip.finish()?.sync_all()
}
