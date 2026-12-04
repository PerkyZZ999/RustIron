//! Publish check results as an exact, atomic copy of the printed JSON.

use std::{
    fs::{self, File},
    io::{self, Write},
    path::Path,
};

use rustix::{
    fs::{self as sys, AtFlags, FileType, Mode, OFlags},
    io::Errno,
};

pub(super) fn write_result(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_file(path, |file| file.write_all(bytes))
}

pub(crate) fn write_file<T>(
    path: &Path,
    write: impl FnOnce(&mut File) -> io::Result<T>,
) -> io::Result<T> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::other("result destination needs a filename"))?;
    fs::create_dir_all(parent)?;
    let parent = sys::open(
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    match sys::statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile => {
            return Err(io::Error::other(
                "release result destination must be a regular file",
            ));
        }
        Ok(_) | Err(Errno::NOENT) => (),
        Err(error) => return Err(error.into()),
    }

    let temporary = crate::workspace::unique_name(".rustiron-check-")?;
    let flags = OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    let mut file = File::from(sys::openat(
        &parent,
        &temporary,
        flags,
        Mode::RUSR | Mode::WUSR,
    )?);
    let result = (|| {
        let value = write(&mut file)?;
        sys::fchmod(&file, Mode::from_raw_mode(0o644))?;
        file.sync_all()?;
        sys::renameat(&parent, &temporary, &parent, name)?;
        sys::fsync(&parent)?;
        Ok(value)
    })();
    if result.is_err() {
        match sys::unlinkat(&parent, &temporary, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => (),
            Err(error) => {
                return Err(io::Error::other(format!(
                    "remove result temporary file: {error}"
                )));
            }
        }
    }
    result
}

pub(super) fn json(value: &impl serde::Serialize) -> io::Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(io::Error::other)?;
    bytes.push(b'\n');
    Ok(bytes)
}
