//! Durable copies and atomic replacements within the root-owned host tree.

use std::{
    fs::File,
    io::{self, Seek, Write},
    os::fd::OwnedFd,
    path::Path,
};

use rustiron_host::staged_payload::sha256;
use rustix::{
    fs::{self, AtFlags, Mode, OFlags, RenameFlags},
    io::Errno,
    process::{Gid, Uid},
};

use super::record::{self, UPDATES};
use crate::{command, target::Target};

pub(super) const PENDING: &str = "var/lib/rustiron/updates/.pending";

pub(crate) fn lock(target: &Target) -> io::Result<OwnedFd> {
    let directory = target.folder(Path::new("var/lib/rustiron"))?;
    match fs::flock(&directory, fs::FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(directory),
        Err(Errno::WOULDBLOCK) => Err(io::Error::other(
            "another product updater holds the host lock",
        )),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn refuse_pending(target: &Target) -> io::Result<()> {
    if record::metadata(target, PENDING)?.is_some() {
        return Err(io::Error::other(format!(
            "a prior update needs reconciliation before another attempt; see /{PENDING}"
        )));
    }
    Ok(())
}

pub(super) fn new_folder(target: &Target) -> io::Result<String> {
    ensure_directory(target, UPDATES, 0o700)?;
    let parent = target.folder(Path::new(UPDATES))?;
    let stat = fs::fstat(&parent)?;
    if stat.st_mode & 0o7777 != 0o700 || stat.st_gid != 0 {
        return Err(io::Error::other(format!(
            "/{UPDATES} must be a root-owned folder with mode 0700"
        )));
    }

    let now = command::query(
        "/usr/bin/date",
        &["-u", "+%Y%m%dT%H%M%SZ"],
        command::HOST_TIMEOUT,
    )?;
    let stamp = now.trim();
    if stamp.len() != 16
        || !stamp
            .bytes()
            .all(|byte| byte.is_ascii_digit() || b"TZ".contains(&byte))
    {
        return Err(io::Error::other("invalid update timestamp"));
    }
    let folder = format!("{UPDATES}/{stamp}");
    target.create_directory(&folder, 0o700)?;
    target.create_directory(&format!("{folder}/{}", record::FILES), 0o700)?;
    Ok(folder)
}

pub(super) fn ensure_directory(target: &Target, name: &str, mode: u32) -> io::Result<bool> {
    match target.folder(Path::new(name)) {
        Ok(_) => Ok(false),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            target.create_directory(name, mode)?;
            Ok(true)
        }
        Err(error) => Err(error),
    }
}

pub(super) fn copy_from(target: &Target, name: &str, to: &mut File) -> io::Result<()> {
    io::copy(&mut record::trusted_file(target, name)?, to)?;
    Ok(())
}

pub(crate) fn replace_bytes(target: &Target, path: &str, data: &[u8], mode: u32) -> io::Result<()> {
    replace(
        target,
        path,
        mode,
        &record::hash_bytes(data),
        false,
        |file| file.write_all(data),
    )
}

pub(super) fn replace(
    target: &Target,
    path: &str,
    mode: u32,
    digest: &str,
    new: bool,
    copy: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    let (parent, name) = target.parent(path)?;
    let mut temporary = name.to_owned();
    temporary.push(".rustiron-update");
    let fd = fs::openat(
        &parent,
        &temporary,
        OFlags::CREATE | OFlags::EXCL | OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::RUSR | Mode::WUSR,
    )?;
    let result = (|| {
        let mut file = File::from(fd);
        write_verified(&mut file, digest, copy)
            .map_err(|error| io::Error::other(format!("write /{path}: {error}")))?;
        fs::fchown(&file, Some(Uid::ROOT), Some(Gid::ROOT))?;
        fs::fchmod(&file, Mode::from_raw_mode(mode))?;
        file.sync_all()?;
        if new {
            fs::renameat_with(&parent, &temporary, &parent, name, RenameFlags::NOREPLACE)?;
        } else {
            fs::renameat(&parent, &temporary, &parent, name)?;
        }
        fs::fsync(&parent)?;
        Ok(())
    })();
    if let Err(error) = result {
        match fs::unlinkat(&parent, &temporary, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => return Err(error),
            Err(cleanup) => {
                return Err(io::Error::other(format!(
                    "{error}; could not remove temporary file for /{path}: {cleanup}"
                )));
            }
        }
    }
    Ok(())
}

pub(crate) fn unlink(target: &Target, path: &str) -> io::Result<()> {
    let (parent, name) = target.parent(path)?;
    fs::unlinkat(&parent, name, AtFlags::empty())?;
    fs::fsync(&parent)?;
    Ok(())
}

pub(super) fn remove_empty(target: &Target, path: &str) -> io::Result<()> {
    let (parent, name) = match target.parent(path) {
        Ok(parts) => parts,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    match fs::unlinkat(&parent, name, AtFlags::REMOVEDIR) {
        Ok(()) => {
            fs::fsync(&parent)?;
            println!("REMOVED /{path}/");
        }
        Err(Errno::NOENT) => (),
        Err(Errno::NOTEMPTY) => println!("KEPT /{path}/ (not empty)"),
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

fn write_verified(
    file: &mut File,
    digest: &str,
    copy: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    copy(file)?;
    file.rewind()?;
    if sha256(file.try_clone()?)? != digest {
        return Err(io::Error::other(
            "written bytes differ from the expected digest",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::fs::{MemfdFlags, memfd_create};

    #[test]
    fn verifies_the_bytes_written_before_the_rename() {
        let digest = record::hash_bytes(b"approved");
        let descriptor = memfd_create("rustiron-update-test", MemfdFlags::CLOEXEC).unwrap();
        let mut file = File::from(descriptor);
        assert!(write_verified(&mut file, &digest, |file| file.write_all(b"changed")).is_err());

        file.set_len(0).unwrap();
        file.rewind().unwrap();
        assert!(write_verified(&mut file, &digest, |file| file.write_all(b"approved")).is_ok());
    }
}
