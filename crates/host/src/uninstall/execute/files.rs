//! Remove checked paths without following links or crossing evidence mounts.

use std::{
    ffi::OsStr,
    io,
    os::{fd::OwnedFd, unix::ffi::OsStrExt},
    path::Path,
};

use rustix::{
    fs::{self, AtFlags, FileType, Mode, OFlags, ResolveFlags},
    io::Errno,
};

use super::super::units;
use crate::{target::Target, update};

const SITE_SOCKETS: &str = "run/rustiron-sites";
const SANDBOX_LOCK: &str = "run/rustiron-check-site-sandbox.lock";

pub(super) fn remove_directory(target: &Target, path: &str) -> io::Result<()> {
    let (parent, name) = target.parent(path)?;
    fs::unlinkat(&parent, name, AtFlags::REMOVEDIR)?;
    fs::fsync(parent)?;
    Ok(())
}

pub(super) fn delete_evidence(target: &Target, path: &str) -> io::Result<()> {
    let (parent, name) = target.parent(path)?;
    delete_entry(&parent, name, 0)
        .map_err(|error| io::Error::other(format!("delete evidence /{path}: {error}")))?;
    fs::fsync(parent)?;
    Ok(())
}

fn delete_entry(parent: &OwnedFd, name: &OsStr, depth: usize) -> io::Result<()> {
    if depth > 128 {
        return Err(io::Error::other("evidence directory tree is too deep"));
    }
    let resolve = ResolveFlags::BENEATH | ResolveFlags::NO_XDEV | ResolveFlags::NO_SYMLINKS;
    let entry = fs::openat2(
        parent,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        resolve,
    )?;
    if FileType::from_raw_mode(fs::fstat(&entry)?.st_mode) != FileType::Directory {
        fs::unlinkat(parent, name, AtFlags::empty())?;
        return Ok(());
    }
    let directory = fs::openat(
        &entry,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    for child in fs::Dir::read_from(&directory)? {
        let child = child?;
        let name = child.file_name();
        if !matches!(name.to_bytes(), b"." | b"..") {
            delete_entry(&directory, OsStr::from_bytes(name.to_bytes()), depth + 1)?;
        }
    }
    fs::unlinkat(parent, name, AtFlags::REMOVEDIR)?;
    Ok(())
}

pub(super) fn clean_runtime(target: &Target) -> io::Result<()> {
    if let Some(info) = update::metadata(target, SITE_SOCKETS)?
        && FileType::from_raw_mode(info.st_mode) == FileType::Directory
    {
        let directory = target.folder(Path::new(SITE_SOCKETS))?;
        for entry in fs::Dir::read_from(&directory)? {
            let entry = entry?;
            let name = entry.file_name();
            if name
                .to_str()
                .ok()
                .and_then(|name| name.strip_suffix(".sock"))
                .is_some_and(units::valid_site_account)
                && FileType::from_raw_mode(
                    fs::statat(&directory, name, AtFlags::SYMLINK_NOFOLLOW)?.st_mode,
                ) == FileType::Socket
            {
                fs::unlinkat(&directory, name, AtFlags::empty())?;
            }
        }
        let (parent, leaf) = target.parent(SITE_SOCKETS)?;
        match fs::unlinkat(&parent, leaf, AtFlags::REMOVEDIR) {
            Ok(()) | Err(Errno::NOTEMPTY) => (),
            Err(error) => return Err(error.into()),
        }
    }
    if update::metadata(target, SANDBOX_LOCK)?
        .is_some_and(|info| FileType::from_raw_mode(info.st_mode) == FileType::RegularFile)
    {
        update::unlink(target, SANDBOX_LOCK)?;
    }
    Ok(())
}
