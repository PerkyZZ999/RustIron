//! Anchor source and audit reads to a directory descriptor.

use std::{
    ffi::OsStr,
    fs::File,
    io,
    os::{fd::OwnedFd, unix::ffi::OsStrExt},
    path::Path,
};

use rustix::fs::{self, AtFlags, Dir, FileType, Mode, OFlags, ResolveFlags, Stat};

const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);
const RESOLVE: ResolveFlags = ResolveFlags::BENEATH.union(ResolveFlags::NO_SYMLINKS);

pub(super) struct Tree(OwnedFd);

impl Tree {
    pub(super) fn open(path: &Path) -> io::Result<Self> {
        Ok(Self(fs::open(
            path,
            DIRECTORY | OFlags::NOFOLLOW,
            Mode::empty(),
        )?))
    }

    pub(super) fn entries(&self, directory: &Path) -> io::Result<Vec<(String, FileType)>> {
        let directory = if directory.as_os_str().is_empty() {
            Path::new(".")
        } else {
            directory
        };
        let fd = fs::openat2(&self.0, directory, DIRECTORY, Mode::empty(), RESOLVE)?;
        let mut entries = Vec::new();
        for entry in Dir::read_from(&fd)? {
            let entry = entry?;
            let name = entry.file_name().to_bytes();
            if matches!(name, b"." | b"..") {
                continue;
            }
            let mode = fs::statat(&fd, entry.file_name(), AtFlags::SYMLINK_NOFOLLOW)?.st_mode;
            let name = validate_name(OsStr::from_bytes(name))?.to_owned();
            entries.push((name, FileType::from_raw_mode(mode)));
        }
        entries.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
        Ok(entries)
    }

    pub(super) fn regular(&self, relative: &Path) -> io::Result<(File, Stat)> {
        let fd = fs::openat2(
            &self.0,
            relative,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
            RESOLVE,
        )?;
        let stat = fs::fstat(&fd)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile || stat.st_nlink != 1 {
            return Err(io::Error::other("expected a single-link regular file"));
        }
        Ok((File::from(fd), stat))
    }

    pub(super) fn link_target_exists(&self, relative: &Path) -> bool {
        fs::openat2(
            &self.0,
            relative,
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
            RESOLVE,
        )
        .is_ok()
    }

    pub(super) fn forbidden_exists(&self, relative: &Path) -> io::Result<bool> {
        let parent = relative
            .parent()
            .ok_or_else(|| io::Error::other("forbidden path has no parent"))?;
        let filename = relative
            .file_name()
            .ok_or_else(|| io::Error::other("forbidden path has no filename"))?;
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        let lookup = fs::openat2(&self.0, parent, DIRECTORY, Mode::empty(), RESOLVE)
            .and_then(|fd| fs::statat(fd, filename, AtFlags::SYMLINK_NOFOLLOW));
        match lookup {
            Ok(_) => Ok(true),
            Err(rustix::io::Errno::NOENT) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }
}

fn validate_name(leaf: &OsStr) -> io::Result<&str> {
    leaf.to_str()
        .filter(|part| !part.chars().any(|ch| ch.is_control() || ch == '\\'))
        .ok_or_else(|| io::Error::other("unsupported file name in public export"))
}
