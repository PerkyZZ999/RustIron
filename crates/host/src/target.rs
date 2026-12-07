//! Descriptor-relative access to host installation paths.

use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs::File,
    io::{self, Write},
    os::fd::OwnedFd,
    path::{Component, Path},
};

use rustiron_host::staged_payload::InstallRoot;
use rustix::{
    fs::{self, AtFlags, Mode, OFlags},
    io::Errno,
    process::{Gid, Uid},
};

use crate::inventory::STATE_DIRECTORIES;

const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const CREATE: OFlags = OFlags::CREATE
    .union(OFlags::EXCL)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW);

pub(crate) struct Target(OwnedFd);

impl Target {
    pub(crate) fn open() -> io::Result<Self> {
        Ok(Self(fs::open("/", DIRECTORY, Mode::empty())?))
    }

    pub(crate) fn folder(&self, path: &Path) -> io::Result<OwnedFd> {
        let mut directory = self.0.try_clone()?;
        for component in path.components() {
            let Component::Normal(name) = component else {
                return Err(io::Error::other("invalid relative install path"));
            };
            directory = fs::openat(&directory, name, DIRECTORY, Mode::empty())?;
            let stat = fs::fstat(&directory)?;
            if stat.st_uid != 0 || stat.st_mode & 0o022 != 0 {
                return Err(io::Error::other(format!(
                    "untrusted install parent /{}",
                    path.display()
                )));
            }
        }
        Ok(directory)
    }

    pub(crate) fn parent<'a>(&self, path: &'a str) -> io::Result<(OwnedFd, &'a OsStr)> {
        let path = Path::new(path);
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::other("install path has no parent"))?;
        let name = path
            .file_name()
            .ok_or_else(|| io::Error::other("install path has no basename"))?;
        Ok((self.folder(parent)?, name))
    }

    pub(crate) fn require_absent<'a>(
        &self,
        paths: impl IntoIterator<Item = &'a str>,
    ) -> io::Result<()> {
        for path in paths {
            let (parent, name) = match self.parent(path) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                result => result?,
            };
            match fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(_) => {
                    return Err(io::Error::other(format!(
                        "existing install destination /{path}"
                    )));
                }
                Err(Errno::NOENT) => (),
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    pub(crate) fn missing_directories(
        &self,
        directories: &BTreeMap<String, u32>,
    ) -> io::Result<Vec<String>> {
        let mut missing = Vec::new();
        for name in directories.keys() {
            if STATE_DIRECTORIES.iter().any(|(state, _)| *state == name) {
                continue;
            }
            match self.folder(Path::new(name)) {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => missing.push(name.clone()),
                Err(error) => return Err(error),
            }
        }
        Ok(missing)
    }

    pub(crate) fn create_directory(&self, path: &str, mode: u32) -> io::Result<()> {
        let (parent, name) = self.parent(path)?;
        fs::mkdirat(&parent, name, Mode::RWXU)?;
        let directory = fs::openat(&parent, name, DIRECTORY, Mode::empty())?;
        fs::fchown(&directory, Some(Uid::ROOT), Some(Gid::ROOT))?;
        fs::fchmod(&directory, Mode::from_raw_mode(mode))?;
        fs::fsync(&directory)?;
        fs::fsync(&parent)?;
        println!("INSTALLED /{path}");
        Ok(())
    }

    pub(crate) fn write_new(&self, path: &str, bytes: &[u8], mode: u32) -> io::Result<()> {
        let (parent, name) = self.parent(path)?;
        write_new(&parent, name, bytes, mode)
    }

    pub(crate) fn copy_file(&self, source: &InstallRoot, path: &str) -> io::Result<()> {
        let (parent, name) = self.parent(path)?;
        let flags = CREATE | OFlags::RDWR;
        let mut destination =
            File::from(fs::openat(&parent, name, flags, Mode::RUSR | Mode::WUSR)?);
        let result = (|| -> io::Result<()> {
            fs::fchown(&destination, Some(Uid::ROOT), Some(Gid::ROOT))?;
            source.copy_file(path, &mut destination)?;
            destination.sync_all()?;
            fs::fsync(&parent)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::unlinkat(&parent, name, AtFlags::empty());
            result?;
        }
        println!("INSTALLED /{path}");
        Ok(())
    }
}

pub(crate) fn write_new(parent: &OwnedFd, name: &OsStr, bytes: &[u8], mode: u32) -> io::Result<()> {
    write_new_owned(parent, name, bytes, (Uid::ROOT, Gid::ROOT), mode)
}

/// Create a new file durably with the given owner and mode.
/// A partial file is removed if writing fails after creation.
pub(crate) fn write_new_owned(
    parent: &OwnedFd,
    name: &OsStr,
    bytes: &[u8],
    (uid, gid): (Uid, Gid),
    mode: u32,
) -> io::Result<()> {
    let fd = fs::openat(
        parent,
        name,
        CREATE | OFlags::WRONLY,
        Mode::RUSR | Mode::WUSR,
    )?;
    let mut file = File::from(fd);
    let result = (|| -> io::Result<()> {
        file.write_all(bytes)?;
        fs::fchown(&file, Some(uid), Some(gid))?;
        fs::fchmod(&file, Mode::from_raw_mode(mode))?;
        file.sync_all()
    })();
    if let Err(error) = result {
        return match fs::unlinkat(parent, name, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => Err(error),
            Err(cleanup) => Err(io::Error::other(format!(
                "{error}; removing the partial file failed: {cleanup}"
            ))),
        };
    }
    fs::fsync(parent)?;
    Ok(())
}

pub(crate) fn remove_temp(parent: &OwnedFd, name: &str) -> io::Result<()> {
    match fs::unlinkat(parent, name, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace;

    #[test]
    fn owned_write_sets_mode_and_removes_a_partial_file() {
        workspace::run(&std::env::temp_dir(), |work| {
            let parent = fs::open(work, DIRECTORY, Mode::empty())?;
            let owner = (rustix::process::geteuid(), rustix::process::getegid());
            write_new_owned(&parent, OsStr::new("kept"), b"data", owner, 0o640)?;
            assert_eq!(std::fs::read(work.join("kept"))?, b"data");
            let stat = fs::stat(work.join("kept"))?;
            assert_eq!(stat.st_mode & 0o7777, 0o640);
            let error = write_new_owned(&parent, OsStr::new("kept"), b"x", owner, 0o600);
            assert_eq!(error.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
            if !owner.0.is_root() {
                // An unprivileged chown to another user fails after creation.
                let other = (Uid::from_raw(owner.0.as_raw() + 1), owner.1);
                assert!(
                    write_new_owned(&parent, OsStr::new("partial"), b"x", other, 0o600).is_err()
                );
                assert!(!work.join("partial").exists());
            }
            Ok(())
        })
        .unwrap();
    }
}
