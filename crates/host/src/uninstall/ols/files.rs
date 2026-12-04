//! Read trusted configuration and the verified handover files.

use std::{ffi::OsStr, fs::File, io, os::fd::OwnedFd, path::Path};

use rustix::fs::{self, FileType, Mode, OFlags};

use crate::{command::read_bounded, conflicts::account_id, target::Target, update};

pub(super) const VHOSTS: &str = "usr/local/lsws/conf/vhosts";
pub(super) const VHOST_LIMIT: usize = 256 * 1024;
pub(super) const TLS_LIMIT: usize = 64 * 1024;
pub(super) const PACKAGE_COPY: &str = "var/lib/rustiron/ols-package/httpd_config.conf";

pub(super) fn root_file(target: &Target, name: &str, limit: usize) -> io::Result<Vec<u8>> {
    let (parent, leaf) = target.parent(name)?;
    read_file(&parent, leaf, limit, None)
        .map_err(|error| io::Error::other(format!("unreadable /{name}: {error}")))
}

pub(super) fn link(target: &Target, path: &str) -> io::Result<Option<String>> {
    let Some(info) = update::metadata(target, path)? else {
        return Ok(None);
    };
    if FileType::from_raw_mode(info.st_mode) != FileType::Symlink {
        return Err(io::Error::other(format!("/{path} is not a link")));
    }
    let (folder, name) = target.parent(path)?;
    fs::readlinkat(folder, name, Vec::new())?
        .into_string()
        .map(Some)
        .map_err(io::Error::other)
}

pub(super) struct ConfigDir {
    pub(super) fd: OwnedFd,
    pub(super) lsadm: Option<u32>,
}

impl ConfigDir {
    pub(super) fn open(target: &Target) -> io::Result<Self> {
        let lsws = target.folder(Path::new("usr/local/lsws"))?;
        let lsadm = account_id("passwd", "lsadm")?;
        let fd = directory(&lsws, OsStr::new("conf"), lsadm)?;
        Ok(Self { fd, lsadm })
    }

    pub(super) fn current_parent(&self) -> io::Result<Vec<u8>> {
        read_file(
            &self.fd,
            OsStr::new("httpd_config.conf"),
            VHOST_LIMIT,
            self.lsadm,
        )
    }

    pub(super) fn vhosts(&self) -> io::Result<OwnedFd> {
        directory(&self.fd, OsStr::new("vhosts"), self.lsadm).map_err(|error| {
            io::Error::other(format!(
                "/{VHOSTS} is not the OLS package's vhost folder: {error}"
            ))
        })
    }

    pub(super) fn existing_vhost(
        &self,
        vhosts: &OwnedFd,
        account: &str,
        expected: &[(&str, &[u8])],
    ) -> io::Result<()> {
        let folder = match directory(vhosts, OsStr::new(account), self.lsadm) {
            Ok(folder) => folder,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        let mut entries = 0;
        for entry in fs::Dir::read_from(&folder)? {
            let entry = entry?;
            if !matches!(entry.file_name().to_bytes(), b"." | b"..") {
                entries += 1;
                if entries > expected.len() {
                    return Err(io::Error::other("standalone folder has unexpected entries"));
                }
            }
        }
        if entries != expected.len() {
            return Err(io::Error::other("standalone folder has unexpected entries"));
        }
        for (name, bytes) in expected {
            if read_file(&folder, OsStr::new(name), VHOST_LIMIT, self.lsadm)? != *bytes {
                return Err(io::Error::other("standalone copy differs"));
            }
        }
        Ok(())
    }
}

fn read_file(
    parent: &OwnedFd,
    name: &OsStr,
    limit: usize,
    owner: Option<u32>,
) -> io::Result<Vec<u8>> {
    let fd = fs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let info = fs::fstat(&fd)?;
    if FileType::from_raw_mode(info.st_mode) != FileType::RegularFile
        || info.st_nlink != 1
        || !trusted(&info, owner)
    {
        return Err(io::Error::other("untrusted OLS configuration file"));
    }
    read_bounded(File::from(fd), limit)
}

pub(super) fn directory(parent: &OwnedFd, name: &OsStr, lsadm: Option<u32>) -> io::Result<OwnedFd> {
    let fd = fs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    if !trusted(&fs::fstat(&fd)?, lsadm) {
        return Err(io::Error::other("untrusted OLS configuration directory"));
    }
    Ok(fd)
}

pub(super) fn trusted(info: &fs::Stat, lsadm: Option<u32>) -> bool {
    (info.st_uid == 0 || Some(info.st_uid) == lsadm) && info.st_mode & 0o022 == 0
}
