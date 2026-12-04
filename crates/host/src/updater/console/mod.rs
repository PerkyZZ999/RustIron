//! Transactional replacement of the enrolled Console source tree.

mod service;
pub(super) mod snapshot;

use std::{
    fs::{self, File, Permissions},
    io,
    os::{fd::OwnedFd, unix::fs::PermissionsExt},
    path::{Path, PathBuf},
};

use rustix::{
    fs::{self as sys, AtFlags, FileType, Mode, RenameFlags},
    process::{Gid, Uid},
};
use serde::Serialize;

use self::service::{Service, UNIT};
use super::{archive, output};
use crate::{install::host::run, target::Target, update, workspace};

pub(super) const BACKUP: &str = "console.before.tar.gz";
pub(super) const UPDATE_RECORD: &str = "console-update.json";
pub(super) const SWAP_RECORD: &str = "console-swap.json";

pub(super) struct Swap<'a> {
    staged_source: PathBuf,
    destination: &'a Path,
    service: Service,
    parent: OwnedFd,
    source: OwnedFd,
    inode: u64,
    lockfile_changed: bool,
}

#[derive(Serialize)]
pub(super) struct ResultRecord<'a> {
    console_dir: &'a Path,
    backup_archive: PathBuf,
    backup_sha256: String,
    lockfile_changed: bool,
}

#[derive(Serialize)]
struct SwapRecord<'a> {
    workspace: &'a Path,
    console_dir: &'a Path,
    source_inode: u64,
    staged_inode: u64,
}

impl<'a> Swap<'a> {
    pub(super) fn prepare(
        target: &Target,
        archive: File,
        destination: &'a Path,
        scratch: &Path,
    ) -> io::Result<Option<Self>> {
        let relative = destination
            .strip_prefix("/")
            .ok()
            .and_then(Path::to_str)
            .ok_or_else(|| io::Error::other("Console destination must be an absolute path"))?;
        let (parent, name) = match target.parent(relative) {
            Ok(pair) => pair,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let source = match sys::statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(info) if FileType::from_raw_mode(info.st_mode) == FileType::Directory => {
                sys::openat(&parent, name, snapshot::DIRECTORY, Mode::empty())?
            }
            Ok(_) => {
                return Err(io::Error::other(
                    "Console destination must be a real directory",
                ));
            }
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let service = Service::read(target, destination)?;
        let stat = snapshot::checked_owner(&source, service.uid.as_raw())?;
        let source_runtime = destination.join("src/server.ts");
        if !destination.join("package.json").is_file() || !source_runtime.is_file() {
            return Err(io::Error::other(
                "installed Console lacks package.json or src/server.ts",
            ));
        }
        if !Path::new("/usr/local/bin/bun").is_file() {
            return Err(io::Error::other(
                "Console update requires /usr/local/bin/bun",
            ));
        }
        let staged_source = scratch.join("console-source");
        fs::create_dir(&staged_source)?;
        archive::extract(archive, &staged_source)?;
        snapshot::validate_incoming(&staged_source)?;
        for path in ["package.json", "src/server.ts"] {
            if !staged_source.join(path).is_file() {
                return Err(io::Error::other(format!(
                    "Console archive is missing {path}"
                )));
            }
        }
        let staged = sys::open(&staged_source, snapshot::DIRECTORY, Mode::empty())?;
        let old = snapshot::lockfile(&source, service.uid.as_raw())?;
        let new = snapshot::lockfile(&staged, 0)?;
        if old.is_some() && new.is_none() {
            return Err(io::Error::other(
                "signed Console archive omits the installed Bun lockfile",
            ));
        }
        Ok(Some(Self {
            staged_source,
            destination,
            service,
            parent,
            source,
            inode: stat.st_ino,
            lockfile_changed: old != new,
        }))
    }

    pub(super) fn installed_inode(&self) -> u64 {
        self.inode
    }

    pub(super) fn apply(&self, target: &Target, folder: &str) -> io::Result<ResultRecord<'a>> {
        let parent = self
            .destination
            .parent()
            .ok_or_else(|| io::Error::other("Console destination has no parent"))?;
        let work = workspace::create(parent)?;
        let result = self.swap(target, folder, &work);
        match result {
            Ok(record) => {
                fs::remove_dir_all(&work)?;
                sys::fsync(&self.parent)?;
                Ok(record)
            }
            Err(error) => Err(io::Error::other(format!(
                "{error}; kept Console workspace at {}",
                work.display()
            ))),
        }
    }

    fn swap(&self, target: &Target, folder: &str, work: &Path) -> io::Result<ResultRecord<'a>> {
        let incoming = work.join("next");
        run(
            "/usr/bin/cp",
            &[
                "-a",
                "--reflink=auto",
                "--",
                utf8(&self.staged_source)?,
                utf8(&incoming)?,
            ],
        )?;
        let workspace_fd = sys::open(work, snapshot::DIRECTORY, Mode::empty())?;
        let staged_fd = sys::open(&incoming, snapshot::DIRECTORY, Mode::empty())?;
        let stat = snapshot::checked_owner(&self.source, self.service.uid.as_raw())?;
        let backup = format!("{folder}/{BACKUP}");
        let backup_sha256 =
            snapshot::pack(target, &backup, &self.source, self.service.uid.as_raw())?;
        let result = ResultRecord {
            console_dir: self.destination,
            backup_archive: Path::new("/").join(backup),
            backup_sha256,
            lockfile_changed: self.lockfile_changed,
        };
        target.write_new(
            &format!("{folder}/{UPDATE_RECORD}"),
            &output::json(&result)?,
            0o400,
        )?;
        let record = SwapRecord {
            workspace: work,
            console_dir: self.destination,
            source_inode: self.inode,
            staged_inode: sys::fstat(&staged_fd)?.st_ino,
        };
        target.write_new(
            &format!("{folder}/{SWAP_RECORD}"),
            &output::json(&record)?,
            0o400,
        )?;
        self.service.write_unit_backup(target, folder)?;
        sys::fsync(&self.parent)?;
        fs::set_permissions(work, Permissions::from_mode(0o711))?;
        let mut exchanged = false;
        let operation = (|| {
            self.service.stop()?;
            if stat.st_uid != 0 {
                run(
                    "/usr/bin/chown",
                    &[
                        "-hR",
                        &format!("{}:{}", stat.st_uid, stat.st_gid),
                        utf8(&incoming)?,
                    ],
                )?;
            }
            self.service
                .build(work, &incoming, self.destination, self.lockfile_changed)?;
            sys::fchown(
                &staged_fd,
                Some(Uid::from_raw(stat.st_uid)),
                Some(Gid::from_raw(stat.st_gid)),
            )?;
            sys::fchmod(&staged_fd, Mode::from_raw_mode(stat.st_mode & 0o777))?;
            sys::syncfs(&staged_fd)?;
            self.exchange(&workspace_fd, self.inode)?;
            exchanged = true;
            self.sync_swap(&workspace_fd)?;
            self.service.fix_unit(target)?;
            update::restart_units(&[UNIT])?;
            Ok(())
        })();
        if let Err(error) = operation {
            let recovered = (|| {
                if exchanged {
                    self.service.stop()?;
                    self.exchange(&workspace_fd, record.staged_inode)?;
                    self.sync_swap(&workspace_fd)?;
                    self.service.restore_unit(target)?;
                }
                self.service.restore_activation()
            })();
            return match recovered {
                Ok(()) => Err(error),
                Err(recovery) => Err(io::Error::other(format!(
                    "{error}; restoring the previous Console failed: {recovery}"
                ))),
            };
        }
        Ok(result)
    }

    fn exchange(&self, work: &OwnedFd, expected_inode: u64) -> io::Result<()> {
        let name = self
            .destination
            .file_name()
            .ok_or_else(|| io::Error::other("Console destination has no basename"))?;
        let current = sys::statat(&self.parent, name, AtFlags::SYMLINK_NOFOLLOW)?;
        if current.st_ino != expected_inode {
            return Err(io::Error::other(
                "installed Console directory changed during update",
            ));
        }
        sys::renameat_with(work, "next", &self.parent, name, RenameFlags::EXCHANGE)?;
        Ok(())
    }

    fn sync_swap(&self, workspace: &OwnedFd) -> io::Result<()> {
        sys::fsync(&self.parent)?;
        sys::fsync(workspace)?;
        run(
            "/usr/sbin/restorecon",
            &["-R", "--", utf8(self.destination)?],
        )
    }
}

fn utf8(path: &Path) -> io::Result<&str> {
    path.to_str()
        .ok_or_else(|| io::Error::other("Console path is not UTF-8"))
}
