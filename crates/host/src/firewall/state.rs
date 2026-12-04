//! Make zone changes durable and keep recovery inputs across interruptions.

use std::{ffi::OsStr, fs::File, io, os::fd::OwnedFd, path::Path};

use rustix::{
    fs::{self, AtFlags, FileType, Mode, OFlags},
    io::Errno,
};
use serde::{Deserialize, Serialize};

use super::live::Zone;
use crate::{
    command::read_bounded,
    target::{Target, remove_temp, write_new},
};

const ZONE_FILE: &str = "rustiron.xml";
const PENDING: &str = ".rustiron-firewall-pending";
const ZONE_LIMIT: usize = 64 * 1024;
const RECORD_LIMIT: usize = 8 * ZONE_LIMIT;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Snapshot {
    version: u8,
    pub(super) default: Zone,
    pub(super) xml: Option<String>,
    pub(super) ssh_port: u16,
}

impl Snapshot {
    pub(super) fn new(default: Zone, xml: Option<String>, ssh_port: u16) -> io::Result<Self> {
        let record = Self {
            version: 1,
            default,
            xml,
            ssh_port,
        };
        record.validate()?;
        Ok(record)
    }

    fn validate(&self) -> io::Result<()> {
        if self.version != 1
            || matches!(self.ssh_port, 0 | 53 | 80 | 443)
            || (self.default == Zone::Rustiron && self.xml.is_none())
            || self
                .xml
                .as_ref()
                .is_some_and(|text| text.len() > ZONE_LIMIT)
        {
            return Err(io::Error::other(
                "cannot establish a complete rollback state for the firewall zone",
            ));
        }
        Ok(())
    }
}

pub(super) trait Store {
    fn zone(&self) -> io::Result<Option<String>>;
    fn write_zone(&mut self, zone: Option<&str>) -> io::Result<()>;
    fn begin(&mut self, snapshot: &Snapshot) -> io::Result<()>;
    fn finish(&mut self) -> io::Result<()>;
}

pub(super) struct Disk(OwnedFd);

impl Disk {
    pub(super) fn open(changing: bool) -> io::Result<Self> {
        let directory = Target::open()?.folder(Path::new("etc/firewalld/zones"))?;
        let lock = if changing {
            fs::FlockOperation::NonBlockingLockExclusive
        } else {
            fs::FlockOperation::NonBlockingLockShared
        };
        fs::flock(&directory, lock).map_err(|error| {
            io::Error::other(format!("cannot lock the firewall zone directory: {error}"))
        })?;
        Ok(Self(directory))
    }

    pub(super) fn pending(&self) -> io::Result<Option<Snapshot>> {
        let Some(bytes) = self.read(PENDING, 0o600, RECORD_LIMIT)? else {
            return Ok(None);
        };
        let snapshot: Snapshot = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        snapshot.validate()?;
        Ok(Some(snapshot))
    }

    fn read(&self, name: &str, mode: u32, limit: usize) -> io::Result<Option<Vec<u8>>> {
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let fd = match fs::openat(&self.0, name, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let stat = fs::fstat(&fd)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
            || stat.st_nlink != 1
            || stat.st_uid != 0
            || stat.st_gid != 0
            || stat.st_mode & 0o7777 != mode
        {
            return Err(io::Error::other(format!(
                "untrusted firewall state file {name}"
            )));
        }
        read_bounded(File::from(fd), limit).map(Some)
    }

    fn write(&self, name: &str, bytes: &[u8], mode: u32, replace: bool) -> io::Result<()> {
        let staged = crate::workspace::unique_name(".rustiron-firewall-")?;
        write_new(&self.0, OsStr::new(&staged), bytes, mode)?;
        let flags = if replace {
            fs::RenameFlags::empty()
        } else {
            fs::RenameFlags::NOREPLACE
        };
        if let Err(error) = fs::renameat_with(&self.0, &staged, &self.0, name, flags) {
            remove_temp(&self.0, &staged)?;
            return Err(error.into());
        }
        fs::fsync(&self.0)?;
        Ok(())
    }
}

impl Store for Disk {
    fn zone(&self) -> io::Result<Option<String>> {
        self.read(ZONE_FILE, 0o644, ZONE_LIMIT)?
            .map(|bytes| String::from_utf8(bytes).map_err(io::Error::other))
            .transpose()
    }

    fn write_zone(&mut self, zone: Option<&str>) -> io::Result<()> {
        if let Some(text) = zone {
            self.write(ZONE_FILE, text.as_bytes(), 0o644, true)
        } else {
            remove_temp(&self.0, ZONE_FILE)?;
            fs::fsync(&self.0)?;
            Ok(())
        }
    }

    fn begin(&mut self, snapshot: &Snapshot) -> io::Result<()> {
        let bytes = serde_json::to_vec(snapshot).map_err(io::Error::other)?;
        self.write(PENDING, &bytes, 0o600, false)
    }

    fn finish(&mut self) -> io::Result<()> {
        fs::unlinkat(&self.0, PENDING, AtFlags::empty())?;
        fs::fsync(&self.0)?;
        Ok(())
    }
}
