use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
};

use rustix::{
    fs::{Mode, OFlags, StatVfsMountFlags, fstat, open, statvfs},
    io::Errno,
};
use serde::{Deserialize, Serialize};

use super::super::require;
use crate::command::{read_bounded, regular_file};

pub(super) const SENTINEL: &str = "sentinel";
pub(super) const UNCHANGED: &[u8] = b"unchanged-host-sentinel";
pub(super) const WRITTEN: &[u8] = b"guard-probe-write";
pub(super) const WRITABLE_ERROR: &str =
    "read-only guard missing; the fixture sentinel was writable";

pub(super) fn namespaces() -> io::Result<BTreeMap<String, PathBuf>> {
    ["user", "mnt", "pid", "net", "ipc", "uts"]
        .into_iter()
        .map(|name| {
            Ok((
                name.to_owned(),
                fs::read_link(format!("/proc/self/ns/{name}"))?,
            ))
        })
        .collect()
}

#[derive(Deserialize, Serialize)]
pub(super) struct Observation {
    protected_write_denied: bool,
    host_runtime_hidden: bool,
    effective_capabilities: String,
    uid: u32,
    namespaces: BTreeMap<String, PathBuf>,
}

impl Observation {
    pub(super) fn is_isolated_from(&self, outer: &BTreeMap<String, PathBuf>, uid: u32) -> bool {
        self.protected_write_denied
            && self.host_runtime_hidden
            && zero_caps(&self.effective_capabilities)
            && self.uid == uid
            && self.namespaces.len() == outer.len()
            && outer.iter().all(|(name, original)| {
                self.namespaces
                    .get(name)
                    .is_some_and(|inner| inner != original)
            })
    }
}

pub(super) fn probe(uid: u32) -> io::Result<Observation> {
    probe_write(uid)?;
    require(
        statvfs("/")?.f_flag.contains(StatVfsMountFlags::RDONLY),
        || "the sandbox root mount is writable".into(),
    )?;
    require(
        missing_runtime("/run/dbus/system_bus_socket")? && missing_runtime("/run/docker.sock")?,
        || "sandbox exposed a sampled host runtime socket".into(),
    )?;
    let status = fs::read_to_string("/proc/self/status")?;
    let effective = status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))
        .map(str::trim)
        .ok_or_else(|| io::Error::other("missing effective capabilities in proc status"))?;
    require(zero_caps(effective), || {
        "sandbox kept effective capabilities".into()
    })?;
    Ok(Observation {
        protected_write_denied: true,
        host_runtime_hidden: true,
        effective_capabilities: effective.into(),
        uid,
        namespaces: namespaces()?,
    })
}

fn probe_write(uid: u32) -> io::Result<()> {
    let path = Path::new(SENTINEL);
    let (original, expected) = regular_file(path)?;
    require(
        expected.st_uid == uid
            && expected.st_mode & 0o7777 == 0o600
            && read_bounded(original, UNCHANGED.len())? == UNCHANGED,
        || "read-only probe requires its owned disposable sentinel".into(),
    )?;
    let flags = OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    match open(path, flags, Mode::empty()) {
        Err(Errno::ROFS) => Ok(()),
        Err(error) => Err(io::Error::other(format!(
            "sentinel write did not return EROFS: {error}"
        ))),
        Ok(descriptor) => {
            let opened = fstat(&descriptor)?;
            require(
                opened.st_dev == expected.st_dev
                    && opened.st_ino == expected.st_ino
                    && opened.st_uid == uid
                    && opened.st_nlink == 1,
                || "read-only probe sentinel changed before writing".into(),
            )?;
            let mut file = File::from(descriptor);
            file.set_len(0)?;
            file.write_all(WRITTEN)?;
            Err(io::Error::other(WRITABLE_ERROR))
        }
    }
}

fn missing_runtime(path: &str) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error),
    }
}

fn zero_caps(text: &str) -> bool {
    u64::from_str_radix(text, 16) == Ok(0)
}
