//! Read bounded build trees without following their links.

use std::{
    collections::BTreeMap,
    ffi::CStr,
    fs::File,
    io,
    os::fd::OwnedFd,
    path::{Path, PathBuf},
};

use rustiron_contracts::approval::{
    AppTopology, MAX_APP_RELEASE_BYTES, MAX_APP_RELEASE_FILES, valid_entrypoint,
    valid_manifest_path,
};
use rustix::fs::{self, AtFlags, Dir, FileType, Mode, OFlags};

use crate::command::read_bounded;

use super::Release;

const DIR: OFlags = OFlags::DIRECTORY
    .union(OFlags::RDONLY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const FILE: OFlags = OFlags::RDONLY
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const MAX_DEPTH: usize = 128;

#[derive(Default)]
pub(crate) struct Snapshot {
    pub(crate) files: BTreeMap<String, Vec<u8>>,
    pub(super) bytes: u64,
}

pub(super) fn collect(release: &Release<'_>) -> io::Result<Snapshot> {
    use AppTopology::{BackendApi, FullstackDualSsr, FullstackSplit, StaticSpa};
    let args = release.args;
    let mut snapshot = Snapshot::default();
    let frontend = if release.topology == BackendApi {
        None
    } else {
        Some(release.frontend_prefix()?)
    };
    let backend = args
        .backend_prefix
        .as_deref()
        .unwrap_or(if release.topology == BackendApi {
            ""
        } else {
            "backend"
        });
    if let Some(prefix) = frontend {
        if release.topology != StaticSpa && prefix == backend {
            return Err(io::Error::other(
                "frontend and backend bundle prefixes must differ",
            ));
        }
        let dist = args
            .frontend_dist
            .as_deref()
            .ok_or_else(|| missing_tree(release.topology, "frontend"))?;
        snapshot.add_tree(dist, prefix)?;
        if matches!(release.topology, StaticSpa | FullstackSplit)
            && !snapshot.files.contains_key(&format!("{prefix}/index.html"))
        {
            return Err(io::Error::other(format!(
                "{} requires {prefix}/index.html inside --frontend-dist",
                release.topology.as_str()
            )));
        }
    }
    if release.topology != StaticSpa {
        let dist = args
            .backend_dist
            .as_deref()
            .ok_or_else(|| missing_tree(release.topology, "backend"))?;
        snapshot.add_tree(dist, backend)?;
        snapshot.require_entrypoint("backend", release.entrypoint)?;
    }
    if release.topology == FullstackDualSsr {
        snapshot.require_entrypoint("frontend SSR", release.frontend_entrypoint.unwrap_or(""))?;
    }
    for (label, path) in [
        ("worker", args.worker_entrypoint.as_deref()),
        ("migration", args.migration_entrypoint.as_deref()),
    ] {
        if let Some(path) = path {
            snapshot.require_entrypoint(label, path)?;
        }
    }
    if snapshot.bytes == 0 {
        return Err(io::Error::other(
            "release must contain at least one byte of file content",
        ));
    }
    for path in snapshot.files.keys() {
        if path
            .match_indices('/')
            .any(|(offset, _)| snapshot.files.contains_key(&path[..offset]))
        {
            return Err(io::Error::other(format!(
                "file conflicts with a directory in the bundle: {path}"
            )));
        }
    }
    Ok(snapshot)
}

fn missing_tree(topology: AppTopology, side: &str) -> io::Error {
    let needed = if matches!(
        topology,
        AppTopology::FullstackSplit | AppTopology::FullstackDualSsr
    ) {
        "both --frontend-dist and --backend-dist".to_owned()
    } else {
        format!("--{side}-dist")
    };
    io::Error::other(format!("{} requires {needed}", topology.as_str()))
}

impl Snapshot {
    pub(crate) fn add_tree(&mut self, dist: &Path, prefix: &str) -> io::Result<()> {
        if !prefix.is_empty() && !valid_entrypoint(prefix) {
            return Err(io::Error::other(format!("unsafe bundle prefix: {prefix}")));
        }
        let root: PathBuf = dist.components().collect();
        let directory = fs::open(&root, DIR, Mode::empty()).map_err(|error| {
            io::Error::other(format!(
                "source directory missing or symlink: {} ({error})",
                dist.display()
            ))
        })?;
        if fs::fstat(&directory)?.st_mode & 0o6000 != 0 {
            return Err(io::Error::other("setuid/setgid source directory refused"));
        }
        let before = self.files.len();
        self.walk(&directory, prefix, 0)?;
        if self.files.len() == before {
            return Err(io::Error::other(format!(
                "source directory contains no files: {}",
                dist.display()
            )));
        }
        Ok(())
    }

    fn walk(&mut self, directory: &OwnedFd, prefix: &str, depth: usize) -> io::Result<()> {
        if depth > MAX_DEPTH {
            return Err(io::Error::other(
                "release tree exceeds directory depth limit",
            ));
        }
        for entry in Dir::read_from(directory)? {
            let entry = entry?;
            let name = entry.file_name();
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            let leaf = name
                .to_str()
                .map_err(|_| io::Error::other("unsafe non-UTF-8 release path"))?;
            let path = if prefix.is_empty() {
                leaf.to_owned()
            } else {
                format!("{prefix}/{leaf}")
            };
            if !valid_manifest_path(&path) {
                return Err(io::Error::other(format!(
                    "unsafe path in release tree: {path:?}"
                )));
            }
            let stat = fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW)?;
            if stat.st_mode & 0o6000 != 0 {
                return Err(io::Error::other(format!(
                    "setuid/setgid entry refused: {path}"
                )));
            }
            match FileType::from_raw_mode(stat.st_mode) {
                FileType::Directory => {
                    let child = fs::openat(directory, name, DIR, Mode::empty())?;
                    verify_same(&stat, &fs::fstat(&child)?)?;
                    self.walk(&child, &path, depth + 1)?;
                }
                FileType::RegularFile => {
                    if leaf == ".env" || (leaf.starts_with(".env.") && leaf != ".env.example") {
                        return Err(io::Error::other(format!(
                            "secret environment file refused in release tree: {path}"
                        )));
                    }
                    self.add_file(directory, name, path, &stat)?;
                }
                _ => {
                    return Err(io::Error::other(format!(
                        "symlink or special file inside release tree: {path}"
                    )));
                }
            }
        }
        Ok(())
    }

    fn add_file(
        &mut self,
        directory: &OwnedFd,
        name: &CStr,
        path: String,
        stat: &fs::Stat,
    ) -> io::Result<()> {
        if self.files.len() as u64 >= MAX_APP_RELEASE_FILES {
            return Err(io::Error::other(
                "release exceeds maximum file count (50000)",
            ));
        }
        if self.files.contains_key(&path) {
            return Err(io::Error::other(format!(
                "duplicate file path in bundle: {path}"
            )));
        }
        let size = u64::try_from(stat.st_size).map_err(io::Error::other)?;
        if size > MAX_APP_RELEASE_BYTES - self.bytes {
            return Err(io::Error::other(
                "release exceeds maximum unpacked bytes (512 MiB)",
            ));
        }
        let file = File::from(fs::openat(directory, name, FILE, Mode::empty())?);
        verify_same(stat, &fs::fstat(&file)?)?;
        let bytes = read_bounded(&file, usize::try_from(size).map_err(io::Error::other)?)?;
        verify_same(stat, &fs::fstat(&file)?)?;
        if bytes.len() as u64 != size {
            return Err(io::Error::other("release input changed while reading"));
        }
        self.bytes += size;
        self.files.insert(path, bytes);
        Ok(())
    }

    pub(crate) fn require_entrypoint(&self, label: &str, path: &str) -> io::Result<()> {
        if !valid_entrypoint(path) || !self.files.contains_key(path) {
            return Err(io::Error::other(format!(
                "{label} entrypoint missing from bundle: {path:?}"
            )));
        }
        Ok(())
    }
}

pub(crate) fn verify_same(before: &fs::Stat, after: &fs::Stat) -> io::Result<()> {
    if (
        before.st_dev,
        before.st_ino,
        before.st_mode,
        before.st_size,
        before.st_mtime,
        before.st_mtime_nsec,
        before.st_ctime,
        before.st_ctime_nsec,
    ) != (
        after.st_dev,
        after.st_ino,
        after.st_mode,
        after.st_size,
        after.st_mtime,
        after.st_mtime_nsec,
        after.st_ctime,
        after.st_ctime_nsec,
    ) {
        return Err(io::Error::other("release input changed while reading"));
    }
    Ok(())
}
