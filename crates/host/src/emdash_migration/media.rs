//! Hash captured uploads through descriptor-relative reads.

use std::{collections::BTreeMap, fs::File, io, os::fd::OwnedFd, path::Path};

use rustiron_host::staged_payload::sha256;
use rustix::fs::{self, AtFlags, Dir, FileType, Mode, OFlags};

use crate::app_pack::verify_same;

const OPEN: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK);
const MAX_DEPTH: usize = 128;
const MAX_FILES: usize = 200_000;

pub(super) struct FileDigest {
    pub(super) sha256: String,
    pub(super) bytes: u64,
}

pub(super) fn inventory(root: &Path) -> io::Result<BTreeMap<String, FileDigest>> {
    let path = root.components().collect::<std::path::PathBuf>();
    let root = fs::open(path, OPEN | OFlags::DIRECTORY, Mode::empty()).map_err(|error| {
        io::Error::other(format!("media directory missing or symlink: {error}"))
    })?;
    let mut files = BTreeMap::new();
    scan(&root, "", 0, &mut files)?;
    Ok(files)
}

fn scan(
    directory: &OwnedFd,
    parent: &str,
    depth: usize,
    files: &mut BTreeMap<String, FileDigest>,
) -> io::Result<()> {
    if depth == MAX_DEPTH {
        return Err(io::Error::other(
            "media capture exceeds the directory depth limit",
        ));
    }
    let expected = fs::fstat(directory)?;
    for entry in Dir::read_from(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        let leaf = name
            .to_str()
            .map_err(|_| io::Error::other("captured media filename must be UTF-8"))?;
        let path = if parent.is_empty() {
            leaf.into()
        } else {
            format!("{parent}/{leaf}")
        };
        let before = fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW)?;
        match FileType::from_raw_mode(before.st_mode) {
            FileType::Directory => {
                let child = fs::openat(directory, name, OPEN | OFlags::DIRECTORY, Mode::empty())?;
                confirm(&before, &fs::fstat(&child)?)?;
                scan(&child, &path, depth + 1, files)?;
            }
            FileType::RegularFile => {
                if files.len() == MAX_FILES {
                    return Err(io::Error::other(
                        "media capture exceeds the file count limit",
                    ));
                }
                let file = File::from(fs::openat(directory, name, OPEN, Mode::empty())?);
                confirm(&before, &fs::fstat(&file)?)?;
                let digest = sha256(file.try_clone()?)?;
                confirm(&before, &fs::fstat(&file)?)?;
                let bytes = u64::try_from(before.st_size).map_err(io::Error::other)?;
                files.insert(
                    path,
                    FileDigest {
                        sha256: digest,
                        bytes,
                    },
                );
            }
            _ => {
                return Err(io::Error::other(
                    "symlink or non-regular file inside media capture",
                ));
            }
        }
    }
    confirm(&expected, &fs::fstat(directory)?)
}

fn confirm(before: &fs::Stat, after: &fs::Stat) -> io::Result<()> {
    verify_same(before, after).map_err(|_| io::Error::other("captured media changed while reading"))
}
