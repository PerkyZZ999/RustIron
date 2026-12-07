//! Index archived files and retain numeric ownership without following symlinks.

use std::{fmt::Write, fs::File, io, os::fd::OwnedFd, path::PathBuf};

use rustix::fs::{self, AtFlags, FileType, Mode};

use super::{DIRECTORY, FILE};
use crate::staged_payload::sha256;

struct Entry {
    path: PathBuf,
    kind: &'static str,
    stat: fs::Stat,
    digest: Option<String>,
}

const MAX_DEPTH: usize = 128;

pub(super) fn index(directory: &OwnedFd) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let mut entries = Vec::new();
    walk(directory, &PathBuf::new(), 0, &mut entries)?;
    entries.sort_unstable_by(|left, right| left.path.cmp(&right.path));

    let mut manifest = String::new();
    let mut metadata = String::new();
    for entry in entries {
        let path = entry
            .path
            .to_str()
            .ok_or_else(|| io::Error::other("archive path is not UTF-8"))?;
        if path.chars().any(char::is_control) {
            return Err(io::Error::other(
                "archive path contains a control character",
            ));
        }
        writeln!(
            metadata,
            "{} {}:{} {:04o} {path}",
            entry.kind,
            entry.stat.st_uid,
            entry.stat.st_gid,
            entry.stat.st_mode & 0o7777,
        )
        .map_err(io::Error::other)?;
        if let Some(digest) = entry.digest {
            if path.contains('\\') {
                writeln!(manifest, "\\{digest}  {}", path.replace('\\', "\\\\"))
            } else {
                writeln!(manifest, "{digest}  {path}")
            }
            .map_err(io::Error::other)?;
        }
    }
    if manifest.is_empty() {
        manifest.push('\n');
    }
    if metadata.is_empty() {
        metadata.push('\n');
    }
    Ok((manifest.into_bytes(), metadata.into_bytes()))
}

fn walk(
    directory: &OwnedFd,
    relative: &std::path::Path,
    depth: usize,
    entries: &mut Vec<Entry>,
) -> io::Result<()> {
    if depth > MAX_DEPTH {
        return Err(io::Error::other(
            "uninstall archive exceeds directory depth limit",
        ));
    }
    let parent = fs::fstat(directory)?;
    for entry in fs::Dir::read_from(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        let text = name.to_str().map_err(io::Error::other)?;
        if matches!(text, "." | "..") {
            continue;
        }
        if relative.as_os_str().is_empty()
            && matches!(
                text,
                "MANIFEST" | "METADATA" | ".MANIFEST.pending" | ".METADATA.pending"
            )
        {
            return Err(io::Error::other(
                "uninstall archive already contains an index",
            ));
        }
        let path = relative.join(text);
        let stat = fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW)?;
        if stat.st_dev != parent.st_dev {
            return Err(io::Error::other("archive contains another filesystem"));
        }
        let (kind, digest) = match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => {
                let child = fs::openat(directory, name, DIRECTORY, Mode::empty())?;
                verify_identity(&fs::fstat(&child)?, &stat)?;
                walk(&child, &path, depth + 1, entries)?;
                verify_identity(&fs::fstat(&child)?, &stat)?;
                ("dir", None)
            }
            FileType::Symlink => ("link", None),
            FileType::RegularFile => {
                let file = fs::openat(directory, name, FILE, Mode::empty())?;
                verify_identity(&fs::fstat(&file)?, &stat)?;
                let fingerprint = sha256(File::from(file.try_clone()?))?;
                verify_identity(&fs::fstat(&file)?, &stat)?;
                ("file", Some(fingerprint))
            }
            _ => {
                return Err(io::Error::other(
                    "archive contains an unsupported file type",
                ));
            }
        };
        entries.push(Entry {
            path,
            kind,
            stat,
            digest,
        });
    }
    Ok(())
}

fn verify_identity(actual: &fs::Stat, expected: &fs::Stat) -> io::Result<()> {
    if actual.st_dev != expected.st_dev
        || actual.st_ino != expected.st_ino
        || actual.st_mode != expected.st_mode
        || actual.st_size != expected.st_size
        || (actual.st_ctime, actual.st_ctime_nsec) != (expected.st_ctime, expected.st_ctime_nsec)
    {
        return Err(io::Error::other("archive entry changed while indexing"));
    }
    Ok(())
}
