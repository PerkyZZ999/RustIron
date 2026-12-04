//! Bounded extraction into a newly created private workspace.

use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions, Permissions},
    io::{self, BufRead, BufReader, Read},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};

use flate2::bufread::GzDecoder;

pub(super) const MAX_BYTES: usize = 512 * 1024 * 1024;
pub(super) const MAX_MEMBER: u64 = 256 * 1024 * 1024;
pub(super) const MAX_ENTRIES: usize = 20_000;
const MAX_STREAM: u64 = MAX_BYTES as u64 + 32 * 1024 * 1024;

pub(super) fn extract(file: File, destination: &Path) -> io::Result<()> {
    let decoder = GzDecoder::new(BufReader::new(file));
    let mut archive = tar::Archive::new(decoder.take(MAX_STREAM + 1));
    let mut seen = BTreeSet::new();
    let mut total = 0_u64;
    for entry in archive.entries()? {
        let mut entry = entry?;
        let kind = entry.header().entry_type();
        if !kind.is_dir() && !kind.is_file() {
            return Err(io::Error::other(
                "archive contains an unsupported member type",
            ));
        }
        let path = entry.path_bytes();
        let name = member_name(&path, kind.is_dir())?;
        if !seen.insert(name.to_owned()) || seen.len() > MAX_ENTRIES {
            return Err(io::Error::other(
                "duplicate archive member or member count limit exceeded",
            ));
        }
        let target = destination.join(name);
        let mode = entry.header().mode()?;
        if mode & 0o6000 != 0 {
            return Err(io::Error::other(
                "archive contains a setuid or setgid member",
            ));
        }
        let size = entry.size();
        if kind.is_dir() {
            if size != 0 {
                return Err(io::Error::other("archive directory has file contents"));
            }
            fs::create_dir_all(&target)?;
            continue;
        }
        if size > MAX_MEMBER || total + size > MAX_BYTES as u64 {
            return Err(io::Error::other("unpacked archive exceeds size limit"));
        }
        total += size;
        let parent = target
            .parent()
            .ok_or_else(|| io::Error::other("archive file lacks a parent directory"))?;
        fs::create_dir_all(parent)?;
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&target)?;
        if io::copy(&mut entry, &mut out)? != size {
            return Err(io::Error::other("truncated archive member"));
        }
        out.set_permissions(Permissions::from_mode(mode & 0o755))?;
    }

    // tar can return at its first end marker. Read the remaining padding and
    // gzip footer through the same limit, so truncated or trailing data fails.
    let mut decoder = archive.into_inner();
    let mut padding = [0; 4096];
    loop {
        let count = decoder.read(&mut padding)?;
        if count == 0 {
            break;
        }
        if padding[..count].iter().any(|&byte| byte != 0) {
            return Err(io::Error::other("nonzero data after archive end"));
        }
    }
    if decoder.limit() == 0 || !decoder.into_inner().into_inner().fill_buf()?.is_empty() {
        return Err(io::Error::other(
            "archive exceeds stream limit or contains trailing gzip data",
        ));
    }
    Ok(())
}

pub(super) fn member_name(bytes: &[u8], directory: bool) -> io::Result<&str> {
    let name = std::str::from_utf8(bytes).map_err(io::Error::other)?;
    let name = if directory {
        name.strip_suffix('/').unwrap_or(name)
    } else {
        name
    };
    if name.len() > 4095
        || name.contains('\\')
        || name.split('/').count() > 128
        || name.bytes().any(|byte| byte.is_ascii_control())
        || name
            .split('/')
            .any(|part| matches!(part, "" | "." | "..") || part.len() > 255)
    {
        return Err(io::Error::other("archive member path is not normalized"));
    }
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_canonical_relative_member_names() {
        assert_eq!(
            member_name(b"management/usr/lib/systemd", true).unwrap(),
            "management/usr/lib/systemd"
        );
        assert_eq!(
            member_name(b"management/usr/", true).unwrap(),
            "management/usr"
        );
        for path in [
            "",
            "/release.json",
            "management/./file",
            "management//file",
            "management/../file",
            "management\\file",
        ] {
            assert!(member_name(path.as_bytes(), false).is_err(), "{path}");
        }
    }
}
