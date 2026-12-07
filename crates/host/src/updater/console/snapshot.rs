//! A bounded rollback archive of Console source files.

use std::{
    ffi::CString,
    fs::File,
    io::{self, Read},
    os::fd::{AsFd, OwnedFd},
    os::unix::fs::PermissionsExt,
    path::Path,
};

use flate2::{Compression, GzBuilder, write::GzEncoder};
use rustiron_host::staged_payload::sha256;
use rustix::{
    fs::{self, AtFlags, Dir, FileType, Mode, OFlags},
    io::Errno,
};

use crate::{
    command::read_bounded,
    target::Target,
    updater::archive::{MAX_BYTES, MAX_ENTRIES, MAX_MEMBER, member_name},
};

pub(super) const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const REGULAR: OFlags = OFlags::RDONLY
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const SKIP_DIRS: &[&str] = &[
    "node_modules",
    "dist",
    ".live",
    ".fallow",
    ".ds-receipts",
    ".git",
    "__pycache__",
];
const SKIP_SUFFIXES: &[&str] = &[".sqlite", ".sqlite-wal", ".sqlite-shm", ".secret", ".log"];
const MAX_DEPTH: usize = 128;

pub(super) fn validate_incoming(path: &Path) -> io::Result<()> {
    validate_incoming_depth(path, 0)
}

fn validate_incoming_depth(path: &Path, depth: usize) -> io::Result<()> {
    if depth > MAX_DEPTH {
        return Err(io::Error::other(
            "Console archive exceeds directory depth limit",
        ));
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))?;
    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        let name = entry.file_name();
        let leaf = name
            .to_str()
            .ok_or_else(|| io::Error::other("Console source path is not UTF-8"))?;
        let kind = entry.file_type()?;
        let directory = kind.is_dir();
        if excluded(leaf, directory) {
            return Err(io::Error::other(format!(
                "Console archive includes reserved path {leaf}"
            )));
        }
        if directory {
            validate_incoming_depth(&entry.path(), depth + 1)?;
        } else if !kind.is_file() {
            return Err(io::Error::other(
                "Console archive must contain regular files and directories",
            ));
        }
    }
    Ok(())
}

pub(super) fn pack(
    target: &Target,
    relative: &str,
    source: &OwnedFd,
    owner: u32,
) -> io::Result<String> {
    let (parent, name) = target.parent(relative)?;
    let mut file = File::from(fs::openat(
        &parent,
        name,
        OFlags::CREATE | OFlags::EXCL | OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?);
    let result = (|| -> io::Result<String> {
        write(&mut file, source, owner)?;
        fs::fchmod(&file, Mode::RUSR)?;
        file.sync_all()?;
        fs::fsync(&parent)?;
        io::Seek::rewind(&mut file)?;
        sha256(file)
    })();
    if result.is_err() {
        let _ = fs::unlinkat(&parent, name, AtFlags::empty());
    }
    result
}

fn write(output: &mut File, source: &OwnedFd, owner: u32) -> io::Result<()> {
    let buffered = io::BufWriter::with_capacity(64 * 1024, output);
    let writer = GzBuilder::new()
        .mtime(0)
        .write(buffered, Compression::default());
    let mut snapshot = Snapshot {
        archive: tar::Builder::new(writer),
        owner,
        entries: 0,
        size: 0,
    };
    snapshot.walk(source, "", 0)?;
    let mut buffered = snapshot.archive.into_inner()?.finish()?;
    io::Write::flush(&mut buffered)?;
    Ok(())
}

pub(in crate::updater) fn write_release(output: &mut File, source: &Path) -> io::Result<()> {
    let owner = rustix::process::geteuid().as_raw();
    let root = fs::open(source, DIRECTORY, Mode::empty())?;
    checked_owner(&root, owner)?;
    regular(&root, c"package.json", owner)?;
    let src = fs::openat(&root, c"src", DIRECTORY, Mode::empty())?;
    checked_owner(&src, owner)?;
    regular(&src, c"server.ts", owner)?;
    write(output, &root, owner)
}

struct Snapshot<'a> {
    archive: tar::Builder<GzEncoder<io::BufWriter<&'a mut File>>>,
    owner: u32,
    entries: usize,
    size: u64,
}

impl Snapshot<'_> {
    fn walk(&mut self, directory: &OwnedFd, prefix: &str, depth: usize) -> io::Result<()> {
        if depth > MAX_DEPTH {
            return Err(io::Error::other(
                "Console source exceeds directory depth limit",
            ));
        }
        let mut names = Vec::new();
        for entry in Dir::read_from(directory)? {
            let name = entry?.file_name().to_owned();
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            if names.len() == MAX_ENTRIES || self.entries == MAX_ENTRIES {
                return Err(io::Error::other("Console source exceeds entry limit"));
            }
            names.push(name);
            self.entries += 1;
        }
        names.sort_unstable();
        for name in names {
            self.add(directory, &name, prefix, depth)?;
        }
        Ok(())
    }

    fn add(
        &mut self,
        directory: &OwnedFd,
        name: &CString,
        prefix: &str,
        depth: usize,
    ) -> io::Result<()> {
        let leaf = name.to_str().map_err(io::Error::other)?;
        let metadata = fs::statat(directory, name.as_c_str(), AtFlags::SYMLINK_NOFOLLOW)?;
        let kind = FileType::from_raw_mode(metadata.st_mode);
        if excluded(leaf, kind == FileType::Directory) {
            return Ok(());
        }
        let path = format!("{prefix}{leaf}");
        member_name(path.as_bytes(), false)?;
        if kind == FileType::Directory {
            let child = fs::openat(directory, name.as_c_str(), DIRECTORY, Mode::empty())?;
            checked_owner(&child, self.owner)?;
            return self.walk(&child, &format!("{path}/"), depth + 1);
        }

        if kind != FileType::RegularFile {
            return Err(io::Error::other(format!("non-regular Console file {path}")));
        }
        let (file, size, mode) = regular(directory, name.as_c_str(), self.owner)?;
        if size > MAX_MEMBER || self.size + size > MAX_BYTES as u64 {
            return Err(io::Error::other(
                "Console source exceeds archive size limit",
            ));
        }
        self.size += size;
        let mut header = tar::Header::new_gnu();
        header.set_mode(if mode & 0o111 == 0 { 0o644 } else { 0o755 });
        header.set_size(size);
        header.set_mtime(0);
        let mut source = file.take(size);
        self.archive.append_data(&mut header, &path, &mut source)?;
        if source.limit() != 0 {
            return Err(io::Error::other(format!(
                "Console file changed while retaining {path}"
            )));
        }
        Ok(())
    }
}

fn excluded(leaf: &str, directory: bool) -> bool {
    SKIP_DIRS.contains(&leaf)
        || (!directory
            && (leaf == ".env"
                || leaf.starts_with(".env.")
                || SKIP_SUFFIXES.iter().any(|suffix| leaf.ends_with(suffix))))
}

pub(super) fn checked_owner(fd: &impl AsFd, owner: u32) -> io::Result<fs::Stat> {
    let stat = fs::fstat(fd)?;
    if (stat.st_uid != 0 && stat.st_uid != owner) || stat.st_mode & 0o022 != 0 {
        return Err(io::Error::other(
            "Console source must be owned by root or the service user and have no group or public write permissions",
        ));
    }
    Ok(stat)
}

fn regular(parent: &OwnedFd, name: &std::ffi::CStr, owner: u32) -> io::Result<(File, u64, u32)> {
    let fd = fs::openat(parent, name, REGULAR, Mode::empty())?;
    let stat = checked_owner(&fd, owner)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile || stat.st_nlink != 1 {
        return Err(io::Error::other(
            "expected a single-link Console source file",
        ));
    }
    let size = u64::try_from(stat.st_size).map_err(io::Error::other)?;
    Ok((File::from(fd), size, stat.st_mode))
}

pub(super) fn lockfile(root: &OwnedFd, owner: u32) -> io::Result<Option<Vec<u8>>> {
    match regular(root, c"bun.lock", owner) {
        Ok((file, _, _)) => read_bounded(file, 16 * 1024 * 1024).map(Some),
        Err(error) if error.raw_os_error() == Some(Errno::NOENT.raw_os_error()) => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{updater::archive, workspace};

    #[test]
    fn rollback_archive_keeps_source_without_runtime_data() {
        workspace::run(&std::env::temp_dir(), |work| {
            let source = work.join("installed");
            let restored = work.join("restored");
            std::fs::create_dir(&source)?;
            std::fs::create_dir(&restored)?;
            for name in ["node_modules", ".live", "dist", "src"] {
                let directory = source.join(name);
                std::fs::create_dir(&directory)?;
                std::fs::write(directory.join("file"), name)?;
            }
            std::fs::write(source.join(".env.local"), b"private")?;
            std::fs::write(source.join("auth.sqlite"), b"private")?;
            let source_fd = fs::open(&source, DIRECTORY, Mode::empty())?;
            let output = work.join("console.before.tar.gz");
            let owner = rustix::process::geteuid().as_raw();
            write(&mut File::create(&output)?, &source_fd, owner)?;
            archive::extract(File::open(output)?, &restored)?;
            assert_eq!(std::fs::read(restored.join("src/file"))?, b"src");
            let names = std::fs::read_dir(&restored)?.collect::<io::Result<Vec<_>>>()?;
            assert_eq!(names.len(), 1);
            Ok(())
        })
        .unwrap();
    }
}
