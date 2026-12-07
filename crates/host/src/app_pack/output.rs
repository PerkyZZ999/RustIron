//! Build each release in a private sibling directory and publish it in one rename.

use std::{
    ffi::OsStr,
    fmt::Write as _,
    fs::File,
    io::{self, Write},
    os::fd::OwnedFd,
    path::Path,
};

use flate2::{Compression, GzBuilder};
use rustiron_contracts::approval::{MAX_APP_RELEASE_BYTES, MAX_APP_RELEASE_MANIFEST_BYTES};
use rustix::{
    fs::{self, AtFlags, FileType, Mode, OFlags, RenameFlags},
    io::Errno,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{target::remove_temp, update::hash_bytes};

use super::{
    Release,
    plan::{Bundle, Metadata},
    source::Snapshot,
};

const BUNDLE: &str = "bundle.tar.gz";
const MANIFEST: &str = "manifest.sha256";
const DIR: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const NEW: OFlags = OFlags::RDWR
    .union(OFlags::CREATE)
    .union(OFlags::EXCL)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

pub(super) fn publish<'a>(release: &Release<'a>, snapshot: &Snapshot) -> io::Result<Metadata<'a>> {
    publish_bundle(&release.args.out, snapshot, "release-meta.json", |bundle| {
        Metadata::build(release, bundle)
    })
}

pub(crate) fn publish_bundle<M: Serialize>(
    path: &Path,
    snapshot: &Snapshot,
    metadata_name: &'static str,
    make_metadata: impl FnOnce(Bundle) -> io::Result<M>,
) -> io::Result<M> {
    publish_directory(
        path,
        ".rustiron-app-pack",
        &[BUNDLE, MANIFEST, metadata_name],
        |directory| {
            let bundle = write_bundle(directory, snapshot)?;
            let metadata = make_metadata(bundle)?;
            let value = serde_json::to_value(&metadata).map_err(io::Error::other)?;
            let json = serde_json::to_string_pretty(&value).map_err(io::Error::other)?;
            write_member(directory, metadata_name, format!("{json}\n").as_bytes())?;
            Ok(metadata)
        },
    )
}

pub(crate) fn publish_directory<T>(
    path: &Path,
    stage_prefix: &str,
    members: &[&str],
    write: impl FnOnce(&OwnedFd) -> io::Result<T>,
) -> io::Result<T> {
    let out = path
        .file_name()
        .ok_or_else(|| io::Error::other("release output must name a directory"))?;
    let location = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(location)?;
    let parent = fs::open(location, DIR, Mode::empty())?;
    let staged = crate::workspace::unique_name(&format!("{stage_prefix}-"))?;
    fs::mkdirat(&parent, &staged, Mode::RWXU)?;
    let directory = fs::openat(&parent, &staged, DIR, Mode::empty())?;
    let result = (|| {
        let metadata = write(&directory)?;
        fs::fsync(&directory)?;
        commit(&parent, &staged, out)?;
        Ok(metadata)
    })();
    let metadata = match result {
        Ok(metadata) => metadata,
        Err(error) => {
            cleanup(&parent, &directory, &staged, members).map_err(|cleanup| {
                io::Error::other(format!(
                    "{error}; removing staged release failed: {cleanup}"
                ))
            })?;
            return Err(error);
        }
    };
    fs::fsync(&parent)?;
    Ok(metadata)
}

fn commit(parent: &OwnedFd, staged: &str, out: &OsStr) -> io::Result<()> {
    match fs::renameat_with(parent, staged, parent, out, RenameFlags::NOREPLACE) {
        Ok(()) => Ok(()),
        Err(Errno::EXIST) => {
            let destination = fs::statat(parent, out, AtFlags::SYMLINK_NOFOLLOW)?;
            if FileType::from_raw_mode(destination.st_mode) == FileType::Directory {
                // The kernel permits replacing only an empty directory.
                fs::renameat(parent, staged, parent, out).map_err(|error| {
                    io::Error::other(format!("release output directory must be empty: {error}"))
                })?;
                Ok(())
            } else {
                Err(io::Error::other(
                    "release output already exists and is not a directory",
                ))
            }
        }
        Err(error) => Err(error.into()),
    }
}

fn cleanup(parent: &OwnedFd, stage: &OwnedFd, name: &str, members: &[&str]) -> io::Result<()> {
    for file in members {
        remove_temp(stage, file)?;
    }
    fs::unlinkat(parent, name, AtFlags::REMOVEDIR)?;
    Ok(())
}

struct HashingWriter<W> {
    inner: W,
    hasher: Sha256,
    written: u64,
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.written = self.written.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn write_bundle(directory: &OwnedFd, snapshot: &Snapshot) -> io::Result<Bundle> {
    let archive = member(directory, BUNDLE)?;
    let sink = HashingWriter {
        inner: io::BufWriter::with_capacity(64 * 1024, archive),
        hasher: Sha256::new(),
        written: 0,
    };
    let gzip = GzBuilder::new()
        .mtime(0)
        .operating_system(255)
        .write(sink, Compression::default());
    let mut tar = tar::Builder::new(gzip);
    let mut manifest = String::new();
    for (path, bytes) in &snapshot.files {
        writeln!(manifest, "{}  {path}", hash_bytes(bytes)).map_err(io::Error::other)?;
        if manifest.len() as u64 > MAX_APP_RELEASE_MANIFEST_BYTES {
            return Err(io::Error::other(
                "release manifest exceeds the executor's 8 MiB limit",
            ));
        }
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_mode(0o644);
        header.set_size(bytes.len() as u64);
        tar.append_data(&mut header, path, bytes.as_slice())?;
    }
    let mut sink = tar.into_inner()?.finish()?;
    sink.flush()?;
    if sink.written > MAX_APP_RELEASE_BYTES {
        return Err(io::Error::other(
            "compressed release exceeds the executor's 512 MiB limit",
        ));
    }
    let archive = sink
        .inner
        .into_inner()
        .map_err(io::IntoInnerError::into_error)?;
    archive.sync_all()?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut digest = String::with_capacity(64);
    for byte in sink.hasher.finalize() {
        digest.push(HEX[(byte >> 4) as usize] as char);
        digest.push(HEX[(byte & 0x0f) as usize] as char);
    }
    write_member(directory, MANIFEST, manifest.as_bytes())?;
    Ok(Bundle {
        artifact_sha256: digest,
        manifest_sha256: hash_bytes(manifest.as_bytes()),
        file_count: snapshot.files.len(),
        total_bytes: snapshot.bytes,
    })
}

fn member(directory: &OwnedFd, name: &str) -> io::Result<File> {
    Ok(File::from(fs::openat(
        directory,
        name,
        NEW,
        Mode::RUSR | Mode::WUSR,
    )?))
}

pub(crate) fn write_member(directory: &OwnedFd, name: &str, bytes: &[u8]) -> io::Result<()> {
    let mut file = member(directory, name)?;
    file.write_all(bytes)?;
    file.sync_all()
}
