//! Read the installed release record and observe its effective schema.

use std::{
    ffi::OsString,
    fmt::Write,
    fs,
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::Duration,
};

use rusqlite::{Connection, OpenFlags};
use serde_json::Value;

use crate::command::{read_bounded, regular_file};

pub(super) const VERSION_RECORD: &str = "var/lib/rustiron/release-version.json";
pub(super) const VERSION_SCHEMA: &str = "rustiron-installed-version/1";
pub(super) const JOURNAL: &str = "var/lib/rustiron/executor/fixture-journal.sqlite";
const RECORD_LIMIT: usize = 256 * 1024;

pub(super) struct InstalledVersion<'a> {
    root: &'a Path,
    record: Value,
}

#[derive(Clone, Copy)]
pub(super) struct ReleaseFacts<'a> {
    pub(super) version: Option<&'a str>,
    pub(super) journal_schema_version: Option<u64>,
}

impl<'a> InstalledVersion<'a> {
    pub(super) fn read(root: &'a Path) -> Self {
        let record = document(&root.join(VERSION_RECORD))
            .filter(|value| value["schema"] == VERSION_SCHEMA)
            .unwrap_or_default();
        Self { root, record }
    }

    pub(super) fn version(&self) -> Option<&str> {
        self.text("version")
    }

    pub(super) fn facts(&self) -> ReleaseFacts<'_> {
        ReleaseFacts {
            version: self.version(),
            journal_schema_version: journal_version(&self.root.join(JOURNAL))
                .or_else(|| self.record["journal_schema_version"].as_u64()),
        }
    }

    pub(super) fn text(&self, key: &str) -> Option<&str> {
        self.record[key].as_str()
    }
}

pub(super) fn document(path: &Path) -> Option<Value> {
    let (file, _) = regular_file(path).ok()?;
    let bytes = read_bounded(file, RECORD_LIMIT).ok()?;
    serde_json::from_slice::<Value>(&bytes)
        .ok()
        .filter(Value::is_object)
}

pub(super) fn journal_version(path: &Path) -> Option<u64> {
    let (mut file, _) = regular_file(path).ok()?;
    let mut header = [0; 20];
    file.read_exact(&mut header).ok()?;
    if &header[..16] != b"SQLite format 3\0" {
        return None;
    }
    let wal_mode = header[18..20] == [2, 2];
    let wal = sibling(path, "-wal");
    let shm = sibling(path, "-shm");
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW;

    let wal_before = snapshot(&wal).ok()?;
    let shm_before = snapshot(&shm).ok()?;
    if !wal_mode || wal_before.is_some() && shm_before.is_some() {
        let connection = Connection::open_with_flags(path, flags).ok()?;
        return query_version(&connection);
    }

    // SQLite can create WAL sidecars on a writable filesystem even with a read-only
    // connection. Without the sidecars, accept an immutable read only when the
    // database and sidecar metadata are unchanged around that observation.
    let before = snapshot(path).ok()??;
    let uri = immutable_uri(path).ok()?;
    let connection = Connection::open_with_flags(uri, flags | OpenFlags::SQLITE_OPEN_URI).ok()?;
    let version = query_version(&connection)?;
    (snapshot(path).ok()? == Some(before)
        && snapshot(&wal).ok()? == wal_before
        && snapshot(&shm).ok()? == shm_before)
        .then_some(version)
}

fn query_version(connection: &Connection) -> Option<u64> {
    connection.busy_timeout(Duration::from_secs(5)).ok()?;
    connection
        .pragma_update(None, "trusted_schema", "OFF")
        .ok()?;
    let version: u64 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .ok()?;
    (version > 0).then_some(version)
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = OsString::from(path);
    name.push(suffix);
    PathBuf::from(name)
}

fn immutable_uri(path: &Path) -> io::Result<String> {
    let absolute = std::path::absolute(path)?;
    let mut uri = String::from("file:");
    for &byte in absolute.as_os_str().as_encoded_bytes() {
        if byte.is_ascii_alphanumeric() || b"/._-".contains(&byte) {
            uri.push(char::from(byte));
        } else {
            let _ = write!(uri, "%{byte:02x}");
        }
    }
    uri.push_str("?immutable=1");
    Ok(uri)
}

#[derive(PartialEq, Eq)]
struct FileStamp {
    device: u64,
    inode: u64,
    bytes: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

fn snapshot(path: &Path) -> io::Result<Option<FileStamp>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() && metadata.nlink() == 1 => Ok(Some(FileStamp {
            device: metadata.dev(),
            inode: metadata.ino(),
            bytes: metadata.len(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        })),
        Ok(_) => Err(io::Error::other(
            "journal observation requires single-link regular files",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}
