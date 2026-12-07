//! Canonical plan bytes for every closed plan kind.
//!
//! A stored plan is not a signature, a grant, or permission to execute.

use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use rustiron_contracts::{
    ErrorCode, Id, MAX_REQUEST_BYTES,
    approval::{PlanKind, PreparedPlan, Sha256Digest},
    local,
};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

use crate::storage;

const DATABASE: &str = "plans.sqlite";
const APPLICATION_ID: i64 = 0x5249504c;
const MAX_PLANS: i64 = 1000;
const SCHEMA: [(&str, &str); 2] = [
    (
        "plans",
        "CREATE TABLE plans (plan_id TEXT PRIMARY KEY, kind TEXT NOT NULL, digest TEXT NOT NULL, bytes BLOB NOT NULL) STRICT",
    ),
    (
        "schema_version",
        "CREATE TABLE schema_version (singleton INTEGER PRIMARY KEY CHECK(singleton=1), version INTEGER NOT NULL CHECK(version=1)) STRICT",
    ),
];

/// One accepted store result. `inserted` is false when the same bytes were already stored.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredPlan {
    /// Identity taken from the validated plan.
    pub id: Id,
    /// Closed lab plan kind.
    pub kind: PlanKind,
    /// Digest of the stored canonical bytes.
    pub digest: Sha256Digest,
    /// False when this call found the identical plan already stored.
    pub inserted: bool,
}

/// Store refusal. None of these outcomes is an executor admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlanStoreError {
    /// The bytes are not one validated operation plan.
    InvalidPlan,
    /// That plan id already holds different bytes.
    Conflict,
    /// No plan is stored under that id.
    NotFound,
    /// The directory, lock, or database cannot be used.
    Unavailable,
    /// The directory or database is not a private regular file owned by this user.
    Unauthorized,
}

/// Single-writer store of canonical plan bytes.
pub struct PlanStore {
    connection: Connection,
    _lock: File,
    validated: Validated,
}

/// W676: plan ID to the SHA-256 of a row (`kind`, `digest`, `bytes`) that this
/// store already decoded and checked in full. Every row is still read on each
/// call, so any changed byte is caught; only an unchanged row skips the decode,
/// which would give the same result.
type Validated = HashMap<String, [u8; 32]>;

impl PlanStore {
    /// Creates an empty store. Refuses a directory that already has plan database files.
    pub fn initialize(directory: &Path) -> Result<Self, PlanStoreError> {
        let lock = storage::acquire_lock(directory, DATABASE, "plans.lock").map_err(store_error)?;
        let connection = initialize(directory)?;
        Ok(Self {
            connection,
            _lock: lock,
            validated: Validated::new(),
        })
    }

    /// Opens a valid store. A second opener in another process is refused.
    pub fn open(directory: &Path) -> Result<Self, PlanStoreError> {
        let lock = storage::acquire_lock(directory, DATABASE, "plans.lock").map_err(store_error)?;
        let (connection, validated) = open(directory)?;
        Ok(Self {
            connection,
            _lock: lock,
            validated,
        })
    }

    /// Stores one validated plan. The same bytes may be stored again. Different bytes may not reuse its id.
    pub fn put(&mut self, bytes: &[u8]) -> Result<StoredPlan, PlanStoreError> {
        let prepared = PreparedPlan::decode(bytes).map_err(|_| PlanStoreError::InvalidPlan)?;
        let transaction = self
            .connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|_| PlanStoreError::Unavailable)?;
        validate(&transaction, &mut self.validated)?;
        let existing: Option<Vec<u8>> = transaction
            .query_row(
                "SELECT bytes FROM plans WHERE plan_id=?1",
                [prepared.id().as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| PlanStoreError::Unavailable)?;
        if let Some(existing) = existing {
            if existing.as_slice() != prepared.as_bytes() {
                return Err(PlanStoreError::Conflict);
            }
            return Ok(stored(&prepared, false));
        }
        let count: i64 = transaction
            .query_row("SELECT count(*) FROM plans", [], |row| row.get(0))
            .map_err(|_| PlanStoreError::Unavailable)?;
        if count >= MAX_PLANS {
            return Err(PlanStoreError::Unavailable);
        }
        transaction
            .execute(
                "INSERT INTO plans(plan_id,kind,digest,bytes) VALUES(?1,?2,?3,?4)",
                params![
                    prepared.id().as_str(),
                    prepared.kind().as_str(),
                    prepared.digest().as_str(),
                    prepared.as_bytes()
                ],
            )
            .map_err(|_| PlanStoreError::Unavailable)?;
        transaction
            .commit()
            .map_err(|_| PlanStoreError::Unavailable)?;
        self.validated.insert(
            prepared.id().as_str().to_owned(),
            row_fingerprint(
                prepared.kind().as_str(),
                prepared.digest().as_str(),
                prepared.as_bytes(),
            ),
        );
        Ok(stored(&prepared, true))
    }

    /// Returns the stored canonical bytes after checking them again.
    pub fn get(&mut self, id: &Id) -> Result<Vec<u8>, PlanStoreError> {
        let transaction = self
            .connection
            .transaction()
            .map_err(|_| PlanStoreError::Unavailable)?;
        validate(&transaction, &mut self.validated)?;
        let bytes: Option<Vec<u8>> = transaction
            .query_row(
                "SELECT bytes FROM plans WHERE plan_id=?1",
                [id.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| PlanStoreError::Unavailable)?;
        let Some(bytes) = bytes else {
            return Err(PlanStoreError::NotFound);
        };
        Ok(bytes)
    }
}

fn stored(plan: &PreparedPlan, inserted: bool) -> StoredPlan {
    StoredPlan {
        id: plan.id().clone(),
        kind: plan.kind(),
        digest: plan.digest(),
        inserted,
    }
}

fn store_error(error: ErrorCode) -> PlanStoreError {
    match error {
        ErrorCode::UnauthorizedPeer => PlanStoreError::Unauthorized,
        ErrorCode::InvalidRequest => PlanStoreError::InvalidPlan,
        _ => PlanStoreError::Unavailable,
    }
}

fn initialize(directory: &Path) -> Result<Connection, PlanStoreError> {
    for name in [
        DATABASE,
        "plans.sqlite-wal",
        "plans.sqlite-shm",
        "plans.sqlite-journal",
    ] {
        match fs::symlink_metadata(directory.join(name)) {
            Ok(_) => return Err(PlanStoreError::Unavailable),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(PlanStoreError::Unavailable),
        }
    }
    let path = directory.join(DATABASE);
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|_| PlanStoreError::Unavailable)?;
    let mut connection = Connection::open_with_flags(&path, flags(false))
        .map_err(|_| PlanStoreError::Unavailable)?;
    storage::configure(&connection).map_err(|_| PlanStoreError::Unavailable)?;
    let transaction = connection
        .transaction()
        .map_err(|_| PlanStoreError::Unavailable)?;
    for (_, sql) in SCHEMA {
        transaction
            .execute_batch(sql)
            .map_err(|_| PlanStoreError::Unavailable)?;
    }
    transaction
        .execute("INSERT INTO schema_version VALUES(1,1)", [])
        .map_err(|_| PlanStoreError::Unavailable)?;
    transaction
        .pragma_update(None, "application_id", APPLICATION_ID)
        .map_err(|_| PlanStoreError::Unavailable)?;
    transaction
        .pragma_update(None, "user_version", 1)
        .map_err(|_| PlanStoreError::Unavailable)?;
    transaction
        .commit()
        .map_err(|_| PlanStoreError::Unavailable)?;
    File::open(directory)
        .and_then(|file| file.sync_all())
        .map_err(|_| PlanStoreError::Unavailable)?;
    Ok(connection)
}

fn open(directory: &Path) -> Result<(Connection, Validated), PlanStoreError> {
    check_files(directory)?;
    let path = directory.join(DATABASE);
    let connection =
        Connection::open_with_flags(path, flags(false)).map_err(|_| PlanStoreError::Unavailable)?;
    storage::harden_pre_read(&connection).map_err(|_| PlanStoreError::Unavailable)?;
    connection
        .pragma_update(None, "query_only", true)
        .map_err(|_| PlanStoreError::Unavailable)?;
    let mut validated = Validated::new();
    validate(&connection, &mut validated)?;
    let integrity: String = connection
        .pragma_query_value(None, "quick_check", |row| row.get(0))
        .map_err(|_| PlanStoreError::Unavailable)?;
    if integrity != "ok" {
        return Err(PlanStoreError::Unavailable);
    }
    connection
        .pragma_update(None, "query_only", false)
        .map_err(|_| PlanStoreError::Unavailable)?;
    storage::configure(&connection).map_err(|_| PlanStoreError::Unavailable)?;
    Ok((connection, validated))
}

fn check_files(directory: &Path) -> Result<(), PlanStoreError> {
    let uid = local::operator_uid().map_err(|_| PlanStoreError::Unauthorized)?;
    for name in [
        DATABASE,
        "plans.sqlite-wal",
        "plans.sqlite-shm",
        "plans.sqlite-journal",
    ] {
        match fs::symlink_metadata(directory.join(name)) {
            Ok(metadata)
                if metadata.is_file()
                    && metadata.uid() == uid
                    && metadata.mode() & 0o7777 == 0o600
                    && metadata.nlink() == 1 =>
            {
                if metadata.len() > storage::MAX_DATABASE_BYTES {
                    return Err(PlanStoreError::Unavailable);
                }
            }
            Ok(_) => return Err(PlanStoreError::Unauthorized),
            Err(error) if error.kind() == io::ErrorKind::NotFound && name != DATABASE => {}
            Err(_) => return Err(PlanStoreError::Unavailable),
        }
    }
    Ok(())
}

fn validate(connection: &Connection, validated: &mut Validated) -> Result<(), PlanStoreError> {
    let application: i64 = connection
        .pragma_query_value(None, "application_id", |row| row.get(0))
        .map_err(|_| PlanStoreError::Unavailable)?;
    let version: i64 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(|_| PlanStoreError::Unavailable)?;
    if application != APPLICATION_ID || version != 1 {
        return Err(PlanStoreError::Unavailable);
    }
    let mut statement = connection
        .prepare("SELECT name,sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY name")
        .map_err(|_| PlanStoreError::Unavailable)?;
    let mut schema_rows = statement
        .query([])
        .map_err(|_| PlanStoreError::Unavailable)?;
    let mut matched = 0;
    while let Some(row) = schema_rows
        .next()
        .map_err(|_| PlanStoreError::Unavailable)?
    {
        let Some((want_name, want_sql)) = SCHEMA.get(matched) else {
            return Err(PlanStoreError::Unavailable);
        };
        let actual_name = row
            .get_ref(0)
            .map_err(|_| PlanStoreError::Unavailable)?
            .as_str()
            .map_err(|_| PlanStoreError::Unavailable)?;
        let actual_sql = row
            .get_ref(1)
            .map_err(|_| PlanStoreError::Unavailable)?
            .as_str()
            .map_err(|_| PlanStoreError::Unavailable)?;
        if actual_name != *want_name || actual_sql != *want_sql {
            return Err(PlanStoreError::Unavailable);
        }
        matched += 1;
    }
    if matched != SCHEMA.len() {
        return Err(PlanStoreError::Unavailable);
    }
    let row_version: i64 = connection
        .query_row(
            "SELECT version FROM schema_version WHERE singleton=1",
            [],
            |row| row.get(0),
        )
        .map_err(|_| PlanStoreError::Unavailable)?;
    if row_version != 1 {
        return Err(PlanStoreError::Unavailable);
    }
    let count: i64 = connection
        .query_row("SELECT count(*) FROM plans", [], |row| row.get(0))
        .map_err(|_| PlanStoreError::Unavailable)?;
    if !(0..=MAX_PLANS).contains(&count) {
        return Err(PlanStoreError::Unavailable);
    }
    let mut rows = connection
        .prepare("SELECT plan_id,kind,digest,bytes FROM plans")
        .map_err(|_| PlanStoreError::Unavailable)?;
    // Stream zero-copy SQLite slices so already-validated rows perform zero heap allocations.
    let mut records = rows.query([]).map_err(|_| PlanStoreError::Unavailable)?;
    while let Some(row) = records.next().map_err(|_| PlanStoreError::Unavailable)? {
        let id = row
            .get_ref(0)
            .map_err(|_| PlanStoreError::Unavailable)?
            .as_str()
            .map_err(|_| PlanStoreError::Unavailable)?;
        let kind = row
            .get_ref(1)
            .map_err(|_| PlanStoreError::Unavailable)?
            .as_str()
            .map_err(|_| PlanStoreError::Unavailable)?;
        let digest = row
            .get_ref(2)
            .map_err(|_| PlanStoreError::Unavailable)?
            .as_str()
            .map_err(|_| PlanStoreError::Unavailable)?;
        let bytes = row
            .get_ref(3)
            .map_err(|_| PlanStoreError::Unavailable)?
            .as_blob()
            .map_err(|_| PlanStoreError::Unavailable)?;
        if bytes.len() > MAX_REQUEST_BYTES {
            return Err(PlanStoreError::Unavailable);
        }
        let fingerprint = row_fingerprint(kind, digest, bytes);
        if validated.get(id) == Some(&fingerprint) {
            continue;
        }
        let prepared = PreparedPlan::decode(bytes).map_err(|_| PlanStoreError::Unavailable)?;
        if prepared.id().as_str() != id
            || prepared.kind().as_str() != kind
            || prepared.digest().as_str() != digest
            || prepared.as_bytes() != bytes
        {
            return Err(PlanStoreError::Unavailable);
        }
        validated.insert(id.to_owned(), fingerprint);
    }
    Ok(())
}

/// The SHA-256 of one row's checked columns, with separators so no two
/// different rows share a preimage.
fn row_fingerprint(kind: &str, digest: &str, bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in [kind.as_bytes(), digest.as_bytes()] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    hasher.update(bytes);
    hasher.finalize().into()
}

fn flags(read_only: bool) -> OpenFlags {
    (if read_only {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    } else {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    }) | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW
}

#[cfg(test)]
mod tests {
    use super::flags;
    use rusqlite::Connection;
    use std::{fs, os::unix::fs::symlink};

    /// W706 (fault injection, W690 misses): both open modes refuse a
    /// symlinked database and never create a missing one, and the probe's
    /// read-only mode refuses a write.
    #[test]
    fn the_open_flags_refuse_links_and_creation_and_keep_the_probe_read_only() {
        let dir = std::env::temp_dir().join(format!("ri-plan-flags-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let real = dir.join("real.sqlite");
        Connection::open(&real)
            .unwrap()
            .execute_batch("CREATE TABLE t(x)")
            .unwrap();
        symlink(&real, dir.join("link.sqlite")).unwrap();
        for read_only in [true, false] {
            assert!(
                Connection::open_with_flags(dir.join("link.sqlite"), flags(read_only)).is_err()
            );
            assert!(
                Connection::open_with_flags(dir.join("absent.sqlite"), flags(read_only)).is_err()
            );
        }
        let probe = Connection::open_with_flags(&real, flags(true)).unwrap();
        assert!(probe.execute_batch("INSERT INTO t VALUES(1)").is_err());
        let writer = Connection::open_with_flags(&real, flags(false)).unwrap();
        writer.execute_batch("INSERT INTO t VALUES(1)").unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_schema_version_row_is_refused_on_open() {
        use std::os::unix::fs::DirBuilderExt;
        let dir = std::env::temp_dir().join(format!("ri-plan-sv-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let store = super::PlanStore::initialize(&dir).unwrap();
        drop(store);
        let raw = Connection::open(dir.join(super::DATABASE)).unwrap();
        raw.execute("DELETE FROM schema_version", []).unwrap();
        drop(raw);
        assert_eq!(
            super::PlanStore::open(&dir).err(),
            Some(super::PlanStoreError::Unavailable)
        );
        fs::remove_dir_all(&dir).unwrap();
    }
}
