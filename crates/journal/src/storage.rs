use crate::{Intent, JournalError, Operation, RecordedState};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, params};
use rustiron_contracts::{Id, Timestamp, approval::Sha256Digest, local};
use std::{
    fs::{self, File, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    sync::LazyLock,
    time::Duration,
};

mod schema;

// Items moved into the phase modules keep their old paths.
#[cfg(test)]
use schema::schema_sql;
use schema::{
    SCHEMA, rebuild_apps_v45, rebuild_credential_rotations_v45, rebuild_deletions, rebuild_imports,
    rebuild_provisions, rebuild_update_components, schema_at,
};

pub(crate) const MAX_OPERATIONS: i64 = 1000;
const MAX_DATABASE_BYTES: u64 = 16 * 1024 * 1024;
const DATABASE: &str = "fixture-journal.sqlite";
const APPLICATION_ID: i64 = 0x52494a52;
/// v2 adds the effect-attempt mark and one bounded compensation attempt;
/// v3 adds multi-step site provisions; v4 adds site ejections (an OLS
/// operation that hands one provisioned site's vhost over); v5 adds backup
/// captures; v6 adds restore probes; v7 adds admitted capture methods;
/// v8 adds the retention count copied onto a new capture;
/// v9 adds the restic summary file count and byte count for a succeeded capture;
/// v10 adds the capture artifact manifest digest and counts;
/// v11 adds the D-021 capture consistency label (W252);
/// v12 adds the D-021 option A freeze record (W257);
/// v13 binds capture and probe records to the enrolled backup policy (W300);
/// v14 keeps the tagged snapshot of an operator-settled `failed` capture as
/// unclaimed evidence (W366);
/// v15 binds a `config_activate` v2 operation to its page-cache opt-in site
/// (W368);
/// v16 binds a `config_activate` v3 operation to its page-cache opt-out site
/// (W370);
/// v17 adds re-adoption (W372, D-030): the `readoptions` record, the
/// `adopted` provision state (a rebuild of `provisions`, because SQLite
/// cannot change a `CHECK`), the adopted site's allocations, the one
/// generation adoption and the signed allocation floors;
/// v18 adds the capture refusal code and the per-version retention evidence
/// that the product lock reader read back (W391, D-041);
/// v19 adds the recipe of a page-cache change that does not use the W368
/// recipe (W395, D-044: the cache-on recipe);
/// v20 adds the exact canonical plan and grant bytes of each admission, with
/// the verified signer facts (W396, D-045);
/// v21 adds site imports (W442, D-053): the signed dry-run facts of an
/// import provision and its import steps;
/// v22 adds import scrubs (D-057): the removal of an ended import's
/// leftover secrets, after a failed import step or by a signed scrub;
/// v23 adds site certificates (W462, D-059);
/// v24 adds their standing renewal grants and renewals (W464, D-060);
/// v25 adds the source hostname of an import that serves the site under
/// another hostname (D-070);
/// v26 lets an import have no database dump (D-074: a static site), a
/// rebuild of `imports`, because SQLite cannot change a `CHECK`;
/// v27 records one static import alias and its reservation (D-075).
/// v28 records the second exact DNS name in a signed certificate intent (D-077);
/// v29 adds staging clones (W498, D-078): the signed source facts of a clone
/// provision and its clone steps;
/// v30 records the scrub after a failed clone step (W501, D-078);
/// v31 records the signed retirement of a quarantined site (W508, D-080);
/// v32 records signed plugin and theme updates (W514, D-084);
/// v33 records the signed deletion of a live site and its provision state
/// `deleted` (W521, D-085), a rebuild of `provisions`;
/// v34 admits the update component kind `core` (W526, D-086), a rebuild of
/// `update_components`;
/// v35 records signed changes of a site's quota (W534, D-088);
/// v36 records signed scrubs of a quarantined clone (W538, D-078);
/// v37 records signed restores of a live site (W542, D-089);
/// v38 records signed DNS zone imports (W552, D-091);
/// v39 records signed DNS record changes (W554, D-091);
/// v40 records the routes of proxy site provisions (W572, D-095);
/// v41 admits a deletion without a capture, for a proxy site (W576,
/// D-095), a rebuild of `deletions`;
/// v42 records the hostname of a single-name static ejection (W587, D-097);
/// v43 records P27 modern app provisions, releases, steps, and lifecycles (W597, D-099);
/// v44 records P13 signed site credential rotations (W608, D-100);
/// v45 records D-102 full-stack app topologies, Caddy generations, and app DB targets (W656);
/// v46 records when each signed admission was admitted (W836, v0.4 item 96).
const SCHEMA_VERSION: i64 = 46;
/// The first version whose `apps`/`app_releases`/`credential_rotations` admit
/// `static_v1` and app DB rotation targets and append `app_fullstack_specs` / `caddy_generations`.
const FULLSTACK_APPS_VERSION: i64 = 45;
/// The first version that has `apps` and `app_releases` (D-099).
const APPS_VERSION: i64 = 43;
/// The first version that has `credential_rotations` (D-100).
const CREDENTIAL_ROTATE_VERSION: i64 = 44;
/// `apps` as versions 43 and 44 created it; validated before migration.
const LEGACY_APPS: &str = "CREATE TABLE apps (operation_id TEXT PRIMARY KEY REFERENCES provisions(operation_id), runtime TEXT NOT NULL CHECK(runtime IN ('node_22_v1','bun_1_v1')), port INTEGER NOT NULL CHECK(port BETWEEN 1024 AND 65535 AND port<>3306), entrypoint TEXT NOT NULL CHECK(length(entrypoint) BETWEEN 1 AND 128), worker_entrypoint TEXT CHECK(worker_entrypoint IS NULL OR length(worker_entrypoint) BETWEEN 1 AND 128), health_path TEXT NOT NULL CHECK(length(health_path) BETWEEN 1 AND 128 AND health_path GLOB '/*'), env_keys TEXT NOT NULL CHECK(length(env_keys)<=4200 AND env_keys NOT GLOB '*[^A-Z0-9_,]*'), memory_max_mib INTEGER NOT NULL CHECK(memory_max_mib BETWEEN 64 AND 8192), tasks_max INTEGER NOT NULL CHECK(tasks_max BETWEEN 16 AND 1024), quota_mib INTEGER NOT NULL CHECK(quota_mib BETWEEN 128 AND 65536)) STRICT";
/// `app_releases` as versions 43 and 44 created it; validated before migration.
const LEGACY_APP_RELEASES: &str = "CREATE TABLE app_releases (operation_id TEXT PRIMARY KEY, site_id TEXT NOT NULL REFERENCES provisions(site_id), release_id TEXT NOT NULL CHECK(length(release_id) BETWEEN 1 AND 64), runtime TEXT NOT NULL CHECK(runtime IN ('node_22_v1','bun_1_v1')), artifact_sha256 TEXT NOT NULL CHECK(length(artifact_sha256)=64 AND artifact_sha256 NOT GLOB '*[^0-9a-f]*'), manifest_sha256 TEXT NOT NULL CHECK(length(manifest_sha256)=64 AND manifest_sha256 NOT GLOB '*[^0-9a-f]*'), file_count INTEGER NOT NULL CHECK(file_count BETWEEN 1 AND 50000), total_bytes INTEGER NOT NULL CHECK(total_bytes BETWEEN 1 AND 536870912), migration_entrypoint TEXT CHECK(migration_entrypoint IS NULL OR length(migration_entrypoint) BETWEEN 1 AND 128), capture_operation_id TEXT REFERENCES captures(operation_id), health_path TEXT NOT NULL CHECK(length(health_path) BETWEEN 1 AND 128 AND health_path GLOB '/*'), idempotency_key TEXT NOT NULL UNIQUE, grant_id TEXT NOT NULL UNIQUE, nonce TEXT NOT NULL UNIQUE, plan_digest TEXT NOT NULL CHECK(length(plan_digest)=64 AND plan_digest NOT GLOB '*[^0-9a-f]*'), grant_digest TEXT NOT NULL CHECK(length(grant_digest)=64 AND grant_digest NOT GLOB '*[^0-9a-f]*'), expires_at INTEGER NOT NULL CHECK(expires_at>=0), state TEXT NOT NULL CHECK(state IN ('intent','done','rolled_back')), UNIQUE(site_id, release_id)) STRICT";
/// `credential_rotations` as version 44 created it; validated before migration.
const LEGACY_CREDENTIAL_ROTATIONS: &str = "CREATE TABLE credential_rotations (operation_id TEXT PRIMARY KEY, site_id TEXT NOT NULL REFERENCES provisions(site_id), hostname TEXT NOT NULL CHECK(length(hostname) BETWEEN 1 AND 253 AND hostname NOT GLOB '*[^a-z0-9.-]*'), target TEXT NOT NULL CHECK(target='mariadb_user_password'), idempotency_key TEXT NOT NULL UNIQUE, grant_id TEXT NOT NULL UNIQUE, nonce TEXT NOT NULL UNIQUE, plan_digest TEXT NOT NULL CHECK(length(plan_digest)=64 AND plan_digest NOT GLOB '*[^0-9a-f]*'), grant_digest TEXT NOT NULL CHECK(length(grant_digest)=64 AND grant_digest NOT GLOB '*[^0-9a-f]*'), expires_at INTEGER NOT NULL CHECK(expires_at>=0), state TEXT NOT NULL CHECK(state IN ('intent','done','failed_compensated','needs_attention','failed'))) STRICT";
/// The first version whose `deletions` admits no capture (W576).
const NULLABLE_DELETE_CAPTURE_VERSION: i64 = 41;
/// `deletions` as versions 33 to 40 created it; validated before migration.
const LEGACY_DELETIONS: &str = "CREATE TABLE deletions (operation_id TEXT PRIMARY KEY, provision_operation_id TEXT NOT NULL REFERENCES provisions(operation_id), capture_operation_id TEXT NOT NULL REFERENCES captures(operation_id), idempotency_key TEXT NOT NULL UNIQUE, grant_id TEXT NOT NULL UNIQUE, nonce TEXT NOT NULL UNIQUE, plan_digest TEXT NOT NULL CHECK(length(plan_digest)=64 AND plan_digest NOT GLOB '*[^0-9a-f]*'), grant_digest TEXT NOT NULL CHECK(length(grant_digest)=64 AND grant_digest NOT GLOB '*[^0-9a-f]*'), expires_at INTEGER NOT NULL CHECK(expires_at>=0), state TEXT NOT NULL CHECK(state IN ('intent','done','failed'))) STRICT";
/// The first version whose `provisions` table admits the `adopted` state.
const ADOPTED_STATE_VERSION: i64 = 17;
/// The first version whose `provisions` table admits the `deleted` state (D-085).
const DELETED_STATE_VERSION: i64 = 33;
/// The first version that has `update_components` (D-084).
const UPDATES_VERSION: i64 = 32;
/// The first version whose `update_components` admits the kind `core` (D-086).
const CORE_UPDATE_VERSION: i64 = 34;
/// `update_components` as versions 32 and 33 created it; validated before
/// migration.
const LEGACY_UPDATE_COMPONENTS: &str = "CREATE TABLE update_components (operation_id TEXT NOT NULL REFERENCES updates(operation_id), position INTEGER NOT NULL CHECK(position BETWEEN 0 AND 7), kind TEXT NOT NULL CHECK(kind IN ('plugin','theme')), slug TEXT NOT NULL CHECK(length(slug) BETWEEN 1 AND 64 AND slug NOT GLOB '*[^a-z0-9_-]*' AND slug NOT GLOB '[-_]*'), from_version TEXT NOT NULL CHECK(length(from_version) BETWEEN 1 AND 32 AND from_version NOT GLOB '*[^0-9A-Za-z.-]*' AND from_version GLOB '[0-9]*'), to_version TEXT NOT NULL CHECK(length(to_version) BETWEEN 1 AND 32 AND to_version NOT GLOB '*[^0-9A-Za-z.-]*' AND to_version GLOB '[0-9]*' AND to_version<>from_version), PRIMARY KEY(operation_id, position), UNIQUE(operation_id, kind, slug)) STRICT";
/// `provisions` as versions 17 to 32 created it; validated before migration.
const ADOPTED_PROVISIONS: &str = "CREATE TABLE provisions (operation_id TEXT PRIMARY KEY, idempotency_key TEXT NOT NULL UNIQUE, grant_id TEXT NOT NULL UNIQUE, nonce TEXT NOT NULL UNIQUE, plan_digest TEXT NOT NULL, grant_digest TEXT NOT NULL, host_id TEXT NOT NULL, host_epoch TEXT NOT NULL, site_id TEXT NOT NULL UNIQUE, hostname TEXT NOT NULL UNIQUE, expires_at INTEGER NOT NULL CHECK(expires_at>=0), state TEXT NOT NULL CHECK(state IN ('running','succeeded','quarantined','adopted'))) STRICT";
/// `provisions` as versions 3 to 16 created it; validated before migration.
const LEGACY_PROVISIONS: &str = "CREATE TABLE provisions (operation_id TEXT PRIMARY KEY, idempotency_key TEXT NOT NULL UNIQUE, grant_id TEXT NOT NULL UNIQUE, nonce TEXT NOT NULL UNIQUE, plan_digest TEXT NOT NULL, grant_digest TEXT NOT NULL, host_id TEXT NOT NULL, host_epoch TEXT NOT NULL, site_id TEXT NOT NULL UNIQUE, hostname TEXT NOT NULL UNIQUE, expires_at INTEGER NOT NULL CHECK(expires_at>=0), state TEXT NOT NULL CHECK(state IN ('running','succeeded','quarantined'))) STRICT";
/// The first version that has `imports` (D-053).
const IMPORTS_VERSION: i64 = 21;
/// The first version whose `imports` table admits a dump size of 0 (D-074).
const STATIC_IMPORT_VERSION: i64 = 26;
/// `imports` as versions 21 to 25 created it; validated before migration.
const LEGACY_IMPORTS: &str = "CREATE TABLE imports (operation_id TEXT PRIMARY KEY REFERENCES provisions(operation_id), archive_sha256 TEXT NOT NULL CHECK(length(archive_sha256)=64 AND archive_sha256 NOT GLOB '*[^0-9a-f]*'), manifest_sha256 TEXT NOT NULL CHECK(length(manifest_sha256)=64 AND manifest_sha256 NOT GLOB '*[^0-9a-f]*'), file_entries INTEGER NOT NULL CHECK(file_entries BETWEEN 1 AND 200000), file_bytes INTEGER NOT NULL CHECK(file_bytes>=0), dump_bytes INTEGER NOT NULL CHECK(dump_bytes BETWEEN 1 AND 2147483648), target_php TEXT NOT NULL CHECK(length(target_php) BETWEEN 3 AND 4 AND target_php GLOB '[5-9].[0-9]*' AND substr(target_php,3) NOT GLOB '*[^0-9]*')) STRICT";
/// Supported in-place migration sources and how many `SCHEMA` entries each
/// has; later entries are only ever appended.
const MIGRATION_SOURCES: [(i64, usize); 43] = [
    (3, 6),
    (4, 7),
    (5, 9),
    (6, 11),
    (7, 12),
    (8, 13),
    (9, 14),
    (10, 15),
    (11, 16),
    (12, 17),
    (13, 19),
    (14, 20),
    (15, 21),
    (16, 22),
    (17, 28),
    (18, 31),
    (19, 32),
    (20, 34),
    (21, 36),
    (22, 38),
    (23, 40),
    (24, 43),
    (25, 44),
    (26, 44),
    (27, 46),
    (28, 47),
    (29, 49),
    (30, 50),
    (31, 52),
    (32, 57),
    (33, 59),
    (34, 59),
    (35, 61),
    (36, 63),
    (37, 68),
    (38, 70),
    (39, 73),
    (40, 74),
    (41, 74),
    (42, 75),
    (43, 81),
    (44, 83),
    (45, 86),
];

pub(crate) fn unavailable<T>(_: T) -> JournalError {
    JournalError::Unavailable
}

static NATIVE_SQLITE_OK: LazyLock<bool> = LazyLock::new(|| {
    let Ok(c) = Connection::open_in_memory() else {
        return false;
    };
    let Ok(source) = c.query_row("SELECT sqlite_source_id()", [], |r| r.get::<_, String>(0)) else {
        return false;
    };
    rusqlite::version() == "3.54.1"
        && source
            == "2026-10-16 14:45:20 555e07ef33f69a0957d24d8e555b702464a131d6f1607f4c3c1e4551e8e6ca76"
});

static SORTED_SCHEMA: LazyLock<Vec<(&'static str, &'static str)>> = LazyLock::new(|| {
    let mut expected = SCHEMA.to_vec();
    expected.sort_unstable_by_key(|(name, _)| *name);
    expected
});

fn native() -> Result<(), JournalError> {
    if *NATIVE_SQLITE_OK {
        Ok(())
    } else {
        Err(JournalError::Unavailable)
    }
}

fn check_parent(directory: &Path, uid: u32) -> Result<(), JournalError> {
    native()?;
    local::check_parent(&directory.join(DATABASE), uid).map_err(|_| JournalError::AccessDenied)
}

fn check_metadata(metadata: &fs::Metadata, uid: u32) -> Result<(), JournalError> {
    if !metadata.is_file()
        || metadata.uid() != uid
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(JournalError::AccessDenied);
    }
    if metadata.len() > MAX_DATABASE_BYTES {
        return Err(JournalError::Unavailable);
    }
    Ok(())
}

fn check_file(path: &Path, uid: u32) -> Result<(), JournalError> {
    let metadata = fs::symlink_metadata(path).map_err(unavailable)?;
    check_metadata(&metadata, uid)
}

fn lease(directory: &Path, create: bool, uid: u32) -> Result<File, JournalError> {
    let path = directory.join("writer.lock");
    if !create {
        check_file(&path, uid)?;
    }
    let file = OpenOptions::new()
        .read(true)
        // The descriptor only holds the flock after creation.
        .write(create)
        .create_new(create)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(&path)
        .map_err(|_| JournalError::AccessDenied)?;
    let metadata = file.metadata().map_err(unavailable)?;
    check_metadata(&metadata, uid)?;
    rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| JournalError::AccessDenied)?;
    Ok(file)
}

pub(crate) fn initialize_files(directory: &Path, uid: u32) -> Result<File, JournalError> {
    check_parent(directory, uid)?;
    if fs::read_dir(directory)
        .map_err(unavailable)?
        .next()
        .is_some()
    {
        return Err(JournalError::Conflict);
    }
    let lease = lease(directory, true, uid)?;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(directory.join(DATABASE))
        .map_err(unavailable)?;
    Ok(lease)
}

fn check_sidecars(directory: &Path, uid: u32) -> Result<(), JournalError> {
    for name in [
        "fixture-journal.sqlite-journal",
        "fixture-journal.sqlite-wal",
        "fixture-journal.sqlite-shm",
    ] {
        match fs::symlink_metadata(directory.join(name)) {
            Ok(metadata) => check_metadata(&metadata, uid)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(unavailable(error)),
        }
    }
    Ok(())
}

pub(crate) fn open_files(directory: &Path, uid: u32) -> Result<File, JournalError> {
    check_parent(directory, uid)?;
    // Take the exclusive lease before inspecting sidecars so a concurrent writer
    // unlinking `-journal` cannot turn contention into a false `Unavailable`.
    let lock = lease(directory, false, uid)?;
    check_file(&directory.join(DATABASE), uid)?;
    check_sidecars(directory, uid)?;
    Ok(lock)
}

/// Applies safe pre-read PRAGMAs before any query touches schema or pages.
fn harden_pre_read(c: &Connection) -> Result<(), JournalError> {
    c.busy_timeout(Duration::from_millis(250))
        .map_err(unavailable)?;
    for (name, value) in [
        ("trusted_schema", "OFF"),
        ("cell_size_check", "ON"),
        ("temp_store", "MEMORY"),
    ] {
        c.pragma_update(None, name, value).map_err(unavailable)?;
    }
    let trusted: i64 = c
        .pragma_query_value(None, "trusted_schema", |row| row.get(0))
        .map_err(unavailable)?;
    if trusted != 0 {
        return Err(JournalError::Unavailable);
    }
    Ok(())
}

/// Refuses a database whose SQLite header marks WAL format (bytes 18..20 == 2)
/// so an RW open never touches a `-shm` sidecar on a tampered file.
fn refuse_wal_header(path: &Path) -> Result<(), JournalError> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)
        .map_err(unavailable)?;
    let mut header = [0_u8; 20];
    let mut filled = 0;
    while filled < header.len() {
        match file.read(&mut header[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(unavailable(error)),
        }
    }
    if filled == header.len() && (header[18] == 2 || header[19] == 2) {
        return Err(JournalError::Unavailable);
    }
    Ok(())
}

fn open_read_only_raw(directory: &Path, uid: u32) -> Result<Connection, JournalError> {
    check_parent(directory, uid)?;
    check_file(&directory.join(DATABASE), uid)?;
    check_sidecars(directory, uid)?;
    let c =
        Connection::open_with_flags(directory.join(DATABASE), flags(true)).map_err(unavailable)?;
    harden_pre_read(&c)?;
    c.pragma_update(None, "query_only", "ON")
        .map_err(unavailable)?;
    let query_only: i64 = c
        .pragma_query_value(None, "query_only", |row| row.get(0))
        .map_err(unavailable)?;
    if query_only != 1 {
        return Err(JournalError::Unavailable);
    }
    Ok(c)
}

/// Read-only open for display: the same ownership, schema and integrity checks
/// as the writer, but no lease and a query-only connection.
pub(crate) fn open_read_only(
    directory: &Path,
    uid: u32,
    host: &Id,
    epoch: &Id,
) -> Result<Connection, JournalError> {
    let mut c = open_read_only_raw(directory, uid)?;
    let tx = c.transaction().map_err(unavailable)?;
    validate(&tx, host, epoch)?;
    tx.commit().map_err(unavailable)?;
    Ok(c)
}

/// Opens the journal read-only and runs `validate` plus `read` inside one
/// consistent read-only transaction so concurrent writes cannot tear snapshots.
pub(crate) fn with_read_only<T>(
    directory: &Path,
    uid: u32,
    host: &Id,
    epoch: &Id,
    read: impl FnOnce(&Connection) -> Result<T, JournalError>,
) -> Result<T, JournalError> {
    let mut c = open_read_only_raw(directory, uid)?;
    let tx = c.transaction().map_err(unavailable)?;
    validate(&tx, host, epoch)?;
    let out = read(&tx)?;
    tx.commit().map_err(unavailable)?;
    Ok(out)
}

fn flags(read_only: bool) -> OpenFlags {
    (if read_only {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    } else {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    }) | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW
}

fn configure(c: &Connection) -> Result<(), JournalError> {
    harden_pre_read(c)?;
    for (name, value) in [
        ("journal_mode", "DELETE"),
        ("synchronous", "EXTRA"),
        ("foreign_keys", "ON"),
        ("secure_delete", "ON"),
        ("page_size", "4096"),
        ("max_page_count", "4096"),
    ] {
        c.pragma_update(None, name, value).map_err(unavailable)?;
    }
    let mode: String = c
        .pragma_query_value(None, "journal_mode", |row| row.get(0))
        .map_err(unavailable)?;
    let read = |name| {
        c.pragma_query_value::<i64, _>(None, name, |row| row.get(0))
            .map_err(unavailable)
    };
    if mode != "delete"
        || read("synchronous")? != 3
        || read("foreign_keys")? != 1
        || read("trusted_schema")? != 0
        || read("page_size")? != 4096
        || read("max_page_count")? > 4096
    {
        return Err(JournalError::Unavailable);
    }
    Ok(())
}

pub(crate) fn initialize(
    directory: &Path,
    host: &Id,
    epoch: &Id,
) -> Result<Connection, JournalError> {
    let mut c =
        Connection::open_with_flags(directory.join(DATABASE), flags(false)).map_err(unavailable)?;
    configure(&c)?;
    let transaction = c.transaction().map_err(unavailable)?;
    for (_, sql) in SCHEMA {
        transaction.execute_batch(sql).map_err(unavailable)?;
    }
    transaction
        .execute(
            "INSERT INTO metadata VALUES(1,1,?1,?2,0)",
            params![host.as_str(), epoch.as_str()],
        )
        .map_err(unavailable)?;
    transaction
        .pragma_update(None, "application_id", APPLICATION_ID)
        .map_err(unavailable)?;
    transaction
        .pragma_update(None, "user_version", SCHEMA_VERSION)
        .map_err(unavailable)?;
    transaction.commit().map_err(unavailable)?;
    File::open(directory)
        .and_then(|file| file.sync_all())
        .map_err(unavailable)?;
    Ok(c)
}

pub(crate) fn open(directory: &Path, host: &Id, epoch: &Id) -> Result<Connection, JournalError> {
    let path = directory.join(DATABASE);
    refuse_wal_header(&path)?;
    // A hot rollback journal (writer killed mid-transaction, W214) can only
    // be rolled back by a read-write connection; `open_files` already held
    // it to the database's owner/mode/link checks. When no hot journal exists,
    // keep `query_only = ON` until validation passes so corrupt or newer-schema
    // databases are never modified, without validating the entire DB twice.
    let hot_journal = directory.join(format!("{DATABASE}-journal")).exists();
    let mut c = Connection::open_with_flags(path, flags(false)).map_err(unavailable)?;
    harden_pre_read(&c)?;
    if !hot_journal {
        c.pragma_update(None, "query_only", "ON")
            .map_err(unavailable)?;
    }
    let tx = c.transaction().map_err(unavailable)?;
    validate(&tx, host, epoch)?;
    tx.commit().map_err(unavailable)?;
    if !hot_journal {
        c.pragma_update(None, "query_only", "OFF")
            .map_err(unavailable)?;
    }
    configure(&c)?;
    Ok(c)
}

/// One-way in-place migration from a supported older schema. The source shape
/// and identity are checked first; appended tables and the version change are
/// validated inside the transaction before commit. A refused result does not
/// commit the migration.
pub(crate) fn migrate(directory: &Path, host: &Id, epoch: &Id) -> Result<Connection, JournalError> {
    let path = directory.join(DATABASE);
    refuse_wal_header(&path)?;
    let mut c = Connection::open_with_flags(&path, flags(false)).map_err(unavailable)?;
    harden_pre_read(&c)?;
    let version: i64 = c
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(unavailable)?;
    let (_, existing) = MIGRATION_SOURCES
        .iter()
        .copied()
        .find(|(source, _)| *source == version)
        .ok_or(JournalError::Unavailable)?;
    validate_version(&c, host, epoch, version, &schema_at(version, existing))?;
    configure(&c)?;
    // D-085: every earlier journal gets the v33 provision state check.
    let rebuild = version < DELETED_STATE_VERSION;
    // D-074: a journal that has `imports` gets its v26 dump check.
    let rebuild_import_table = (IMPORTS_VERSION..STATIC_IMPORT_VERSION).contains(&version);
    // D-086: a journal that has `update_components` gets its v34 kind check.
    let rebuild_components = (UPDATES_VERSION..CORE_UPDATE_VERSION).contains(&version);
    // W576: a journal that has `deletions` gets its v41 nullable capture.
    let rebuild_deletion_table =
        (DELETED_STATE_VERSION..NULLABLE_DELETE_CAPTURE_VERSION).contains(&version);
    // W656 (D-102): v43/v44 journals rebuild apps/app_releases (and v44 rebuilds credential_rotations).
    let rebuild_apps_tables = (APPS_VERSION..FULLSTACK_APPS_VERSION).contains(&version);
    let rebuild_cred_table = (CREDENTIAL_ROTATE_VERSION..FULLSTACK_APPS_VERSION).contains(&version);
    let rebuilds = rebuild
        || rebuild_import_table
        || rebuild_components
        || rebuild_deletion_table
        || rebuild_apps_tables
        || rebuild_cred_table;
    if rebuilds {
        // A table rebuild needs foreign keys off; SQLite ignores this
        // pragma inside a transaction, so it is set before.
        c.pragma_update(None, "foreign_keys", "OFF")
            .map_err(unavailable)?;
    }
    let transaction = c.transaction().map_err(unavailable)?;
    for (_, sql) in &SCHEMA[existing..] {
        transaction.execute_batch(sql).map_err(unavailable)?;
    }
    if rebuild {
        rebuild_provisions(&transaction)?;
    }
    if rebuild_import_table {
        rebuild_imports(&transaction)?;
    }
    if rebuild_components {
        rebuild_update_components(&transaction)?;
    }
    if rebuild_deletion_table {
        rebuild_deletions(&transaction)?;
    }
    if rebuild_apps_tables {
        rebuild_apps_v45(&transaction)?;
    }
    if rebuild_cred_table {
        rebuild_credential_rotations_v45(&transaction)?;
    }
    transaction
        .pragma_update(None, "user_version", SCHEMA_VERSION)
        .map_err(unavailable)?;
    #[cfg(test)]
    migration_test_checkpoint("before_commit");
    validate(&transaction, host, epoch)?;
    transaction.commit().map_err(unavailable)?;
    #[cfg(test)]
    migration_test_checkpoint("after_commit");
    if rebuilds {
        configure(&c)?;
    }
    Ok(c)
}

#[cfg(test)]
fn migration_test_checkpoint(phase: &str) {
    if std::env::var("RUSTIRON_TEST_MIGRATION_CHECKPOINT").as_deref() == Ok(phase) {
        let marker = std::env::var_os("RUSTIRON_TEST_MIGRATION_MARKER").expect("marker path");
        fs::write(marker, phase).expect("write migration checkpoint");
        loop {
            std::thread::park();
        }
    }
}

fn validate(c: &Connection, host: &Id, epoch: &Id) -> Result<(), JournalError> {
    validate_version(c, host, epoch, SCHEMA_VERSION, &SCHEMA)?;
    crate::import::validate_aliases(c)?;
    crate::site_clone::validate(c)?;
    crate::retire::validate(c)?;
    crate::site_update::validate(c)?;
    crate::delete::validate(c)?;
    crate::quota_change::validate(c)?;
    crate::site_restore::validate(c)?;
    crate::dns::validate(c)?;
    crate::proxy::validate(c)?;
    crate::app::validate(c)?;
    crate::credential_rotate::validate(c)?;
    crate::readopt::validate(c, host, epoch)?;
    crate::provision::validate_ejections(c)?;
    crate::provision::validate_page_cache(c)?;
    crate::capture::validate(c, host, epoch)?;
    crate::probe::validate(c, host, epoch)?;
    crate::signed::validate(c)
}

fn validate_version(
    c: &Connection,
    host: &Id,
    epoch: &Id,
    version: i64,
    schema: &[(&str, &str)],
) -> Result<(), JournalError> {
    let get = |name| {
        c.pragma_query_value::<i64, _>(None, name, |row| row.get(0))
            .map_err(unavailable)
    };
    if get("application_id")? != APPLICATION_ID || get("user_version")? != version {
        return Err(JournalError::Unavailable);
    }
    let owned_sorted: Vec<(&str, &str)>;
    let expected: &[(&str, &str)] = if version == SCHEMA_VERSION && schema.len() == SCHEMA.len() {
        &SORTED_SCHEMA
    } else {
        let mut sorted = schema.to_vec();
        sorted.sort_unstable_by_key(|(name, _)| *name);
        owned_sorted = sorted;
        &owned_sorted
    };
    let mut master = c
        .prepare(
            "SELECT name, sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .map_err(unavailable)?;
    let mut rows = master.query([]).map_err(unavailable)?;
    let mut matched = 0;
    while let Some(row) = rows.next().map_err(unavailable)? {
        let Some((want_name, want_sql)) = expected.get(matched) else {
            return Err(JournalError::Unavailable);
        };
        let actual_name = row
            .get_ref(0)
            .map_err(unavailable)?
            .as_str()
            .map_err(unavailable)?;
        let actual_sql = row
            .get_ref(1)
            .map_err(unavailable)?
            .as_str()
            .map_err(unavailable)?;
        if actual_name != *want_name || actual_sql != *want_sql {
            return Err(JournalError::Unavailable);
        }
        matched += 1;
    }
    if matched != expected.len() {
        return Err(JournalError::Unavailable);
    }
    let check: String = c
        .query_row("PRAGMA quick_check", [], |row| row.get(0))
        .map_err(unavailable)?;
    if check != "ok" {
        return Err(JournalError::Unavailable);
    }
    let (actual_host, actual_epoch, last_time, version): (String, String, i64, i64) = c
        .query_row(
            "SELECT host_id,host_epoch,last_time,version FROM metadata WHERE singleton=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .map_err(unavailable)?;
    if actual_host != host.as_str() || actual_epoch != epoch.as_str() {
        return Err(JournalError::Conflict);
    }
    if version != 1
        || u64::try_from(last_time)
            .ok()
            .and_then(|time| Timestamp::try_from(time).ok())
            .is_none()
    {
        return Err(JournalError::Unavailable);
    }
    let mut query = c
        .prepare("SELECT * FROM operations LIMIT ?1")
        .map_err(unavailable)?;
    let rows = query
        .query_map([MAX_OPERATIONS + 1], decode)
        .map_err(unavailable)?;
    let mut count = 0;
    let mut unresolved = 0;
    for row in rows {
        let row = row.map_err(unavailable)?;
        count += 1;
        if row.intent.host_id != *host
            || row.intent.host_epoch != *epoch
            || row.intent.predecessor_generation == row.intent.target_generation
            || (row.compensation_attempted && !row.effect_attempted)
            || (matches!(
                row.state,
                RecordedState::Compensating | RecordedState::FailedCompensated
            ) && !row.compensation_attempted)
        {
            return Err(JournalError::Unavailable);
        }
        if row.state.is_unresolved() {
            unresolved += 1;
        }
    }
    if count > MAX_OPERATIONS || unresolved > 1 {
        return Err(JournalError::Unavailable);
    }
    crate::provision::validate(c, host, epoch)
}

pub(crate) fn state_text(state: RecordedState) -> &'static str {
    match state {
        RecordedState::Intent => "intent",
        RecordedState::Succeeded => "succeeded",
        RecordedState::Untouched => "untouched",
        RecordedState::NeedsAttention => "needs_attention",
        RecordedState::Compensating => "compensating",
        RecordedState::FailedCompensated => "failed_compensated",
    }
}

fn decode(row: &Row<'_>) -> rusqlite::Result<Operation> {
    let id = |i| Id::try_from(row.get::<_, String>(i)?).map_err(|_| rusqlite::Error::InvalidQuery);
    let digest = |i| {
        Sha256Digest::try_from(row.get::<_, String>(i)?).map_err(|_| rusqlite::Error::InvalidQuery)
    };
    let time = |i| {
        u64::try_from(row.get::<_, i64>(i)?)
            .ok()
            .and_then(|time| Timestamp::try_from(time).ok())
            .ok_or(rusqlite::Error::InvalidQuery)
    };
    let flag = |i| match row.get::<_, i64>(i)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(rusqlite::Error::InvalidQuery),
    };
    let state = match row.get_ref(15)?.as_str()? {
        "intent" => RecordedState::Intent,
        "succeeded" => RecordedState::Succeeded,
        "untouched" => RecordedState::Untouched,
        "needs_attention" => RecordedState::NeedsAttention,
        "compensating" => RecordedState::Compensating,
        "failed_compensated" => RecordedState::FailedCompensated,
        _ => return Err(rusqlite::Error::InvalidQuery),
    };
    Ok(Operation {
        intent: Intent {
            operation_id: id(0)?,
            idempotency_key: id(1)?,
            grant_id: id(2)?,
            nonce: id(3)?,
            plan_digest: digest(4)?,
            grant_digest: digest(5)?,
            host_id: id(6)?,
            host_epoch: id(7)?,
            resource_id: id(8)?,
            predecessor_generation: id(9)?,
            predecessor_digest: digest(10)?,
            target_generation: id(11)?,
            target_digest: digest(12)?,
            expires_at: time(13)?,
            compensation_valid_until: time(14)?,
        },
        state,
        effect_attempted: flag(16)?,
        compensation_attempted: flag(17)?,
    })
}

pub(crate) fn by_key(c: &Connection, id: &Id) -> Result<Option<Operation>, JournalError> {
    c.query_row(
        "SELECT * FROM operations WHERE idempotency_key=?1",
        [id.as_str()],
        decode,
    )
    .optional()
    .map_err(unavailable)
}
pub(crate) fn by_operation(c: &Connection, id: &Id) -> Result<Option<Operation>, JournalError> {
    c.query_row(
        "SELECT * FROM operations WHERE operation_id=?1",
        [id.as_str()],
        decode,
    )
    .optional()
    .map_err(unavailable)
}

pub(crate) fn insert(c: &Connection, i: &Intent) -> Result<(), JournalError> {
    c.execute(
        "INSERT INTO operations VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,'intent',0,0)",
        params![
            i.operation_id.as_str(),
            i.idempotency_key.as_str(),
            i.grant_id.as_str(),
            i.nonce.as_str(),
            i.plan_digest.as_str(),
            i.grant_digest.as_str(),
            i.host_id.as_str(),
            i.host_epoch.as_str(),
            i.resource_id.as_str(),
            i.predecessor_generation.as_str(),
            i.predecessor_digest.as_str(),
            i.target_generation.as_str(),
            i.target_digest.as_str(),
            i.expires_at.get(),
            i.compensation_valid_until.get()
        ],
    )
    .map_err(unavailable)?;
    Ok(())
}

/// Whether the operation, grant or nonce is already bound to any record.
pub(crate) fn consumed(c: &Connection, i: &Intent) -> Result<bool, JournalError> {
    consumed_ids(c, &i.operation_id, &i.grant_id, &i.nonce)
}

/// W708: every table that records a signed admission, with the filter that
/// selects the rows the admission mark counts. Each such table binds an
/// operation, a grant, and a nonce. A new signed verb adds its table here
/// once: the replay check ([`consumed_ids`]) and the mark count
/// ([`admission_count`]) both read this list, and a test refuses a schema
/// table with a nonce that is not on it.
const SIGNED_ADMISSIONS: [(&str, &str); 18] = [
    ("operations", ""),
    ("provisions", " WHERE state<>'adopted'"),
    ("captures", ""),
    ("restore_probes", ""),
    ("readoptions", ""),
    ("import_scrubs", " WHERE origin='signed'"),
    ("certificates", ""),
    ("retirements", ""),
    ("updates", ""),
    ("deletions", ""),
    ("quota_changes", ""),
    ("clone_scrub_grants", ""),
    ("site_restores", ""),
    ("dns_imports", ""),
    ("dns_changes", ""),
    ("app_releases", ""),
    ("app_lifecycles", ""),
    ("credential_rotations", ""),
];

static CONSUMED_SQL: LazyLock<String> = LazyLock::new(|| {
    let mut checks: Vec<String> = SIGNED_ADMISSIONS
        .iter()
        .map(|(table, _)| {
            format!(
                "EXISTS(SELECT 1 FROM {table} WHERE operation_id=?1 OR grant_id=?2 OR nonce=?3)"
            )
        })
        .collect();
    // A renewal is unsigned, but its id must never be reused as an operation id.
    checks.push("EXISTS(SELECT 1 FROM certificate_renewals WHERE renewal_id=?1)".to_owned());
    format!("SELECT {}", checks.join(" OR "))
});

static ADMISSION_COUNT_SQL: LazyLock<String> = LazyLock::new(|| {
    let counts: Vec<String> = SIGNED_ADMISSIONS
        .iter()
        .map(|(table, filter)| format!("(SELECT count(*) FROM {table}{filter})"))
        .collect();
    format!("SELECT {}", counts.join(" + "))
});

/// Whether an operation id, grant or nonce is bound to any signed admission
/// ([`SIGNED_ADMISSIONS`]), or the id to a certificate renewal.
pub(crate) fn consumed_ids(
    c: &Connection,
    operation: &Id,
    grant: &Id,
    nonce: &Id,
) -> Result<bool, JournalError> {
    c.query_row(
        &CONSUMED_SQL,
        params![operation.as_str(), grant.as_str(), nonce.as_str()],
        |row| row.get(0),
    )
    .map_err(unavailable)
}

/// The admission count that the external mark records: every signed
/// admission row, never deleted (W048).
pub(crate) fn admission_count(c: &Connection) -> Result<u64, JournalError> {
    let count: i64 = c
        .query_row(&ADMISSION_COUNT_SQL, [], |row| row.get(0))
        .map_err(unavailable)?;
    u64::try_from(count).map_err(unavailable)
}

/// W372: a re-adoption still `verifying` blocks every other admission until
/// it is settled by its outcome or by `reconcile`.
pub(crate) fn readoption_verifying(c: &Connection) -> Result<bool, JournalError> {
    c.query_row(
        "SELECT EXISTS(SELECT 1 FROM readoptions WHERE state='verifying')",
        [],
        |row| row.get(0),
    )
    .map_err(unavailable)
}

/// Refuses reliable time earlier than the last accepted admission.
pub(crate) fn check_clock(c: &Connection, now: Timestamp) -> Result<(), JournalError> {
    let last: i64 = c
        .query_row(
            "SELECT last_time FROM metadata WHERE singleton=1",
            [],
            |row| row.get(0),
        )
        .map_err(unavailable)?;
    if (now.get() as i64) < last {
        return Err(JournalError::ClockRollback);
    }
    Ok(())
}

/// Records the latest accepted admission time.
pub(crate) fn set_clock(c: &Connection, now: Timestamp) -> Result<(), JournalError> {
    c.execute(
        "UPDATE metadata SET last_time=?1 WHERE singleton=1",
        [now.get()],
    )
    .map_err(unavailable)?;
    Ok(())
}

#[cfg(test)]
mod migration_crash_tests;

#[cfg(test)]
mod signed_admission_tests;
