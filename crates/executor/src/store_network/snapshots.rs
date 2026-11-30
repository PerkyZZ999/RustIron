//! W851 (item 79): snapshot writes, their results, the snapshot manifest and tag lookups, and the store verification.

use super::*;

/// A snapshot the write reported complete.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WrittenSnapshot {
    /// 64 lowercase hex.
    pub id: String,
    /// Restic's `total_files_processed`.
    pub files: u64,
    /// Restic's `total_bytes_processed`.
    pub bytes: u64,
    /// New index keys from the write worker's before and after listings.
    pub indexes: WrittenIndexes,
}

/// Why a snapshot write has no complete result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WriteFailure {
    /// The store checks refused before any unit started: nothing was sent.
    NotLaunched(ExecutorError),
    /// The unit started. The store may hold a snapshot, named here when the
    /// worker reported one (`partial <id>`).
    Launched {
        /// The unit's error, or `StepFailed` for an unreadable result.
        error: ExecutorError,
        /// The snapshot the worker named, if any.
        snapshot: Option<String>,
    },
}

/// W356 (design step 6): verifies the store namespace, then runs the gated
/// `backup` worker with the capture key pair. Only a successful unit with
/// the one `snapshot` line is complete.
pub fn write_snapshot(
    anchor: &TrustAnchor,
    policy: &ProductBackupPolicy,
    site: &SiteId,
    level: &str,
    operation: &Id,
) -> Result<WrittenSnapshot, WriteFailure> {
    write_snapshot_kind(anchor, policy, site, level, operation, None)
}

/// W601 (D-096/P30): as [`write_snapshot`] for a P27/EmDash app site (`data/`
/// + consistent SQLite bundle in `tmp/`).
pub fn write_app_snapshot(
    anchor: &TrustAnchor,
    policy: &ProductBackupPolicy,
    site: &SiteId,
    level: &str,
    operation: &Id,
) -> Result<WrittenSnapshot, WriteFailure> {
    write_snapshot_kind(
        anchor,
        policy,
        site,
        level,
        operation,
        Some(rustiron_contracts::approval::AppDatabase::Sqlite),
    )
}

/// W658 (D-102 C2): as [`write_app_snapshot`] selecting the exact closed worker
/// action matching the app's enrolled database engine.
pub fn write_app_snapshot_for_db(
    anchor: &TrustAnchor,
    policy: &ProductBackupPolicy,
    site: &SiteId,
    level: &str,
    operation: &Id,
    database: rustiron_contracts::approval::AppDatabase,
) -> Result<WrittenSnapshot, WriteFailure> {
    write_snapshot_kind(anchor, policy, site, level, operation, Some(database))
}

pub(super) fn write_snapshot_kind(
    anchor: &TrustAnchor,
    policy: &ProductBackupPolicy,
    site: &SiteId,
    level: &str,
    operation: &Id,
    app_db: Option<rustiron_contracts::approval::AppDatabase>,
) -> Result<WrittenSnapshot, WriteFailure> {
    use rustiron_contracts::approval::AppDatabase;
    let job = Job::new("write", site).map_err(WriteFailure::NotLaunched)?;
    let action = match app_db {
        None => WorkerAction::Backup {
            operation,
            output: &job.output,
        },
        Some(AppDatabase::None | AppDatabase::Sqlite) => WorkerAction::BackupApp {
            operation,
            output: &job.output,
        },
        Some(AppDatabase::Postgresql18) => WorkerAction::BackupAppPg {
            operation,
            output: &job.output,
        },
        Some(AppDatabase::Mariadb) => WorkerAction::BackupAppMariadb {
            operation,
            output: &job.output,
        },
    };
    let launched = launch(
        anchor,
        policy,
        site,
        level,
        &job,
        MAX_WRITE_OUTPUT_BYTES,
        action,
    )
    .map_err(WriteFailure::NotLaunched)?;
    let bytes = launched.output.and_then(Result::ok).unwrap_or_default();
    parse_write_result(launched.ran, &bytes)
}

/// The write's result from the unit status and its one line.
pub(super) fn parse_write_result(
    ran: Result<(), ExecutorError>,
    bytes: &[u8],
) -> Result<WrittenSnapshot, WriteFailure> {
    let text = std::str::from_utf8(bytes).unwrap_or_default();
    let line = text.strip_suffix('\n').unwrap_or(text);
    let words: Vec<&str> = if line.contains('\n') {
        Vec::new()
    } else {
        line.split(' ').collect()
    };
    let full_id = |word: &str| {
        Sha256Digest::try_from(word.to_owned())
            .ok()
            .map(|_| word.to_owned())
    };
    let count = |word: &str| {
        (word == "0" || !word.starts_with('0'))
            .then(|| word.parse::<u64>().ok())
            .flatten()
    };
    let named = match words.as_slice() {
        ["snapshot", id, ..] | ["partial" | "index-unverified", id] => full_id(id),
        _ => None,
    };
    let read_complete = || {
        let ["snapshot", _, files, total, indexes] = words.as_slice() else {
            return None;
        };
        Some(WrittenSnapshot {
            id: named.clone()?,
            files: count(files)?,
            bytes: count(total)?,
            indexes: WrittenIndexes::parse(indexes)?,
        })
    };
    if ran.is_ok()
        && let Some(complete) = read_complete()
    {
        return Ok(complete);
    }
    let error = if matches!(words.as_slice(), ["index-unverified", _]) && named.is_some() {
        ExecutorError::RetentionUnverified
    } else {
        ran.err().unwrap_or(ExecutorError::StepFailed)
    };
    Err(WriteFailure::Launched {
        error,
        snapshot: named,
    })
}

/// W356 (design step 10): verifies the store namespace, then runs the
/// `manifest` worker with the fetch key pair. Returns its bounded W203
/// lines; the caller rebuilds and checks the manifest.
pub fn snapshot_manifest(
    anchor: &TrustAnchor,
    policy: &ProductBackupPolicy,
    site: &SiteId,
    level: &str,
    snapshot: &str,
) -> Result<Vec<u8>, ExecutorError> {
    let job = Job::new("manifest", site)?;
    let action = WorkerAction::Manifest {
        snapshot,
        output: &job.output,
    };
    let launched = launch(
        anchor,
        policy,
        site,
        level,
        &job,
        MAX_MANIFEST_OUTPUT_BYTES,
        action,
    )?;
    launched.ran?;
    launched.output.ok_or(ExecutorError::Unavailable)?
}

/// W321: verifies the store namespace, then lists the snapshots of `site`
/// tagged with `operation`, after the worker matched the repository ID.
/// `Ok(None)` is no snapshot; `Ok(Some(id))` exactly one. A refusal, a
/// failed unit or any other output is an error, so the caller keeps an
/// unresolved capture unresolved.
pub fn find_tagged_snapshot(
    anchor: &TrustAnchor,
    policy: &ProductBackupPolicy,
    site: &SiteId,
    level: &str,
    operation: &Id,
) -> Result<Option<String>, ExecutorError> {
    let job = Job::new("tag", site)?;
    let action = WorkerAction::SnapshotTag {
        operation,
        output: &job.output,
    };
    let launched = launch(anchor, policy, site, level, &job, 256, action)?;
    launched.ran.map_err(|_| ExecutorError::Unavailable)?;
    let bytes = launched.output.ok_or(ExecutorError::Unavailable)?;
    parse_tag_result(&bytes.map_err(|_| ExecutorError::Unavailable)?)
}

/// The worker's one line: `none` or `found <64 lowercase hex>`.
pub(super) fn parse_tag_result(bytes: &[u8]) -> Result<Option<String>, ExecutorError> {
    let text = std::str::from_utf8(bytes).map_err(|_| ExecutorError::Unavailable)?;
    match text.strip_suffix('\n').unwrap_or(text) {
        "none" => Ok(None),
        line => line
            .strip_prefix("found ")
            .filter(|id| Sha256Digest::try_from((*id).to_owned()).is_ok())
            .map(|id| Some(id.to_owned()))
            .ok_or(ExecutorError::Unavailable),
    }
}

/// Every check before a store job: credential sources, the endpoint file,
/// and the namespace, its links, route, ruleset and relay listener.
pub(super) fn verify_store(
    anchor: &TrustAnchor,
    policy: &ProductBackupPolicy,
    site: &SiteId,
    identity: StoreIdentity,
) -> Result<([String; 4], SocketAddrV4), ExecutorError> {
    let enrolled = policy
        .resolve_site(site)
        .ok_or(ExecutorError::PreconditionChanged)?;
    let directory = files::open_trusted_directory(&anchor.policy_dir, anchor.owner_uid)?;
    let credentials =
        repository_preflight::credential_properties(anchor, &directory, &enrolled, identity)?;
    let endpoint = enrolled.endpoint();
    let file = files::read_child(
        &directory,
        STORE_NETWORK_FILE,
        anchor.owner_uid,
        files::Exposure::Readable,
        MAX_NETWORK_FILE_BYTES,
    )?;
    if file != expected_network_file(endpoint).as_bytes() {
        return Err(ExecutorError::PreconditionChanged);
    }
    check_namespace(Path::new(layout::STORE_NETNS), anchor.owner_uid)?;
    check_links(&namespace_read(site, &[IP, "-o", "link", "show"])?)?;
    let address = endpoint.ip().to_string();
    check_route(
        &namespace_read(site, &[IP, "-4", "-o", "route", "get", &address])?,
        *endpoint.ip(),
    )?;
    check_ruleset(
        &namespace_read(site, &[NFT, "-s", "list", "ruleset"])?,
        endpoint,
    )?;
    check_listener(&namespace_read(site, &[SS, "-Hltn"])?, endpoint.port())?;
    Ok((credentials, endpoint))
}
