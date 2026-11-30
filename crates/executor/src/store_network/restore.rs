//! W851 (item 79): launching store jobs, restore size probes and restores, and the repository, lock, and structure checks.

use super::*;

/// The throttle point of the probe's `restore` unit, below its 512 MiB
/// `MemoryMax=` (W383).
pub(super) const RESTORE_MEMORY_HIGH: &str = "MemoryHigh=384M";

pub(super) fn unit_name(kind: &str, site: &SiteId) -> Result<String, ExecutorError> {
    let mut random = [0_u8; 8];
    rustix::rand::getrandom(&mut random, rustix::rand::GetRandomFlags::empty())
        .map_err(|_| ExecutorError::Unavailable)?;
    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok(format!(
        "rustiron-store-{kind}-{}-{suffix}",
        site.account_name()
    ))
}

pub(super) fn namespace_read(site: &SiteId, command: &[&str]) -> Result<String, ExecutorError> {
    let unit = unit_name("read", site)?;
    let name = format!("{unit}.out");
    let output = format!("{}/{name}", capture::OUTPUT_DIR);
    let args = namespace_read_arguments(&unit, &output, command);
    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    capture::ensure_output_dir()?;
    let ran = provision::run(SYSTEMD_RUN, &borrowed);
    let directory = files::open_traversable_directory(Path::new(capture::OUTPUT_DIR), 0)?;
    let bytes = files::read_child(&directory, &name, 0, files::Exposure::Readable, 64 * 1024);
    let _ = fs::unlinkat(&directory, name.as_str(), fs::AtFlags::empty());
    ran.map_err(|_| ExecutorError::PreconditionChanged)?;
    String::from_utf8(bytes.map_err(|_| ExecutorError::PreconditionChanged)?)
        .map_err(|_| ExecutorError::PreconditionChanged)
}

/// One launched worker: the unit's result and, for an action with output,
/// its bounded stdout (the file is removed after the read).
pub(super) struct Launched {
    pub(super) ran: Result<(), ExecutorError>,
    pub(super) output: Option<Result<Vec<u8>, ExecutorError>>,
}

/// Verifies the store namespace with the key pair of the action
/// ([`WorkerAction::identity`]), then runs the action's unit for `site`.
/// `policy` is the admitted projection; the worker reads the enrolled file
/// again and refuses a different digest. An `Err` means no unit started.
pub(super) fn launch(
    anchor: &TrustAnchor,
    policy: &ProductBackupPolicy,
    site: &SiteId,
    level: &str,
    job: &Job,
    limit: usize,
    action: WorkerAction<'_>,
) -> Result<Launched, ExecutorError> {
    let (credentials, endpoint) = verify_store(anchor, policy, site, action.identity())?;
    let args = worker_arguments(
        &job.unit,
        site,
        level,
        &policy.digest(),
        endpoint,
        &credentials,
        action,
    )?;
    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    if action.output() != Some(job.output.as_str()) {
        return Ok(Launched {
            ran: provision::run(SYSTEMD_RUN, &borrowed),
            output: None,
        });
    }
    capture::ensure_output_dir()?;
    let ran = provision::run(SYSTEMD_RUN, &borrowed);
    let directory = files::open_traversable_directory(Path::new(capture::OUTPUT_DIR), 0)?;
    let bytes = files::read_child(&directory, &job.name, 0, files::Exposure::Readable, limit);
    let _ = fs::unlinkat(&directory, job.name.as_str(), fs::AtFlags::empty());
    Ok(Launched {
        ran,
        output: Some(bytes),
    })
}

/// One store job's unit name and its stdout file in the helper's runtime
/// directory.
pub(super) struct Job {
    pub(super) unit: String,
    pub(super) name: String,
    pub(super) output: String,
}

impl Job {
    pub(super) fn new(kind: &str, site: &SiteId) -> Result<Self, ExecutorError> {
        Ok(Self::named(unit_name(kind, site)?))
    }

    /// A job with a unit name the caller derived (a probe unit, D-031).
    pub(super) fn named(unit: String) -> Self {
        let name = format!("{unit}.out");
        let output = format!("{}/{name}", capture::OUTPUT_DIR);
        Self { unit, name, output }
    }
}

/// The `restore-size` line: `restore-size <bytes> <files>`.
pub(super) const MAX_RESTORE_SIZE_OUTPUT_BYTES: usize = 64;

/// D-031 (W373): verifies the store namespace, then runs the
/// `restore-size` worker as the probe account at the probe level with the
/// fetch key pair, in the probe unit `unit`. Returns the snapshot's logical
/// restore size and file count; anything else is an error.
pub fn probe_restore_size(
    anchor: &TrustAnchor,
    policy: &ProductBackupPolicy,
    site: &SiteId,
    probe: &str,
    snapshot: &str,
    unit: String,
) -> Result<(u64, u64), ExecutorError> {
    let job = Job::named(unit);
    let action = WorkerAction::RestoreSize {
        snapshot,
        probe,
        output: &job.output,
    };
    let launched = launch(
        anchor,
        policy,
        site,
        crate::restore::LEVEL,
        &job,
        MAX_RESTORE_SIZE_OUTPUT_BYTES,
        action,
    )?;
    launched.ran?;
    let bytes = launched.output.ok_or(ExecutorError::Unavailable)??;
    parse_restore_size(&bytes).ok_or(ExecutorError::StepFailed)
}

/// The worker's one line: `restore-size <u64> <u64>`, canonical decimals.
pub(super) fn parse_restore_size(bytes: &[u8]) -> Option<(u64, u64)> {
    let text = std::str::from_utf8(bytes).ok()?;
    let line = text.strip_suffix('\n')?;
    let count = |word: &str| {
        (word == "0" || !word.starts_with('0'))
            .then(|| word.parse::<u64>().ok())
            .flatten()
    };
    match line.split(' ').collect::<Vec<_>>().as_slice() {
        ["restore-size", size, files] => Some((count(size)?, count(files)?)),
        _ => None,
    }
}

/// D-031 (W373): verifies the store namespace, then runs the `restore`
/// worker as the probe account at the probe level with the fetch key pair,
/// in the probe unit `unit`. Only a successful unit is a fetch.
pub fn probe_restore(
    anchor: &TrustAnchor,
    policy: &ProductBackupPolicy,
    site: &SiteId,
    probe: &str,
    snapshot: &str,
    unit: String,
) -> Result<(), ExecutorError> {
    let job = Job::named(unit);
    let action = WorkerAction::Restore { snapshot, probe };
    launch(anchor, policy, site, crate::restore::LEVEL, &job, 0, action)?.ran
}

/// D-078 (W499): the logical restore size and file count of the source
/// capture's snapshot, read with the source site's fetch key pair as the
/// clone's target account at its level, in the unit `unit`.
pub fn clone_restore_size(
    anchor: &TrustAnchor,
    policy: &ProductBackupPolicy,
    source: &SiteId,
    account: &str,
    level: &str,
    snapshot: &str,
    unit: String,
) -> Result<(u64, u64), ExecutorError> {
    let job = Job::named(unit);
    let action = WorkerAction::CloneRestoreSize {
        snapshot,
        account,
        output: &job.output,
    };
    let launched = launch(
        anchor,
        policy,
        source,
        level,
        &job,
        MAX_RESTORE_SIZE_OUTPUT_BYTES,
        action,
    )?;
    launched.ran?;
    let bytes = launched.output.ok_or(ExecutorError::Unavailable)??;
    parse_restore_size(&bytes).ok_or(ExecutorError::StepFailed)
}

/// D-078 (W499): verifies the store namespace, then runs the `clone-restore`
/// worker as the clone's target account at its level with the source site's
/// fetch key pair, in the unit `unit`. Only a successful unit is a fetch.
pub fn clone_restore(
    anchor: &TrustAnchor,
    policy: &ProductBackupPolicy,
    source: &SiteId,
    account: &str,
    level: &str,
    snapshot: &str,
    unit: String,
) -> Result<(), ExecutorError> {
    let job = Job::named(unit);
    let action = WorkerAction::CloneRestore { snapshot, account };
    launch(anchor, policy, source, level, &job, 0, action)?.ran
}

/// W518-F5 (D-084): an update rollback's restore size of the site's own
/// capture, as the site at its level with its fetch key pair.
pub fn site_restore_size(
    anchor: &TrustAnchor,
    policy: &ProductBackupPolicy,
    site: &SiteId,
    level: &str,
    snapshot: &str,
    unit: String,
) -> Result<(u64, u64), ExecutorError> {
    let job = Job::named(unit);
    let action = WorkerAction::SiteRestoreSize {
        snapshot,
        output: &job.output,
    };
    let launched = launch(
        anchor,
        policy,
        site,
        level,
        &job,
        MAX_RESTORE_SIZE_OUTPUT_BYTES,
        action,
    )?;
    launched.ran?;
    let bytes = launched.output.ok_or(ExecutorError::Unavailable)??;
    parse_restore_size(&bytes).ok_or(ExecutorError::StepFailed)
}

/// W518-F5 (D-084): an update rollback's restore of the site's own capture
/// into its own `tmp/clone`. Only a successful unit is a fetch.
pub fn site_restore(
    anchor: &TrustAnchor,
    policy: &ProductBackupPolicy,
    site: &SiteId,
    level: &str,
    snapshot: &str,
    unit: String,
) -> Result<(), ExecutorError> {
    let job = Job::named(unit);
    let action = WorkerAction::SiteRestore { snapshot };
    launch(anchor, policy, site, level, &job, 0, action)?.ran
}

/// Verifies the store namespace, then runs the repository identity worker
/// for `site` in it with the fetch key pair (design step 2).
pub fn check_repository(
    anchor: &TrustAnchor,
    policy: &ProductBackupPolicy,
    site: &SiteId,
    level: &str,
) -> Result<(), ExecutorError> {
    let job = Job::new("repo", site)?;
    launch(
        anchor,
        policy,
        site,
        level,
        &job,
        0,
        WorkerAction::RepositoryId,
    )?
    .ran
}

/// W345: verifies the store namespace, then runs the read-only `lock`
/// worker for `site` with the capture credential copies (W334 design steps
/// 3 and 9). Without an operation it checks the bucket's versioning and
/// default COMPLIANCE retention; with one, also the retention of each object
/// that the tagged capture wrote. Any refusal or failed unit is an error.
///
/// W391: a pass returns what the worker read back: the bucket default and,
/// with an operation, each written object version. Output that is not the
/// closed line set is an error, as a refusal is.
pub fn check_lock(
    anchor: &TrustAnchor,
    policy: &ProductBackupPolicy,
    site: &SiteId,
    level: &str,
    written: Option<(&Id, &WrittenIndexes)>,
) -> Result<crate::retention_evidence::LockReading, ExecutorError> {
    let job = Job::new("lock", site)?;
    let action = WorkerAction::Lock {
        written,
        output: &job.output,
    };
    let launched = launch(
        anchor,
        policy,
        site,
        level,
        &job,
        crate::retention_evidence::MAX_LOCK_OUTPUT_BYTES,
        action,
    )?;
    launched.ran?;
    let bytes = launched
        .output
        .ok_or(ExecutorError::RetentionUnverified)??;
    crate::retention_evidence::parse_lock(&bytes, written.is_some())
        .ok_or(ExecutorError::RetentionUnverified)
}

/// W356: verifies the store namespace, then runs `restic check` (structure,
/// no lock) through the worker with the fetch key pair (design step 7).
pub fn check_structure(
    anchor: &TrustAnchor,
    policy: &ProductBackupPolicy,
    site: &SiteId,
    level: &str,
) -> Result<(), ExecutorError> {
    let job = Job::new("check", site)?;
    launch(anchor, policy, site, level, &job, 0, WorkerAction::Check)?.ran
}
