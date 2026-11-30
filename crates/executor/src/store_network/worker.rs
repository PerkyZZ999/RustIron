//! W851 (item 79): the store worker actions and their exact systemd-run argument lists.

use super::*;

/// The fixed worker actions a store job may run.
#[derive(Clone, Copy, Debug)]
pub enum WorkerAction<'a> {
    /// `repo-id`: the enrolled repository ID matches. Silent.
    RepositoryId,
    /// `snapshot-tag` (W321): snapshots tagged with this operation. PID 1
    /// writes the one result line to `output`.
    SnapshotTag {
        /// The journaled operation whose tag is listed.
        operation: &'a Id,
        /// Output file in the admin helper's runtime directory.
        output: &'a str,
    },
    /// `check` (W323): `restic check` passes after the repository ID
    /// matches. Silent. The caller passes the fetch credential copies.
    Check,
    /// `backup` (W323, W356): the snapshot write tagged with this operation,
    /// with the capture key pair. The worker's product write gate refuses it
    /// while it is closed. PID 1 writes the one result line to `output`.
    Backup {
        /// The journaled operation whose tag the snapshot carries.
        operation: &'a Id,
        /// Output file in the admin helper's runtime directory.
        output: &'a str,
    },
    /// `backup-app` (W601, D-096/P30): gated restic snapshot of an app site's
    /// `data/` directory and consistent SQLite online-backup bundle in `tmp/`.
    BackupApp {
        /// The journaled operation whose tag the snapshot carries.
        operation: &'a Id,
        /// Output file in the admin helper's runtime directory.
        output: &'a str,
    },
    /// `backup-app-pg` (W658, D-102 C2): gated restic snapshot of a PostgreSQL 18
    /// app site's `data/` directory and custom-format `pg_dump` file in `tmp/`.
    BackupAppPg {
        /// The journaled operation whose tag the snapshot carries.
        operation: &'a Id,
        /// Output file in the admin helper's runtime directory.
        output: &'a str,
    },
    /// `backup-app-mariadb` (W658, D-102 C2): gated restic snapshot of a MariaDB
    /// app site's `data/` directory and SQL dump file in `tmp/`.
    BackupAppMariadb {
        /// The journaled operation whose tag the snapshot carries.
        operation: &'a Id,
        /// Output file in the admin helper's runtime directory.
        output: &'a str,
    },
    /// `manifest` (W356, design step 10): the W203 manifest lines of one
    /// snapshot, read with the fetch key pair. PID 1 writes them to `output`.
    Manifest {
        /// The snapshot the capture wrote (64 lowercase hex).
        snapshot: &'a str,
        /// Output file in the admin helper's runtime directory.
        output: &'a str,
    },
    /// `lock` (W334): read-only. The bucket has versioning enabled and a
    /// default COMPLIANCE retention of at least the enrolled days. With an
    /// operation, each object that capture wrote also has a COMPLIANCE
    /// retention covering the enrolled days. The caller passes the capture
    /// credential copies (design steps 3 and 9). W391: PID 1 writes the
    /// closed evidence lines to `output`.
    Lock {
        /// The operation and new indexes from its write, or `None` for
        /// the bucket default only.
        written: Option<(&'a Id, &'a WrittenIndexes)>,
        /// Output file in the admin helper's runtime directory.
        output: &'a str,
    },
    /// `restore-size` (D-031, W373): the logical restore size of one
    /// snapshot, read with the fetch key pair as the probe account. PID 1
    /// writes the one result line to `output`.
    RestoreSize {
        /// The snapshot the probe restores (64 lowercase hex).
        snapshot: &'a str,
        /// The journaled probe account (`rp_` and six hex digits).
        probe: &'a str,
        /// Output file in the admin helper's runtime directory.
        output: &'a str,
    },
    /// `restore` (D-031, W373): `restic restore` of one snapshot into the
    /// probe sandbox, as the probe account with the fetch key pair. The one
    /// writable path is the sandbox's tmp directory. Silent.
    Restore {
        /// The snapshot the probe restores (64 lowercase hex).
        snapshot: &'a str,
        /// The journaled probe account (`rp_` and six hex digits).
        probe: &'a str,
    },
    /// `clone-restore-size` (D-078, W499): as `restore-size`, run as the
    /// target site account of a journaled clone at the target's level.
    CloneRestoreSize {
        /// The signed snapshot of the source capture (64 lowercase hex).
        snapshot: &'a str,
        /// The target site account (`rs_<site>`).
        account: &'a str,
        /// Output file in the admin helper's runtime directory.
        output: &'a str,
    },
    /// `clone-restore` (D-078, W499): `restic restore` of one snapshot into
    /// the target site's `tmp/clone`, as the target account with the source
    /// site's fetch key pair. The one writable path is the target's tmp
    /// directory. Silent.
    CloneRestore {
        /// The signed snapshot of the source capture (64 lowercase hex).
        snapshot: &'a str,
        /// The target site account (`rs_<site>`).
        account: &'a str,
    },
    /// W518-F5 (D-084): `clone-restore-size` of the site's own capture into
    /// its own `tmp/clone`, for an update's rollback. A clone action never
    /// names the source as its target; this one only ever names the site.
    SiteRestoreSize {
        /// The update's recorded capture snapshot (64 lowercase hex).
        snapshot: &'a str,
        /// Output file in the admin helper's runtime directory.
        output: &'a str,
    },
    /// W518-F5 (D-084): `clone-restore` of the site's own capture into its
    /// own `tmp/clone`, as the site with its fetch key pair. The one
    /// writable path is the site's tmp directory. Silent.
    SiteRestore {
        /// The update's recorded capture snapshot (64 lowercase hex).
        snapshot: &'a str,
    },
}

impl WorkerAction<'_> {
    /// The key pair PID 1 loads into the job's one `aws` slot: the capture
    /// principal only for the lock reads and the snapshot write (design steps
    /// 3, 6 and 9), the fetch principal for every other action.
    pub(crate) fn identity(&self) -> StoreIdentity {
        match self {
            Self::Lock { .. }
            | Self::Backup { .. }
            | Self::BackupApp { .. }
            | Self::BackupAppPg { .. }
            | Self::BackupAppMariadb { .. } => StoreIdentity::Capture,
            Self::RepositoryId
            | Self::SnapshotTag { .. }
            | Self::Check
            | Self::Manifest { .. }
            | Self::RestoreSize { .. }
            | Self::Restore { .. }
            | Self::CloneRestoreSize { .. }
            | Self::CloneRestore { .. }
            | Self::SiteRestoreSize { .. }
            | Self::SiteRestore { .. } => StoreIdentity::Fetch,
        }
    }

    /// The probe account a restore action runs as; `None` for the site
    /// actions, which run as the site account.
    fn probe(&self) -> Option<&str> {
        match self {
            Self::RestoreSize { probe, .. } | Self::Restore { probe, .. } => Some(probe),
            _ => None,
        }
    }

    /// The target site account a clone action runs as (D-078); `None` for
    /// every other action.
    fn clone_account(&self) -> Option<&str> {
        match self {
            Self::CloneRestoreSize { account, .. } | Self::CloneRestore { account, .. } => {
                Some(account)
            }
            _ => None,
        }
    }

    /// W518-F5: the update rollback's restore into the site's own tmp.
    fn own_restore(&self) -> bool {
        matches!(
            self,
            Self::SiteRestoreSize { .. } | Self::SiteRestore { .. }
        )
    }

    /// The worker's action word.
    fn name(&self) -> &'static str {
        match self {
            Self::RepositoryId => "repo-id",
            Self::SnapshotTag { .. } => "snapshot-tag",
            Self::Check => "check",
            Self::Backup { .. } => "backup",
            Self::BackupApp { .. } => "backup-app",
            Self::BackupAppPg { .. } => "backup-app-pg",
            Self::BackupAppMariadb { .. } => "backup-app-mariadb",
            Self::Lock { .. } => "lock",
            Self::Manifest { .. } => "manifest",
            Self::RestoreSize { .. } => "restore-size",
            Self::Restore { .. } => "restore",
            Self::CloneRestoreSize { .. } | Self::SiteRestoreSize { .. } => "clone-restore-size",
            Self::CloneRestore { .. } | Self::SiteRestore { .. } => "clone-restore",
        }
    }

    /// The runtime file PID 1 writes the worker's stdout to, if any.
    pub(super) fn output(&self) -> Option<&str> {
        match self {
            Self::SnapshotTag { output, .. }
            | Self::Backup { output, .. }
            | Self::BackupApp { output, .. }
            | Self::BackupAppPg { output, .. }
            | Self::BackupAppMariadb { output, .. }
            | Self::Manifest { output, .. }
            | Self::RestoreSize { output, .. }
            | Self::CloneRestoreSize { output, .. }
            | Self::SiteRestoreSize { output, .. }
            | Self::Lock { output, .. } => Some(output),
            Self::RepositoryId
            | Self::Check
            | Self::Restore { .. }
            | Self::CloneRestore { .. }
            | Self::SiteRestore { .. } => None,
        }
    }

    /// The long-running actions: the write, the manifest walk and the
    /// probe's restore.
    fn long(&self) -> bool {
        matches!(
            self,
            Self::Backup { .. }
                | Self::BackupApp { .. }
                | Self::BackupAppPg { .. }
                | Self::BackupAppMariadb { .. }
                | Self::Manifest { .. }
                | Self::Restore { .. }
                | Self::CloneRestore { .. }
                | Self::SiteRestore { .. }
                | Self::Check
        )
    }
}

/// `systemd-run` arguments for one worker action in the store namespace.
pub fn worker_arguments(
    unit: &str,
    site: &SiteId,
    level: &str,
    policy_digest: &Sha256Digest,
    endpoint: SocketAddrV4,
    credentials: &[String; 4],
    action: WorkerAction<'_>,
) -> Result<Vec<String>, ExecutorError> {
    if !valid_level(level) {
        return Err(ExecutorError::InvalidRequest);
    }
    if let WorkerAction::Manifest { snapshot, .. }
    | WorkerAction::RestoreSize { snapshot, .. }
    | WorkerAction::Restore { snapshot, .. }
    | WorkerAction::CloneRestoreSize { snapshot, .. }
    | WorkerAction::CloneRestore { snapshot, .. }
    | WorkerAction::SiteRestoreSize { snapshot, .. }
    | WorkerAction::SiteRestore { snapshot } = action
        && Sha256Digest::try_from(snapshot.to_owned()).is_err()
    {
        return Err(ExecutorError::InvalidRequest);
    }
    // D-031: a restore action runs as the journaled probe account at the
    // probe level only, never as the site or at a site level.
    let probe_tmp = match action.probe() {
        Some(probe) => {
            if level != crate::restore::LEVEL {
                return Err(ExecutorError::InvalidRequest);
            }
            Some(layout::probe_tmp(probe).ok_or(ExecutorError::InvalidRequest)?)
        }
        None => None,
    };
    // D-078 (W499): a clone action runs as the target site account at a
    // site level, never at the probe level, and writes only its own tmp.
    let clone_tmp = match action.clone_account() {
        Some(account) => {
            if level == crate::restore::LEVEL || account == site.account_name() {
                return Err(ExecutorError::InvalidRequest);
            }
            Some(layout::clone_tmp(account).ok_or(ExecutorError::InvalidRequest)?)
        }
        // W518-F5: an update's rollback restores the site into its own tmp,
        // at a site level only.
        None if action.own_restore() => {
            if level == crate::restore::LEVEL {
                return Err(ExecutorError::InvalidRequest);
            }
            Some(layout::clone_tmp(&site.account_name()).ok_or(ExecutorError::InvalidRequest)?)
        }
        None => None,
    };
    let account = action
        .probe()
        .or(action.clone_account())
        .map_or_else(|| site.account_name(), str::to_owned);
    let (runtime, memory) = if action.long() {
        (WRITE_RUNTIME_SECS, "MemoryMax=512M")
    } else {
        (WORKER_RUNTIME_SECS, "MemoryMax=256M")
    };
    let mut properties = vec![
        format!("User={account}"),
        format!("Group={account}"),
        format!("SELinuxContext=system_u:system_r:rustiron_capture_t:{level}"),
        format!("NetworkNamespacePath={}", layout::STORE_NETNS),
        "RestrictAddressFamilies=AF_INET".to_owned(),
        "IPAddressDeny=any".to_owned(),
        format!("IPAddressAllow={}/32", endpoint.ip()),
        "NoNewPrivileges=yes".to_owned(),
        "CapabilityBoundingSet=".to_owned(),
        "ProtectSystem=strict".to_owned(),
        "ProtectHome=yes".to_owned(),
        "PrivateTmp=yes".to_owned(),
        "PrivateDevices=yes".to_owned(),
        "ProtectProc=invisible".to_owned(),
        format!("InaccessiblePaths=-{}", layout::JOB_CREDENTIALS_DIR),
        format!("RuntimeMaxSec={runtime}"),
        "TimeoutStopSec=5".to_owned(),
        memory.to_owned(),
        "MemorySwapMax=0".to_owned(),
        "TasksMax=32".to_owned(),
        provision::JOB_CPU_WEIGHT.to_owned(),
        match action.output() {
            None => "StandardOutput=null".to_owned(),
            Some(output) => format!("StandardOutput=truncate:{output}"),
        },
    ];
    if let WorkerAction::Backup { .. }
    | WorkerAction::BackupApp { .. }
    | WorkerAction::BackupAppPg { .. }
    | WorkerAction::BackupAppMariadb { .. } = action
    {
        // Restic's temporary pack files: the one writable path, the site's
        // own tmp directory, which also holds the dump it reads.
        properties.push(format!(
            "ReadWritePaths={}/{account}/tmp",
            layout::SITES_ROOT
        ));
    }
    if let (WorkerAction::Restore { .. }, Some(tmp)) = (action, &probe_tmp) {
        // The restored tree: the one writable path, the probe's tmp.
        properties.push(format!("ReadWritePaths={tmp}"));
        // D-034 (W378 b4): the page cache of a large restored file counts
        // against the unit. A 1,900 MiB file reached MemoryMax= and the
        // fetch was OOM-killed. Above MemoryHigh= the kernel throttles the
        // writer and reclaims, so the unit stays below MemoryMax=.
        properties.push(RESTORE_MEMORY_HIGH.to_owned());
    }
    if let (WorkerAction::CloneRestore { .. } | WorkerAction::SiteRestore { .. }, Some(tmp)) =
        (action, &clone_tmp)
    {
        // The restored tree: the one writable path, the target's own tmp.
        properties.push(format!("ReadWritePaths={tmp}"));
        properties.push(RESTORE_MEMORY_HIGH.to_owned());
    }
    properties.extend(credentials.iter().cloned());
    let mut args = vec![
        "--unit".to_owned(),
        unit.to_owned(),
        "--wait".to_owned(),
        "--quiet".to_owned(),
        "--collect".to_owned(),
    ];
    for property in properties {
        args.extend(["--property".to_owned(), property]);
    }
    args.extend([
        "--".to_owned(),
        format!("{}/{}", layout::JOB_BIN_DIR, crate::manifest::WORKER),
        action.name().to_owned(),
        site.as_str().to_owned(),
        policy_digest.as_str().to_owned(),
    ]);
    match action {
        WorkerAction::SnapshotTag { operation, .. }
        | WorkerAction::Backup { operation, .. }
        | WorkerAction::BackupApp { operation, .. }
        | WorkerAction::BackupAppPg { operation, .. }
        | WorkerAction::BackupAppMariadb { operation, .. } => {
            args.push(operation.as_str().to_owned())
        }
        WorkerAction::Lock {
            written: Some((operation, indexes)),
            ..
        } => {
            args.extend([operation.as_str().to_owned(), indexes.as_str().to_owned()]);
        }
        WorkerAction::Manifest { snapshot, .. } => args.push(snapshot.to_owned()),
        WorkerAction::RestoreSize {
            snapshot, probe, ..
        }
        | WorkerAction::Restore { snapshot, probe } => {
            args.extend([snapshot.to_owned(), probe.to_owned()]);
        }
        WorkerAction::CloneRestoreSize {
            snapshot, account, ..
        }
        | WorkerAction::CloneRestore { snapshot, account } => {
            args.extend([snapshot.to_owned(), account.to_owned()]);
        }
        WorkerAction::SiteRestoreSize { snapshot, .. } | WorkerAction::SiteRestore { snapshot } => {
            args.extend([snapshot.to_owned(), site.account_name()]);
        }
        WorkerAction::RepositoryId
        | WorkerAction::Check
        | WorkerAction::Lock { written: None, .. } => {}
    }
    Ok(args)
}
