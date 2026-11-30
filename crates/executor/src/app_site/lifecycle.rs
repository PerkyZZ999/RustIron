//! W849 (item 79): app lifecycle actions, the app database dump and bundle paths, the SQLite restore, and the app freeze for captures.

use super::*;

/// Runs a signed `start`, `stop`, or `restart` on the app's active systemd unit(s).
pub(crate) fn run_lifecycle(
    account: &str,
    has_worker: bool,
    action: AppLifecycleAction,
) -> Result<(), ExecutorError> {
    run_lifecycle_for(account, has_worker, None, action)
}

/// W659 (D-102): runs a signed lifecycle action respecting topology (`static_spa`
/// has no daemon), dual-SSR frontend unit, and active blue/green slot.
pub(crate) fn run_lifecycle_for(
    account: &str,
    has_worker: bool,
    spec: Option<&AppFullstackSpec>,
    action: AppLifecycleAction,
) -> Result<(), ExecutorError> {
    if spec.map(|s| s.topology) == Some(AppTopology::StaticSpa) {
        return Err(ExecutorError::BindingDenied);
    }
    let slot = spec.map_or(AppSlot::A, |s| s.active_slot);
    let verb = action.as_str();
    let app_unit = backend_unit_for_slot(account, slot);
    provision::output("/usr/bin/systemctl", &[verb, "--", &app_unit])?;
    if spec.map(|s| s.topology) == Some(AppTopology::FullstackDualSsr) {
        let web_unit = web_unit_for_slot(account, slot);
        provision::output("/usr/bin/systemctl", &[verb, "--", &web_unit])?;
    }
    if has_worker {
        let worker_unit = format!("rustiron-app-worker@{account}.service");
        provision::output("/usr/bin/systemctl", &[verb, "--", &worker_unit])?;
    }
    Ok(())
}

// ============================================================================
// W601 (D-096 / P30): App-data consistent SQLite online backup, marker, freeze,
// and verified restore helpers.
// ============================================================================

/// W658 (D-102 C2): returns the tmp dump file path for an app site's DB engine.
pub(crate) fn app_db_dump_path(root: &str, database: AppDatabase) -> String {
    let file = match database {
        AppDatabase::None | AppDatabase::Sqlite => crate::layout::APP_SQLITE_BUNDLE_FILE,
        AppDatabase::Mariadb => crate::layout::APP_MARIADB_DUMP_FILE,
        AppDatabase::Postgresql18 => crate::layout::APP_PG_DUMP_FILE,
    };
    format!("{root}/tmp/{file}")
}

/// W658 (D-102 C2): removes the temporary app DB dump file after capture.
pub(crate) fn remove_app_db_dump(
    layout: &SiteLayout,
    database: AppDatabase,
) -> Result<(), ExecutorError> {
    let file = match database {
        AppDatabase::None | AppDatabase::Sqlite => crate::layout::APP_SQLITE_BUNDLE_FILE,
        AppDatabase::Mariadb => crate::layout::APP_MARIADB_DUMP_FILE,
        AppDatabase::Postgresql18 => crate::layout::APP_PG_DUMP_FILE,
    };
    let path = layout.root.join("tmp").join(file);
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(ExecutorError::StepFailed),
    }
}

/// W658 (D-102 C2): prepares a consistent PostgreSQL 18 or MariaDB dump inside
/// `<site>/tmp/` owned by the site account (and relabeled) so the confined
/// restic worker can back it up alongside `data/`.
pub(crate) fn dump_app_external_db(
    layout: &SiteLayout,
    database: AppDatabase,
) -> Result<(), ExecutorError> {
    let passwd = provision::read_etc("passwd")?;
    let uid = provision::account_uid(&passwd, &layout.account).ok_or(ExecutorError::StepFailed)?;
    let dump_path = match database {
        AppDatabase::Postgresql18 => {
            let p = layout
                .root
                .join("tmp")
                .join(crate::layout::APP_PG_DUMP_FILE);
            postgres::dump_database(layout, &p, Some(uid))?;
            p
        }
        AppDatabase::Mariadb => {
            let p = layout
                .root
                .join("tmp")
                .join(crate::layout::APP_MARIADB_DUMP_FILE);
            let _ = fs::remove_file(&p);
            mariadb_dump_into(&layout.account, &p, Some(uid))?;
            p
        }
        AppDatabase::None | AppDatabase::Sqlite => return Err(ExecutorError::BindingDenied),
    };
    provision::run(
        "/usr/sbin/restorecon",
        &["-F", "--", provision::path_str(&dump_path)?],
    )
}

/// Consistent SQLite online-backup tar path inside `<site>/tmp`.
pub(crate) fn app_bundle_path(root: &str) -> String {
    format!("{root}/tmp/{}", crate::layout::APP_SQLITE_BUNDLE_FILE)
}

/// Removes the temporary SQLite online-backup bundle after snapshot+check,
/// matching [`crate::capture::remove_dump`] semantics.
pub(crate) fn remove_app_bundle(layout: &SiteLayout) -> Result<(), ExecutorError> {
    let path = layout
        .root
        .join("tmp")
        .join(crate::layout::APP_SQLITE_BUNDLE_FILE);
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(ExecutorError::StepFailed),
    }
}

/// Fixed Python 3 script run as `rs_<site>` during app `site_restore` to
/// verify `manifest.json` SHA-256 digests, refuse path traversal/symlinks,
/// remove stale `-wal`/`-shm` sidecars, and place consistent SQLite DBs into
/// the target `data/` directory.
pub(super) const SQLITE_RESTORE_PY: &str = r#"
import hashlib, json, os, pathlib, sys, tarfile

bundle = pathlib.Path(sys.argv[1])
target = pathlib.Path(sys.argv[2])
if not bundle.is_file() or bundle.is_symlink() or not target.is_dir() or target.is_symlink():
    sys.exit(2)

def safe_rel(rel: str) -> pathlib.Path:
    p = pathlib.Path(rel)
    if p.is_absolute() or not p.parts or any(part in ("", ".", "..") for part in p.parts):
        raise ValueError("unsafe path")
    return p

with tarfile.open(bundle, "r") as tf:
    names = tf.getnames()
    if "manifest.json" not in names:
        sys.exit(2)
    m = json.loads(tf.extractfile("manifest.json").read().decode())
    if m.get("schema_version") != 1 or not isinstance(m.get("databases"), list):
        sys.exit(2)
    for item in m["databases"]:
        rel = safe_rel(item["path"])
        member = tf.getmember(f"dbs/{rel.as_posix()}")
        if not member.isfile():
            sys.exit(2)
        raw = tf.extractfile(member).read()
        if len(raw) != item["bytes"] or hashlib.sha256(raw).hexdigest() != item["sha256"]:
            sys.exit(2)
        dst = target / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        for suffix in ("-wal", "-shm"):
            side = pathlib.Path(str(dst) + suffix)
            if side.exists() and not side.is_symlink():
                side.unlink()
        tmp = pathlib.Path(str(dst) + ".restore.tmp")
        tmp.write_bytes(raw)
        os.chmod(tmp, 0o600)
        os.replace(tmp, dst)
"#;

/// Confined command that creates `{root}/tmp/rustiron-app-sqlite.tar` via
/// SQLite Online Backup API as the site account (tested directly in unit tests;
/// live product captures invoke `capture-manifest app-sqlite-backup`).
#[cfg(test)]
pub(super) fn sqlite_backup_command(root: &str) -> Vec<String> {
    vec![
        "/usr/bin/python3".to_owned(),
        "-I".to_owned(),
        "-c".to_owned(),
        crate::manifest::app_sqlite::SQLITE_BACKUP_PY.to_owned(),
        format!("{root}/data"),
        app_bundle_path(root),
    ]
}

/// Confined command that reads the SQLite consistency marker across `{root}/data`
/// (tested directly in unit tests; live product captures invoke
/// `capture-manifest app-sqlite-marker`).
#[cfg(test)]
pub(super) fn sqlite_marker_command(root: &str) -> Vec<String> {
    vec![
        "/usr/bin/python3".to_owned(),
        "-I".to_owned(),
        "-c".to_owned(),
        crate::manifest::app_sqlite::SQLITE_MARKER_PY.to_owned(),
        format!("{root}/data"),
    ]
}

/// Confined command that verifies and restores SQLite databases from `bundle`
/// into `target_data_dir`.
pub(super) fn sqlite_restore_command(bundle: &str, target_data_dir: &str) -> Vec<String> {
    vec![
        "/usr/bin/python3".to_owned(),
        "-I".to_owned(),
        "-c".to_owned(),
        SQLITE_RESTORE_PY.to_owned(),
        bundle.to_owned(),
        target_data_dir.to_owned(),
    ]
}

/// Confined app-data SQLite restore helper invoked during `site_restore` for
/// P27/EmDash apps.
pub(crate) fn restore_app_sqlite(
    layout: &SiteLayout,
    facts: &AppFacts,
    bundle: &Path,
    target_data_dir: &Path,
) -> Result<(), ExecutorError> {
    let level = crate::capture::site_level(layout)?;
    let app_ctx = format!("system_u:system_r:rustiron_app_t:{level}");
    let bundle_str = bundle.to_string_lossy().into_owned();
    let target_str = target_data_dir.to_string_lossy().into_owned();
    let tmp_str = layout.root.join("tmp").to_string_lossy().into_owned();
    let cmd = sqlite_restore_command(&bundle_str, &target_str);
    let refs: Vec<&str> = cmd.iter().map(String::as_str).collect();
    run_confined_as_site(
        &layout.account,
        Some(&app_ctx),
        &[&target_str, &tmp_str],
        &[],
        facts.memory_max_mib,
        facts.tasks_max,
        false,
        &refs,
    )
}

/// D-021 option A freeze for a P27/EmDash app site: arms a 10-second unfreeze
/// timer before stopping `rustiron-app@<acct>.service` (and companion worker).
pub(crate) struct AppFreeze {
    account: String,
    has_worker: bool,
    timer: String,
}

impl AppFreeze {
    pub(crate) fn new(account: &str, has_worker: bool) -> Result<Self, ExecutorError> {
        let mut random = [0_u8; 4];
        rustix::rand::getrandom(&mut random, rustix::rand::GetRandomFlags::empty())
            .map_err(|_| ExecutorError::Unavailable)?;
        let suffix: String = random.iter().map(|b| format!("{b:02x}")).collect();
        Ok(Self {
            account: account.to_owned(),
            has_worker,
            timer: format!("rustiron-app-unfreeze-{account}-{suffix}"),
        })
    }

    fn unit_names(&self) -> Vec<String> {
        let mut units = vec![format!("rustiron-app@{}.service", self.account)];
        if self.has_worker {
            units.push(format!("rustiron-app-worker@{}.service", self.account));
        }
        units
    }

    fn active_state(unit: &str) -> Option<String> {
        provision::output(
            "/usr/bin/systemctl",
            &["show", "--property=ActiveState", "--value", "--", unit],
        )
        .ok()
        .map(|s| s.trim().to_owned())
    }

    fn units_down(&self) -> bool {
        self.unit_names().iter().all(|u| {
            matches!(
                Self::active_state(u).as_deref(),
                Some("inactive" | "failed")
            )
        })
    }

    fn timer_waiting(&self) -> bool {
        Self::active_state(&format!("{}.timer", self.timer)).as_deref() == Some("active")
    }
}

impl crate::capture::Freeze for AppFreeze {
    fn arm(&mut self) -> Result<(), ExecutorError> {
        let mut args = vec![
            "--unit".to_owned(),
            self.timer.clone(),
            format!("--on-active={}", crate::capture::FREEZE_CAP_SECS),
            "--timer-property=AccuracySec=100ms".to_owned(),
            "--quiet".to_owned(),
            "--collect".to_owned(),
            "/usr/bin/systemctl".to_owned(),
            "start".to_owned(),
        ];
        args.extend(self.unit_names());
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        provision::run("/usr/bin/systemd-run", &refs)?;
        if self.timer_waiting() {
            Ok(())
        } else {
            Err(ExecutorError::StepFailed)
        }
    }

    fn stop(&mut self) -> Result<(), ExecutorError> {
        let units = self.unit_names();
        let mut args = vec!["stop", "--"];
        args.extend(units.iter().map(String::as_str));
        provision::run("/usr/bin/systemctl", &args)?;
        if self.units_down() {
            Ok(())
        } else {
            Err(ExecutorError::StepFailed)
        }
    }

    fn held(&mut self) -> bool {
        self.units_down() && self.timer_waiting()
    }

    fn thaw(&mut self) {
        let units = self.unit_names();
        let mut args = vec!["start", "--"];
        args.extend(units.iter().map(String::as_str));
        let _ = provision::run("/usr/bin/systemctl", &args);
    }
}
