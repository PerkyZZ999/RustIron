//! W849 (item 79): the deploy steps (unpack, migrate, activate, health, rollback), database snapshots for migrations, and the blue-green cutover.

use super::*;

/// Parses an HTTP/1.x status line and accepts only `2xx` or `3xx`.
#[cfg(test)]
pub(super) fn health_status_ok(response: &str) -> bool {
    let Some(first) = response.lines().next() else {
        return false;
    };
    let mut parts = first.split_whitespace();
    let Some(version) = parts.next() else {
        return false;
    };
    let Some(code) = parts.next().and_then(|c| c.parse::<u16>().ok()) else {
        return false;
    };
    version.starts_with("HTTP/1.") && (200..400).contains(&code)
}

/// Bounded HTTP health probe against `127.0.0.1:<port><health_path>` executed
/// inside a confined transient unit as `account` with `IPAddressDeny=any` and
/// `IPAddressAllow=127.0.0.1/32` (W599-F3). This keeps `rustiron_admin_t`
/// free of `unreserved_port_t` outbound TCP connect permissions.
pub(crate) fn probe_loopback_http(
    account: &str,
    port: u16,
    health_path: &str,
) -> Result<(), ExecutorError> {
    let url = format!("http://127.0.0.1:{port}{health_path}");
    let user_prop = format!("--property=User={account}");
    let group_prop = format!("--property=Group={account}");
    let args: [&str; 17] = [
        "--wait",
        "--quiet",
        "--collect",
        &user_prop,
        &group_prop,
        "--property=NoNewPrivileges=yes",
        "--property=ProtectSystem=strict",
        "--property=ProtectHome=yes",
        "--property=PrivateTmp=yes",
        "--property=PrivateDevices=yes",
        "--property=CapabilityBoundingSet=",
        "--property=RestrictSUIDSGID=yes",
        "--property=IPAddressDeny=any",
        "--property=IPAddressAllow=127.0.0.1/32",
        "--property=RuntimeMaxSec=10",
        "--",
        "/usr/bin/curl",
    ];
    let mut full: Vec<&str> = args.to_vec();
    full.extend(["-fsS", "--max-time", "2", "-o", "/dev/null", &url]);
    for attempt in 0..HEALTH_PROBE_ATTEMPTS {
        if provision::output("/usr/bin/systemd-run", &full).is_ok() {
            return Ok(());
        }
        if attempt + 1 < HEALTH_PROBE_ATTEMPTS {
            thread::sleep(HEALTH_PROBE_PAUSE);
        }
    }
    Err(ExecutorError::StepFailed)
}

pub(super) fn switch_current_symlink(
    root: &Path,
    target: Option<&str>,
) -> Result<(), ExecutorError> {
    let current = root.join("current");
    match target {
        Some(release_id) => {
            let tmp = root.join(".current.next");
            let _ = fs::remove_file(&tmp);
            symlink(format!("releases/{release_id}"), &tmp)
                .map_err(|_| ExecutorError::StepFailed)?;
            fs::rename(&tmp, &current).map_err(|_| ExecutorError::StepFailed)
        }
        None => match fs::remove_file(&current) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(ExecutorError::StepFailed),
        },
    }
}

/// W658 (D-102 C2): snapshots an app site's MariaDB database into root-only
/// `0600` `snap_dir/pre-migrate.sql` via `--single-transaction`.
pub(super) fn snapshot_mariadb_for_migration(
    account: &str,
    snap_dir: &Path,
) -> Result<(), ExecutorError> {
    fs::create_dir_all(snap_dir).map_err(|_| ExecutorError::StepFailed)?;
    fs::set_permissions(snap_dir, fs::Permissions::from_mode(0o700))
        .map_err(|_| ExecutorError::StepFailed)?;
    let dump_path = snap_dir.join("pre-migrate.sql");
    let _ = fs::remove_file(&dump_path);
    mariadb_dump_into(account, &dump_path, None)
}

/// W675: a consistent `mariadb-dump` of `account`'s database written straight
/// into a new `O_CREAT|O_EXCL|O_NOFOLLOW` `0600` file at `path`, optionally
/// fchowned to `owner`. The dump streams through the kernel: no 1 MiB capture
/// cap, no UTF-8 requirement, and no copy in this process's memory.
pub(super) fn mariadb_dump_into(
    account: &str,
    path: &Path,
    owner: Option<u32>,
) -> Result<(), ExecutorError> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)
        .map_err(|_| ExecutorError::StepFailed)?;
    if let Some(uid) = owner {
        // W663-E2: fchown the descriptor; the folder may be site-writable.
        rustix::fs::fchown(
            &file,
            Some(rustix::process::Uid::from_raw(uid)),
            Some(rustix::process::Gid::from_raw(uid)),
        )
        .map_err(|_| ExecutorError::StepFailed)?;
    }
    let written = file
        .try_clone()
        .map_err(|_| ExecutorError::StepFailed)
        .and_then(|sink| {
            provision::run_streaming(
                "/usr/bin/mariadb-dump",
                &[
                    "--socket",
                    provision::DB_SOCKET,
                    "--single-transaction",
                    "--routines",
                    "--triggers",
                    "--add-drop-table",
                    "--",
                    account,
                ],
                &[],
                None,
                Some(sink),
            )
        })
        .and_then(|()| file.sync_all().map_err(|_| ExecutorError::StepFailed));
    if written.is_err() {
        let _ = fs::remove_file(path);
    }
    written
}

/// W658 (D-102 C2): restores a root-only pre-migration MariaDB SQL snapshot.
pub(super) fn restore_mariadb_snapshot(
    account: &str,
    snap_dir: &Path,
) -> Result<(), ExecutorError> {
    let dump_path = snap_dir.join("pre-migrate.sql");
    let (file, _) =
        open_regular_nofollow(&dump_path, Some(0), true).map_err(|_| ExecutorError::StepFailed)?;
    // W675: the verified root-owned snapshot is the client's stdin, unbuffered.
    provision::run_streaming(
        provision::MARIADB,
        &["--batch", "--socket", provision::DB_SOCKET, account],
        &[],
        Some(file),
        None,
    )
}

/// Runs one journaled step of an open `app_deploy` across all 4 D-102
/// topologies (`static_spa`, `backend_api`, `fullstack_split`,
/// `fullstack_dual_ssr`) and optional blue/green standby cutover.
pub(crate) fn run_deploy_step(
    step: AppReleaseStep,
    layout: &SiteLayout,
    facts: &AppFacts,
    spec: Option<&AppFullstackSpec>,
    release: &AppRelease,
    previous_release_id: Option<&str>,
    blue_green_cutover: bool,
) -> Result<(), ExecutorError> {
    let d = Deploy::new(
        layout,
        facts,
        spec,
        release,
        previous_release_id,
        blue_green_cutover,
    );
    match step {
        AppReleaseStep::Unpack => deploy_unpack(&d),
        AppReleaseStep::Migrate => deploy_migrate(&d),
        AppReleaseStep::Activate => deploy_activate(&d),
        AppReleaseStep::Health => deploy_health(&d),
        AppReleaseStep::Rollback => deploy_rollback(&d),
    }
}

/// The values every `app_deploy` step derives from its release (W701).
pub(super) struct Deploy<'a> {
    layout: &'a SiteLayout,
    facts: &'a AppFacts,
    spec: Option<&'a AppFullstackSpec>,
    release: &'a AppRelease,
    previous_release_id: Option<&'a str>,
    blue_green_cutover: bool,
    database: AppDatabase,
    is_static: bool,
    current_slot: AppSlot,
    target_slot: AppSlot,
    is_dual_ssr: bool,
    release_dir: PathBuf,
    release_str: String,
    data_dir: PathBuf,
    data_str: String,
    tmp_dir: PathBuf,
    tmp_str: String,
    target_app_unit: String,
    target_web_unit: String,
    current_app_unit: String,
    current_web_unit: String,
    worker_unit: String,
}

impl<'a> Deploy<'a> {
    fn new(
        layout: &'a SiteLayout,
        facts: &'a AppFacts,
        spec: Option<&'a AppFullstackSpec>,
        release: &'a AppRelease,
        previous_release_id: Option<&'a str>,
        blue_green_cutover: bool,
    ) -> Self {
        let database = spec.map_or(AppDatabase::Sqlite, |s| s.database);
        let topology = spec.map_or(AppTopology::BackendApi, |s| s.topology);
        let is_static = topology == AppTopology::StaticSpa;
        let current_slot = spec.map_or(AppSlot::A, |s| s.active_slot);
        let target_slot = if blue_green_cutover && spec.is_some_and(|s| s.blue_green) {
            current_slot.opposite()
        } else {
            current_slot
        };
        let release_dir = layout.root.join("releases").join(&release.release_id);
        let release_str = release_dir.to_string_lossy().into_owned();
        let data_dir = layout.root.join("data");
        let data_str = data_dir.to_string_lossy().into_owned();
        let tmp_dir = layout.root.join("tmp");
        let tmp_str = tmp_dir.to_string_lossy().into_owned();
        let target_app_unit = backend_unit_for_slot(&layout.account, target_slot);
        let target_web_unit = web_unit_for_slot(&layout.account, target_slot);
        let current_app_unit = backend_unit_for_slot(&layout.account, current_slot);
        let current_web_unit = web_unit_for_slot(&layout.account, current_slot);
        let worker_unit = format!("rustiron-app-worker@{}.service", layout.account);
        let is_dual_ssr = topology == AppTopology::FullstackDualSsr;
        Self {
            layout,
            facts,
            spec,
            release,
            previous_release_id,
            blue_green_cutover,
            database,
            is_static,
            current_slot,
            target_slot,
            is_dual_ssr,
            release_dir,
            release_str,
            data_dir,
            data_str,
            tmp_dir,
            tmp_str,
            target_app_unit,
            target_web_unit,
            current_app_unit,
            current_web_unit,
            worker_unit,
        }
    }
}

/// The `unpack` step of [`run_deploy_step`].
pub(super) fn deploy_unpack(d: &Deploy<'_>) -> Result<(), ExecutorError> {
    let layout = d.layout;
    let facts = d.facts;
    let spec = d.spec;
    let release = d.release;
    let release_dir = &d.release_dir;
    let release_str = &d.release_str;
    let tmp_dir = &d.tmp_dir;
    let tmp_str = &d.tmp_str;
    let (bundle, entries) = verify_intake(
        Path::new(crate::layout::APP_INTAKE_DIR),
        release,
        facts,
        spec,
        &layout.root,
    )?;
    let passwd = provision::read_etc("passwd")?;
    let uid = provision::account_uid(&passwd, &layout.account).ok_or(ExecutorError::StepFailed)?;
    if release_dir.exists() {
        return Err(ExecutorError::PreconditionChanged);
    }
    fs::create_dir(release_dir).map_err(|_| ExecutorError::StepFailed)?;
    // W663: fchown through a no-follow descriptor; releases/ is site-owned.
    let release_fd = rustix::fs::open(
        release_dir,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|_| ExecutorError::StepFailed)?;
    rustix::fs::fchown(
        &release_fd,
        Some(rustix::process::Uid::from_raw(uid)),
        Some(rustix::process::Gid::from_raw(uid)),
    )
    .map_err(|_| ExecutorError::StepFailed)?;
    let staged_bundle = tmp_dir.join(format!("bundle-{}.tar.gz", release.release_id));
    // W663-E1: tmp/ is writable by the site, so a planted symlink or file
    // here must never be followed: unlink the name, then create it
    // O_EXCL|O_NOFOLLOW and fchown the new file.
    let _ = fs::remove_file(&staged_bundle);
    let (mut bundle_file, _) = open_regular_nofollow(&bundle, Some(0), false)?;
    copy_verified_file(&mut bundle_file, &staged_bundle, 0o600, Some(uid))?;
    let level = crate::capture::site_level(layout)?;
    let unpack_ctx = format!("system_u:system_r:rustiron_unpack_t:{level}");
    let staged_str = staged_bundle.to_string_lossy().into_owned();
    let unpack_res = run_confined_as_site(
        &layout.account,
        Some(&unpack_ctx),
        &[release_str, tmp_str],
        &[],
        facts.memory_max_mib,
        facts.tasks_max,
        false,
        &[
            "/usr/bin/tar",
            "-xzf",
            &staged_str,
            "-C",
            release_str,
            "--no-same-owner",
            "--no-same-permissions",
        ],
    );
    let _ = fs::remove_file(&staged_bundle);
    unpack_res?;
    verify_unpacked_tree(release_dir, &entries, release.total_bytes)?;
    provision::output("/usr/bin/chmod", &["-R", "a-w", "--", release_str])?;
    provision::run("/usr/sbin/restorecon", &["-R", "--", release_str])
}

/// The `migrate` step of [`run_deploy_step`].
pub(super) fn deploy_migrate(d: &Deploy<'_>) -> Result<(), ExecutorError> {
    let layout = d.layout;
    let facts = d.facts;
    let release = d.release;
    let blue_green_cutover = d.blue_green_cutover;
    let database = d.database;
    let is_static = d.is_static;
    let is_dual_ssr = d.is_dual_ssr;
    let release_dir = &d.release_dir;
    let data_dir = &d.data_dir;
    let data_str = &d.data_str;
    let tmp_dir = &d.tmp_dir;
    let tmp_str = &d.tmp_str;
    let current_app_unit = &d.current_app_unit;
    let current_web_unit = &d.current_web_unit;
    let worker_unit = &d.worker_unit;
    if is_static {
        return Err(ExecutorError::BindingDenied);
    }
    let migration = release
        .migration_entrypoint
        .as_deref()
        .ok_or(ExecutorError::BindingDenied)?;
    let bin = verify_runtime_binary(release.runtime)?;
    let env_arg = runtime_env_arg(release.runtime, &layout.root);
    let snap_dir = tmp_dir.join(format!("pre-migrate-{}", release.release_id));
    let passwd = provision::read_etc("passwd")?;
    let uid = provision::account_uid(&passwd, &layout.account).ok_or(ExecutorError::StepFailed)?;
    // Stop running units before SQLite WAL snapshot (or non-blue-green
    // migration); for MariaDB/PostgreSQL 18 blue/green cutover, online
    // consistent dumps keep the live slot serving.
    if !blue_green_cutover || database == AppDatabase::Sqlite {
        systemctl_best_effort(&["stop"], current_app_unit);
        if is_dual_ssr {
            systemctl_best_effort(&["stop"], current_web_unit);
        }
        if facts.worker_entrypoint.is_some() {
            systemctl_best_effort(&["stop"], worker_unit);
        }
    }
    match database {
        AppDatabase::Sqlite => snapshot_sqlite_for_migration(data_dir, &snap_dir, uid)?,
        AppDatabase::Mariadb => {
            snapshot_mariadb_for_migration(&layout.account, &snap_dir)?;
        }
        AppDatabase::Postgresql18 => {
            fs::create_dir_all(&snap_dir).map_err(|_| ExecutorError::StepFailed)?;
            fs::set_permissions(&snap_dir, fs::Permissions::from_mode(0o700))
                .map_err(|_| ExecutorError::StepFailed)?;
            postgres::dump_database(layout, &snap_dir.join("pre-migrate.dump"), None)?;
        }
        AppDatabase::None => {}
    }
    let level = crate::capture::site_level(layout)?;
    let domain = app_selinux_domain(database);
    let app_ctx = format!("system_u:system_r:{domain}:{level}");
    let allow_loopback_db = matches!(database, AppDatabase::Mariadb | AppDatabase::Postgresql18);
    let root_str = layout.root.to_string_lossy().into_owned();
    let script_path = release_dir.join(migration).to_string_lossy().into_owned();
    run_confined_as_site(
        &layout.account,
        Some(&app_ctx),
        &[data_str, tmp_str],
        &[
            ("RUSTIRON_APP_DATA", data_str),
            ("RUSTIRON_APP_ROOT", &root_str),
            ("RUSTIRON_SITE_ACCOUNT", &layout.account),
        ],
        facts.memory_max_mib,
        facts.tasks_max,
        allow_loopback_db,
        &[bin, &env_arg, &script_path],
    )
}

/// The `activate` step of [`run_deploy_step`].
pub(super) fn deploy_activate(d: &Deploy<'_>) -> Result<(), ExecutorError> {
    let layout = d.layout;
    let facts = d.facts;
    let spec = d.spec;
    let release = d.release;
    let blue_green_cutover = d.blue_green_cutover;
    let database = d.database;
    let is_static = d.is_static;
    let target_slot = d.target_slot;
    let is_dual_ssr = d.is_dual_ssr;
    let data_str = &d.data_str;
    let target_app_unit = &d.target_app_unit;
    let target_web_unit = &d.target_web_unit;
    let worker_unit = &d.worker_unit;
    if is_static {
        switch_current_symlink(&layout.root, Some(&release.release_id))?;
        return Ok(());
    }
    let bin = verify_runtime_binary(release.runtime)?;
    let level = crate::capture::site_level(layout)?;
    let target_port = backend_port_for_slot(facts, spec, target_slot)?;
    let release_subpath = if blue_green_cutover {
        format!("releases/{}", release.release_id)
    } else {
        "current".to_owned()
    };
    let dropin = render_app_slot_dropin(
        &layout.root,
        facts,
        bin,
        &level,
        database,
        target_port,
        &release_subpath,
    );
    write_dropin(
        backend_prefix_for_slot(target_slot),
        &layout.account,
        &dropin,
    )?;
    if is_dual_ssr {
        let s = spec.ok_or(ExecutorError::BindingDenied)?;
        let fe_rt = s.frontend_runtime.ok_or(ExecutorError::BindingDenied)?;
        let fe_bin = verify_runtime_binary(fe_rt)?;
        let fe_port = frontend_port_for_slot(s, target_slot)?;
        let web_dropin = render_web_slot_dropin(
            &layout.root,
            facts,
            s,
            fe_bin,
            &level,
            fe_port,
            &release_subpath,
        )?;
        write_dropin(
            web_prefix_for_slot(target_slot),
            &layout.account,
            &web_dropin,
        )?;
    }
    if !blue_green_cutover && let Some(worker) = facts.worker_entrypoint.as_deref() {
        let worker_dropin =
            render_worker_dropin(&layout.root, facts, worker, bin, &level, database);
        write_dropin(
            crate::layout::SITE_APP_WORKER_UNIT_PREFIX,
            &layout.account,
            &worker_dropin,
        )?;
    }
    provision::run("/usr/sbin/restorecon", &["-R", "--", data_str])?;
    provision::output("/usr/bin/systemctl", &["daemon-reload"])?;
    if !blue_green_cutover {
        switch_current_symlink(&layout.root, Some(&release.release_id))?;
    }
    provision::output("/usr/bin/systemctl", &["enable", "--", target_app_unit])?;
    provision::output("/usr/bin/systemctl", &["restart", "--", target_app_unit])?;
    if is_dual_ssr {
        provision::output("/usr/bin/systemctl", &["enable", "--", target_web_unit])?;
        provision::output("/usr/bin/systemctl", &["restart", "--", target_web_unit])?;
    }
    if !blue_green_cutover && facts.worker_entrypoint.is_some() {
        provision::output("/usr/bin/systemctl", &["enable", "--", worker_unit])?;
        provision::output("/usr/bin/systemctl", &["restart", "--", worker_unit])?;
    }
    Ok(())
}

/// The `health` step of [`run_deploy_step`].
pub(super) fn deploy_health(d: &Deploy<'_>) -> Result<(), ExecutorError> {
    let layout = d.layout;
    let facts = d.facts;
    let spec = d.spec;
    let release = d.release;
    let blue_green_cutover = d.blue_green_cutover;
    let is_static = d.is_static;
    let target_slot = d.target_slot;
    let is_dual_ssr = d.is_dual_ssr;
    let target_app_unit = &d.target_app_unit;
    let target_web_unit = &d.target_web_unit;
    let worker_unit = &d.worker_unit;
    if is_static {
        let dir = spec
            .and_then(|s| s.frontend_dir.as_deref())
            .ok_or(ExecutorError::StepFailed)?;
        let index_path = layout.root.join("current").join(dir).join("index.html");
        let meta = fs::metadata(&index_path).map_err(|_| ExecutorError::StepFailed)?;
        return if meta.is_file() {
            Ok(())
        } else {
            Err(ExecutorError::StepFailed)
        };
    }
    let state = provision::output("/usr/bin/systemctl", &["is-active", "--", target_app_unit])?;
    if state.trim() != "active" {
        return Err(ExecutorError::StepFailed);
    }
    if is_dual_ssr {
        let wstate =
            provision::output("/usr/bin/systemctl", &["is-active", "--", target_web_unit])?;
        if wstate.trim() != "active" {
            return Err(ExecutorError::StepFailed);
        }
    }
    if !blue_green_cutover && facts.worker_entrypoint.is_some() {
        let wstate = provision::output("/usr/bin/systemctl", &["is-active", "--", worker_unit])?;
        if wstate.trim() != "active" {
            return Err(ExecutorError::StepFailed);
        }
    }
    let target_port = backend_port_for_slot(facts, spec, target_slot)?;
    probe_loopback_http(&layout.account, target_port, &release.health_path)?;
    if is_dual_ssr {
        let s = spec.ok_or(ExecutorError::BindingDenied)?;
        let fe_port = frontend_port_for_slot(s, target_slot)?;
        probe_loopback_http(&layout.account, fe_port, "/")?;
    }
    Ok(())
}

/// The `rollback` step of [`run_deploy_step`].
pub(super) fn deploy_rollback(d: &Deploy<'_>) -> Result<(), ExecutorError> {
    let layout = d.layout;
    let facts = d.facts;
    let spec = d.spec;
    let release = d.release;
    let previous_release_id = d.previous_release_id;
    let blue_green_cutover = d.blue_green_cutover;
    let database = d.database;
    let is_static = d.is_static;
    let current_slot = d.current_slot;
    let is_dual_ssr = d.is_dual_ssr;
    let data_dir = &d.data_dir;
    let data_str = &d.data_str;
    let tmp_dir = &d.tmp_dir;
    let target_app_unit = &d.target_app_unit;
    let target_web_unit = &d.target_web_unit;
    let current_app_unit = &d.current_app_unit;
    let current_web_unit = &d.current_web_unit;
    let worker_unit = &d.worker_unit;
    if is_static {
        return switch_current_symlink(&layout.root, previous_release_id);
    }
    if blue_green_cutover {
        // Standby slot failed; stop it and keep the live slot untouched.
        systemctl_best_effort(&["stop"], target_app_unit);
        if is_dual_ssr {
            systemctl_best_effort(&["stop"], target_web_unit);
        }
    } else {
        switch_current_symlink(&layout.root, previous_release_id)?;
    }
    if release.migration_entrypoint.is_some() {
        let snap_dir = tmp_dir.join(format!("pre-migrate-{}", release.release_id));
        let passwd = provision::read_etc("passwd")?;
        let uid =
            provision::account_uid(&passwd, &layout.account).ok_or(ExecutorError::StepFailed)?;
        match database {
            AppDatabase::Sqlite => {
                restore_sqlite_snapshot(&snap_dir, data_dir, Some(uid))?;
                provision::run("/usr/sbin/restorecon", &["-R", "--", data_str])?;
            }
            AppDatabase::Mariadb => restore_mariadb_snapshot(&layout.account, &snap_dir)?,
            AppDatabase::Postgresql18 => {
                postgres::restore_database(layout, &snap_dir.join("pre-migrate.dump"))?;
            }
            AppDatabase::None => {}
        }
    }
    if blue_green_cutover {
        // Live slot stayed active (or re-verify it if SQLite migration paused it).
        if database == AppDatabase::Sqlite && previous_release_id.is_some() {
            provision::output("/usr/bin/systemctl", &["restart", "--", current_app_unit])?;
            if is_dual_ssr {
                provision::output("/usr/bin/systemctl", &["restart", "--", current_web_unit])?;
            }
            if facts.worker_entrypoint.is_some() {
                provision::output("/usr/bin/systemctl", &["restart", "--", worker_unit])?;
            }
        }
        if previous_release_id.is_some() {
            let live_port = backend_port_for_slot(facts, spec, current_slot)?;
            probe_loopback_http(&layout.account, live_port, &facts.health_path)?;
        }
        return Ok(());
    }
    if previous_release_id.is_some() {
        provision::output("/usr/bin/systemctl", &["restart", "--", current_app_unit])?;
        if is_dual_ssr {
            provision::output("/usr/bin/systemctl", &["restart", "--", current_web_unit])?;
        }
        if facts.worker_entrypoint.is_some() {
            provision::output("/usr/bin/systemctl", &["restart", "--", worker_unit])?;
        }
        let live_port = backend_port_for_slot(facts, spec, current_slot)?;
        probe_loopback_http(&layout.account, live_port, &facts.health_path)
    } else {
        systemctl_best_effort(&["stop"], current_app_unit);
        if is_dual_ssr {
            systemctl_best_effort(&["stop"], current_web_unit);
        }
        if facts.worker_entrypoint.is_some() {
            systemctl_best_effort(&["stop"], worker_unit);
        }
        Ok(())
    }
}

/// W659 (D-102): completes a verified blue/green cutover AFTER Caddy has
/// atomically switched traffic to the new active slot: updates `<site>/current`
/// for static assets and workers, stops the drained previous slot unit(s), and
/// restarts any companion background worker.
pub(crate) fn finish_blue_green_cutover(
    layout: &SiteLayout,
    facts: &AppFacts,
    spec: &AppFullstackSpec,
    release_id: &str,
    drained_slot: AppSlot,
) -> Result<(), ExecutorError> {
    switch_current_symlink(&layout.root, Some(release_id))?;
    let old_app_unit = backend_unit_for_slot(&layout.account, drained_slot);
    systemctl_best_effort(&["disable", "--now"], &old_app_unit);
    if spec.topology == AppTopology::FullstackDualSsr {
        let old_web_unit = web_unit_for_slot(&layout.account, drained_slot);
        systemctl_best_effort(&["disable", "--now"], &old_web_unit);
    }
    if let Some(worker) = facts.worker_entrypoint.as_deref() {
        let bin = verify_runtime_binary(facts.runtime)?;
        let level = crate::capture::site_level(layout)?;
        let worker_dropin =
            render_worker_dropin(&layout.root, facts, worker, bin, &level, spec.database);
        write_dropin(
            crate::layout::SITE_APP_WORKER_UNIT_PREFIX,
            &layout.account,
            &worker_dropin,
        )?;
        provision::output("/usr/bin/systemctl", &["daemon-reload"])?;
        let worker_unit = format!("rustiron-app-worker@{}.service", layout.account);
        provision::output("/usr/bin/systemctl", &["enable", "--", &worker_unit])?;
        provision::output("/usr/bin/systemctl", &["restart", "--", &worker_unit])?;
    }
    Ok(())
}

/// W873 (item 115): a `systemctl` stop or disable that must not end the step (a unit
/// that is already stopped, or the rollback that follows). A failure is no longer
/// silent: it writes one line naming the action and the unit.
fn systemctl_best_effort(action: &[&str], unit: &str) {
    let mut arguments: Vec<&str> = action.to_vec();
    arguments.extend(["--", unit]);
    if provision::output("/usr/bin/systemctl", &arguments).is_err() {
        eprintln!(
            "{}",
            serde_json::json!({
                "scope": "app_unit_best_effort",
                "action": action.join(" "),
                "unit": unit,
                "outcome": "failed",
            })
        );
    }
}
