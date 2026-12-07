//! W598 (P27 Slice 3, D-099): confined modern app hosting runtime for
//! Node.js (`node_22_v1`) and Bun (`bun_1_v1`) sites.
//!
//! Every Rustiron-owned path is derived strictly from [`crate::layout`] and
//! [`SiteLayout`]. No package manager (`npm`/`bun install`) or user script
//! ever executes as root: unpacking and migrations run in confined transient
//! systemd units as `rs_<site_id>` with `PrivateNetwork=yes`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, symlink},
    path::{Path, PathBuf},
    thread,
    time::Duration,
};

use rustiron_contracts::approval::{
    AppDatabase, AppLifecycleAction, AppRuntime, AppTopology, MAX_APP_RELEASE_BYTES,
    MAX_APP_RELEASE_FILES, MAX_APP_RELEASE_MANIFEST_BYTES, valid_manifest_path,
};
use rustiron_journal::{
    AppFacts, AppFullstackSpec, AppRelease, AppReleaseStep, AppSlot, ProvisionStep,
};
use sha2::{Digest, Sha256};

mod deploy;
mod intake;
mod lifecycle;

// W849: items moved into the phase modules keep their `app_site::` paths.
#[cfg(test)]
use deploy::health_status_ok;
use deploy::mariadb_dump_into;
pub(crate) use deploy::{finish_blue_green_cutover, probe_loopback_http, run_deploy_step};
use intake::{
    copy_verified_file, open_regular_nofollow, restore_sqlite_snapshot, run_confined_as_site,
    snapshot_sqlite_for_migration, verify_intake, verify_unpacked_tree,
};
#[cfg(test)]
use intake::{parse_manifest, sha256_file, verify_env_keys_present, verify_manifest_entrypoints};
pub(crate) use lifecycle::{
    AppFreeze, app_bundle_path, app_db_dump_path, dump_app_external_db, remove_app_bundle,
    remove_app_db_dump, restore_app_sqlite, run_lifecycle, run_lifecycle_for,
};
#[cfg(test)]
use lifecycle::{sqlite_backup_command, sqlite_marker_command, sqlite_restore_command};

use crate::{
    ExecutorError, files, postgres,
    provision::{self, SiteLayout},
};

/// Recorded Recipe step name for a P27 app site.
pub(crate) const APP_RECIPE: &str = "app_v1";

/// Maximum size of a `private/app.env` file inspected for key presence (64 KiB).
const MAX_ENV_FILE_BYTES: u64 = 64 * 1024;
/// Startup grace attempts for the loopback HTTP health probe (16 x 250ms = 4.0s;
/// accommodates cold-start migrations of real EmDash 1.6.0 releases while keeping
/// failed health + rollback bounded).
const HEALTH_PROBE_ATTEMPTS: usize = 16;
const HEALTH_PROBE_PAUSE: Duration = Duration::from_millis(250);

/// Pinned host runtime binary for each closed `AppRuntime` profile.
pub(crate) const fn runtime_binary(runtime: AppRuntime) -> &'static str {
    match runtime {
        AppRuntime::Node22V1 => "/usr/bin/node",
        AppRuntime::Bun1V1 => "/usr/local/bin/bun",
        AppRuntime::StaticV1 => "",
    }
}

/// Trusted parent directory that a pinned runtime binary (and any symlink
/// target such as AlmaLinux 10 AppStream `/usr/bin/node -> node-22`) must stay
/// inside.
const fn runtime_trusted_dir(runtime: AppRuntime) -> &'static str {
    match runtime {
        AppRuntime::Node22V1 => "/usr/bin",
        AppRuntime::Bun1V1 => "/usr/local/bin",
        AppRuntime::StaticV1 => "",
    }
}

/// Runtime CLI argument that loads `private/app.env` inside the site account's
/// own process so PID 1 (`init_t:s0`) never reads MCS-labeled tenant secrets
/// (W599-F2).
fn runtime_env_arg(runtime: AppRuntime, root: &Path) -> String {
    let env_path = root.join("private").join("app.env");
    let env_str = env_path.to_string_lossy();
    match runtime {
        AppRuntime::Node22V1 => format!("--env-file-if-exists={env_str}"),
        AppRuntime::Bun1V1 => format!("--env-file={env_str}"),
        AppRuntime::StaticV1 => String::new(),
    }
}

/// W658 (D-102 Decision C2): returns the least-privilege MCS-constrained
/// SELinux domain for an app site's enrolled database engine.
///
/// - `none` / `sqlite` -> `rustiron_app_t` (zero outbound TCP connect).
/// - `mariadb` -> `rustiron_app_mariadb_t` (only MariaDB socket + 3306).
/// - `postgresql_18` -> `rustiron_app_pg_t` (only PostgreSQL socket + 5432).
pub(crate) const fn app_selinux_domain(database: AppDatabase) -> &'static str {
    match database {
        AppDatabase::None | AppDatabase::Sqlite => "rustiron_app_t",
        AppDatabase::Mariadb => "rustiron_app_mariadb_t",
        AppDatabase::Postgresql18 => "rustiron_app_pg_t",
    }
}

/// Whether an app site journals `step` done without host PHP/database effects.
///
/// `PhpUnits` is always skipped for modern apps. `Database` and `Credentials`
/// are skipped only for `none`/`sqlite`; `mariadb` and `postgresql_18` run
/// database provisioning and `private/app.env` credential writing.
pub(crate) fn skips(step: ProvisionStep, database: AppDatabase) -> bool {
    match step {
        ProvisionStep::PhpUnits => true,
        ProvisionStep::Database | ProvisionStep::Credentials => {
            matches!(database, AppDatabase::None | AppDatabase::Sqlite)
        }
        _ => false,
    }
}

/// W658 (D-102 C2): runs `ProvisionStep::Database` for a MariaDB or
/// PostgreSQL 18 modern app site, returning the generated password kept only
/// in memory until `ProvisionStep::Credentials`.
pub(crate) fn run_database_step(
    layout: &SiteLayout,
    database: AppDatabase,
) -> Result<String, ExecutorError> {
    match database {
        AppDatabase::Mariadb => provision::create_database(layout).map(|(_, secret)| secret),
        AppDatabase::Postgresql18 => {
            postgres::create_database_and_role(layout).map(|(_, secret)| secret)
        }
        AppDatabase::None | AppDatabase::Sqlite => Err(ExecutorError::BindingDenied),
    }
}

/// W658 (D-102 C2): runs `ProvisionStep::Credentials` for a MariaDB or
/// PostgreSQL 18 modern app site, writing `private/app.env` (`0400`) with
/// `DATABASE_URL` (plus `private/db.cnf` for MariaDB) and verifying live login.
pub(crate) fn run_credentials_step(
    layout: &SiteLayout,
    database: AppDatabase,
    password: &str,
) -> Result<(), ExecutorError> {
    let passwd = provision::read_etc("passwd")?;
    let uid = provision::account_uid(&passwd, &layout.account).ok_or(ExecutorError::StepFailed)?;
    let private = layout.root.join("private");
    let private_dir = files::open_traversable_directory(&private, uid)?;
    match database {
        AppDatabase::Mariadb => {
            provision::write_credentials(layout, password)?;
            postgres::atomic_upsert_app_env_database_url(
                &private_dir,
                uid,
                AppDatabase::Mariadb,
                &layout.account,
                password,
                "prov",
                true,
            )
        }
        AppDatabase::Postgresql18 => {
            postgres::atomic_upsert_app_env_database_url(
                &private_dir,
                uid,
                AppDatabase::Postgresql18,
                &layout.account,
                password,
                "prov",
                true,
            )?;
            postgres::verify_login(
                &layout.account,
                password,
                &format!("prov-{}", layout.account),
            )
        }
        AppDatabase::None | AppDatabase::Sqlite => Err(ExecutorError::BindingDenied),
    }
}

/// Verifies the pinned host runtime binary is a root-owned, non-world-writable
/// executable regular file inside its trusted binary directory. Allows a
/// root-owned in-directory symlink such as AlmaLinux 10 `/usr/bin/node -> node-22`
/// (W599-F1) while refusing any symlink escape outside the trusted directory.
fn verify_runtime_binary(runtime: AppRuntime) -> Result<&'static str, ExecutorError> {
    let path = runtime_binary(runtime);
    let expected_dir = Path::new(runtime_trusted_dir(runtime));
    let link_meta = fs::symlink_metadata(path).map_err(|_| ExecutorError::Unavailable)?;
    if link_meta.uid() != 0 {
        return Err(ExecutorError::Unavailable);
    }
    let resolved = fs::canonicalize(path).map_err(|_| ExecutorError::Unavailable)?;
    let expected_dir_canon =
        fs::canonicalize(expected_dir).unwrap_or_else(|_| expected_dir.to_path_buf());
    if resolved.parent() != Some(expected_dir_canon.as_path()) {
        return Err(ExecutorError::Unavailable);
    }
    let meta = fs::symlink_metadata(&resolved).map_err(|_| ExecutorError::Unavailable)?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o002 != 0 || meta.mode() & 0o111 == 0 {
        return Err(ExecutorError::Unavailable);
    }
    Ok(path)
}

/// Systemd backend unit name for `account` in slot `slot`.
fn backend_unit_for_slot(account: &str, slot: AppSlot) -> String {
    match slot {
        AppSlot::A => format!("rustiron-app@{account}.service"),
        AppSlot::B => format!("rustiron-app-b@{account}.service"),
    }
}

/// Systemd backend drop-in prefix for `slot`.
pub(crate) const fn backend_prefix_for_slot(slot: AppSlot) -> &'static str {
    match slot {
        AppSlot::A => crate::layout::SITE_APP_UNIT_PREFIX,
        AppSlot::B => crate::layout::SITE_APP_B_UNIT_PREFIX,
    }
}

/// Systemd frontend SSR unit name for `account` in slot `slot` (`fullstack_dual_ssr`).
fn web_unit_for_slot(account: &str, slot: AppSlot) -> String {
    match slot {
        AppSlot::A => format!("rustiron-app-web@{account}.service"),
        AppSlot::B => format!("rustiron-app-web-b@{account}.service"),
    }
}

/// Systemd frontend SSR drop-in prefix for `slot`.
pub(crate) const fn web_prefix_for_slot(slot: AppSlot) -> &'static str {
    match slot {
        AppSlot::A => crate::layout::SITE_APP_WEB_UNIT_PREFIX,
        AppSlot::B => crate::layout::SITE_APP_WEB_B_UNIT_PREFIX,
    }
}

/// Effective backend port for `slot`.
fn backend_port_for_slot(
    facts: &AppFacts,
    spec: Option<&AppFullstackSpec>,
    slot: AppSlot,
) -> Result<u16, ExecutorError> {
    match slot {
        AppSlot::A => Ok(facts.port),
        AppSlot::B => spec
            .and_then(|s| s.standby_port)
            .ok_or(ExecutorError::BindingDenied),
    }
}

/// Effective frontend SSR port for `slot` (`fullstack_dual_ssr`).
fn frontend_port_for_slot(spec: &AppFullstackSpec, slot: AppSlot) -> Result<u16, ExecutorError> {
    match slot {
        AppSlot::A => spec.frontend_port.ok_or(ExecutorError::BindingDenied),
        AppSlot::B => spec
            .frontend_standby_port
            .ok_or(ExecutorError::BindingDenied),
    }
}

/// Deterministic systemd drop-in (`10-rustiron-app.conf`) for `rustiron-app@` or `rustiron-app-b@`.
fn render_app_slot_dropin(
    root: &Path,
    facts: &AppFacts,
    runtime_bin: &str,
    level: &str,
    database: AppDatabase,
    port: u16,
    release_subpath: &str,
) -> String {
    let root_str = root.to_string_lossy();
    let env_arg = runtime_env_arg(facts.runtime, root);
    let domain = app_selinux_domain(database);
    format!(
        "# Managed by Rustiron (D-099, C-01, D-102); do not edit by hand.\n\
         [Service]\n\
         SELinuxContext=system_u:system_r:{domain}:{level}\n\
         Environment=PORT={port} HOST=127.0.0.1 NODE_ENV=production TMPDIR={root_str}/tmp RUSTIRON_APP_DATA={root_str}/data\n\
         MemoryMax={mem}M\n\
         TasksMax={tasks}\n\
         ExecStart=\n\
         ExecStart={runtime_bin} {env_arg} {root_str}/{release_subpath}/{entry}\n",
        mem = facts.memory_max_mib,
        tasks = facts.tasks_max,
        entry = facts.entrypoint,
    )
}

/// Deterministic systemd drop-in (`10-rustiron-app.conf`) for `rustiron-app@<account>.service`.
fn render_app_dropin(
    root: &Path,
    facts: &AppFacts,
    runtime_bin: &str,
    level: &str,
    database: AppDatabase,
) -> String {
    render_app_slot_dropin(
        root,
        facts,
        runtime_bin,
        level,
        database,
        facts.port,
        "current",
    )
}

/// Deterministic systemd drop-in (`10-rustiron-app.conf`) for `rustiron-app-web@` or `rustiron-app-web-b@`
/// (`fullstack_dual_ssr`).
fn render_web_slot_dropin(
    root: &Path,
    facts: &AppFacts,
    spec: &AppFullstackSpec,
    frontend_bin: &str,
    level: &str,
    port: u16,
    release_subpath: &str,
) -> Result<String, ExecutorError> {
    let frontend_runtime = spec.frontend_runtime.ok_or(ExecutorError::BindingDenied)?;
    let frontend_entry = spec
        .frontend_entrypoint
        .as_deref()
        .ok_or(ExecutorError::BindingDenied)?;
    let root_str = root.to_string_lossy();
    let env_arg = runtime_env_arg(frontend_runtime, root);
    let domain = app_selinux_domain(spec.database);
    Ok(format!(
        "# Managed by Rustiron (D-102 fullstack_dual_ssr); do not edit by hand.\n\
         [Service]\n\
         SELinuxContext=system_u:system_r:{domain}:{level}\n\
         Environment=PORT={port} HOST=127.0.0.1 NODE_ENV=production TMPDIR={root_str}/tmp RUSTIRON_APP_DATA={root_str}/data\n\
         MemoryMax={mem}M\n\
         TasksMax={tasks}\n\
         ExecStart=\n\
         ExecStart={frontend_bin} {env_arg} {root_str}/{release_subpath}/{frontend_entry}\n",
        mem = facts.memory_max_mib,
        tasks = facts.tasks_max,
    ))
}

/// Deterministic systemd drop-in (`10-rustiron-app.conf`) for `rustiron-app-worker@<account>.service`.
fn render_worker_dropin(
    root: &Path,
    facts: &AppFacts,
    worker_entrypoint: &str,
    runtime_bin: &str,
    level: &str,
    database: AppDatabase,
) -> String {
    let root_str = root.to_string_lossy();
    let env_arg = runtime_env_arg(facts.runtime, root);
    let domain = app_selinux_domain(database);
    format!(
        "# Managed by Rustiron (D-099, C-01, D-102); do not edit by hand.\n\
         [Service]\n\
         SELinuxContext=system_u:system_r:{domain}:{level}\n\
         Environment=NODE_ENV=production TMPDIR={root_str}/tmp RUSTIRON_APP_DATA={root_str}/data\n\
         MemoryMax={mem}M\n\
         TasksMax={tasks}\n\
         ExecStart=\n\
         ExecStart={runtime_bin} {env_arg} {root_str}/current/{worker_entrypoint}\n",
        mem = facts.memory_max_mib,
        tasks = facts.tasks_max,
    )
}

/// Writes `content` to `<dropin_dir>/10-rustiron-app.conf` with mode `0644`.
fn write_dropin(prefix: &str, account: &str, content: &str) -> Result<(), ExecutorError> {
    let dir = PathBuf::from(format!("{prefix}{account}.service.d"));
    fs::create_dir_all(&dir).map_err(|_| ExecutorError::StepFailed)?;
    let path = dir.join("10-rustiron-app.conf");
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .open(&path)
        .map_err(|_| ExecutorError::StepFailed)?;
    file.write_all(content.as_bytes())
        .map_err(|_| ExecutorError::StepFailed)?;
    file.sync_all().map_err(|_| ExecutorError::StepFailed)
}

/// Runs the `Recipe` or `Verify` step of an `app_provision`.
pub(crate) fn run_provision_step(
    step: ProvisionStep,
    layout: &SiteLayout,
    facts: &AppFacts,
    spec: Option<&AppFullstackSpec>,
) -> Result<(), ExecutorError> {
    let database = spec.map_or(AppDatabase::Sqlite, |s| s.database);
    let topology = spec.map_or(AppTopology::BackendApi, |s| s.topology);
    let is_static = topology == AppTopology::StaticSpa;
    match step {
        ProvisionStep::Recipe => {
            provision::write_site_marker(layout)?;
            crate::certificate::prepare_webroot(&layout.account)?;
            let passwd = provision::read_etc("passwd")?;
            let uid = provision::account_uid(&passwd, &layout.account)
                .ok_or(ExecutorError::StepFailed)?;
            let root_fd = rustix::fs::open(
                &layout.root,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::DIRECTORY
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .map_err(|_| ExecutorError::StepFailed)?;
            for sub in ["releases", "data"] {
                match rustix::fs::mkdirat(&root_fd, sub, rustix::fs::Mode::from_raw_mode(0o750)) {
                    Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                    Err(_) => return Err(ExecutorError::StepFailed),
                }
                let sub_fd = rustix::fs::openat(
                    &root_fd,
                    sub,
                    rustix::fs::OFlags::RDONLY
                        | rustix::fs::OFlags::DIRECTORY
                        | rustix::fs::OFlags::NOFOLLOW
                        | rustix::fs::OFlags::CLOEXEC,
                    rustix::fs::Mode::empty(),
                )
                .map_err(|_| ExecutorError::StepFailed)?;
                rustix::fs::fchown(
                    &sub_fd,
                    Some(rustix::process::Uid::from_raw(uid)),
                    Some(rustix::process::Gid::from_raw(uid)),
                )
                .map_err(|_| ExecutorError::StepFailed)?;
                rustix::fs::fchmod(&sub_fd, rustix::fs::Mode::from_raw_mode(0o750))
                    .map_err(|_| ExecutorError::StepFailed)?;
            }
            if !is_static {
                let private_fd = rustix::fs::openat(
                    &root_fd,
                    "private",
                    rustix::fs::OFlags::RDONLY
                        | rustix::fs::OFlags::DIRECTORY
                        | rustix::fs::OFlags::NOFOLLOW
                        | rustix::fs::OFlags::CLOEXEC,
                    rustix::fs::Mode::empty(),
                )
                .map_err(|_| ExecutorError::StepFailed)?;
                match rustix::fs::openat(
                    &private_fd,
                    "app.env",
                    rustix::fs::OFlags::WRONLY
                        | rustix::fs::OFlags::CREATE
                        | rustix::fs::OFlags::EXCL
                        | rustix::fs::OFlags::NOFOLLOW
                        | rustix::fs::OFlags::CLOEXEC,
                    rustix::fs::Mode::from_raw_mode(0o400),
                ) {
                    Ok(env_fd) => {
                        rustix::fs::fchown(
                            &env_fd,
                            Some(rustix::process::Uid::from_raw(uid)),
                            Some(rustix::process::Gid::from_raw(uid)),
                        )
                        .map_err(|_| ExecutorError::StepFailed)?;
                        rustix::fs::fchmod(&env_fd, rustix::fs::Mode::from_raw_mode(0o400))
                            .map_err(|_| ExecutorError::StepFailed)?;
                        let mut file = File::from(env_fd);
                        file.write_all(
                            b"# Rustiron app runtime environment (0400, secrets never in plans)\n",
                        )
                        .and_then(|()| file.sync_all())
                        .map_err(|_| ExecutorError::StepFailed)?;
                    }
                    Err(rustix::io::Errno::EXIST) => {}
                    Err(_) => return Err(ExecutorError::StepFailed),
                }
            }
            let level = crate::capture::site_level(layout)?;
            let root_str = layout.root.to_string_lossy();
            let data_pattern = format!("{root_str}/data(/.*)?");
            let data_dir = layout.root.join("data");
            let data_str = data_dir.to_string_lossy();
            // W640 (C-01): label app data/ as httpd_sys_rw_content_t at the site's
            // MCS level so app domains write only their own data/ and tmp/.
            let existing = provision::output("/usr/sbin/semanage", &["fcontext", "--list", "-C"])?;
            if !existing.contains(&data_pattern) {
                provision::run(
                    "/usr/sbin/semanage",
                    &[
                        "fcontext",
                        "--add",
                        "--type",
                        "httpd_sys_rw_content_t",
                        "--range",
                        &level,
                        "--",
                        &data_pattern,
                    ],
                )?;
            }
            provision::run("/usr/sbin/restorecon", &["-R", "--", &data_str])?;
            if is_static {
                return Ok(());
            }
            let bin = runtime_binary(facts.runtime);
            let dropin = render_app_dropin(&layout.root, facts, bin, &level, database);
            write_dropin(
                crate::layout::SITE_APP_UNIT_PREFIX,
                &layout.account,
                &dropin,
            )?;
            if let Some(s) = spec {
                if s.blue_green
                    && let Some(standby_port) = s.standby_port
                {
                    let standby_dropin = render_app_slot_dropin(
                        &layout.root,
                        facts,
                        bin,
                        &level,
                        database,
                        standby_port,
                        "current",
                    );
                    write_dropin(
                        crate::layout::SITE_APP_B_UNIT_PREFIX,
                        &layout.account,
                        &standby_dropin,
                    )?;
                }
                if s.topology == AppTopology::FullstackDualSsr {
                    let fe_rt = s.frontend_runtime.ok_or(ExecutorError::BindingDenied)?;
                    let fe_bin = runtime_binary(fe_rt);
                    let fe_port = frontend_port_for_slot(s, AppSlot::A)?;
                    let web_dropin = render_web_slot_dropin(
                        &layout.root,
                        facts,
                        s,
                        fe_bin,
                        &level,
                        fe_port,
                        "current",
                    )?;
                    write_dropin(
                        crate::layout::SITE_APP_WEB_UNIT_PREFIX,
                        &layout.account,
                        &web_dropin,
                    )?;
                    if s.blue_green {
                        let fe_b_port = frontend_port_for_slot(s, AppSlot::B)?;
                        let web_b_dropin = render_web_slot_dropin(
                            &layout.root,
                            facts,
                            s,
                            fe_bin,
                            &level,
                            fe_b_port,
                            "current",
                        )?;
                        write_dropin(
                            crate::layout::SITE_APP_WEB_B_UNIT_PREFIX,
                            &layout.account,
                            &web_b_dropin,
                        )?;
                    }
                }
            }
            if let Some(worker) = facts.worker_entrypoint.as_deref() {
                let worker_dropin =
                    render_worker_dropin(&layout.root, facts, worker, bin, &level, database);
                write_dropin(
                    crate::layout::SITE_APP_WORKER_UNIT_PREFIX,
                    &layout.account,
                    &worker_dropin,
                )?;
            }
            provision::output("/usr/bin/systemctl", &["daemon-reload"]).map(drop)
        }
        ProvisionStep::Verify => {
            crate::proxy_site::run_step(ProvisionStep::Verify, layout)?;
            if !layout.root.join("releases").is_dir() || !layout.root.join("data").is_dir() {
                return Err(ExecutorError::StepFailed);
            }
            if !is_static {
                let dropin = PathBuf::from(format!(
                    "{}{}.service.d/10-rustiron-app.conf",
                    crate::layout::SITE_APP_UNIT_PREFIX,
                    layout.account
                ));
                if !dropin.is_file() {
                    return Err(ExecutorError::StepFailed);
                }
                if topology == AppTopology::FullstackDualSsr {
                    let web_dropin = PathBuf::from(format!(
                        "{}{}.service.d/10-rustiron-app.conf",
                        crate::layout::SITE_APP_WEB_UNIT_PREFIX,
                        layout.account
                    ));
                    if !web_dropin.is_file() {
                        return Err(ExecutorError::StepFailed);
                    }
                }
            }
            Ok(())
        }
        _ => Err(ExecutorError::BindingDenied),
    }
}

#[cfg(test)]
mod tests;
