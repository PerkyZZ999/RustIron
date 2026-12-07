//! W849 (item 79): release intake: the manifest, the env file keys, verified copies, the unpacked tree, and confined commands as the site.

use super::*;

/// Parsed, validated sorted per-file manifest (`<sha256>  <relative-path>`).
pub(super) fn parse_manifest(text: &str) -> Result<BTreeMap<String, String>, ExecutorError> {
    let mut entries = BTreeMap::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let Some((digest, path)) = line.split_once("  ") else {
            return Err(ExecutorError::PreconditionChanged);
        };
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || !valid_manifest_path(path)
        {
            return Err(ExecutorError::PreconditionChanged);
        }
        if entries.insert(path.to_owned(), digest.to_owned()).is_some() {
            return Err(ExecutorError::PreconditionChanged);
        }
        if entries.len() as u64 > MAX_APP_RELEASE_FILES {
            return Err(ExecutorError::PreconditionChanged);
        }
    }
    if entries.is_empty() {
        return Err(ExecutorError::PreconditionChanged);
    }
    Ok(entries)
}

/// Checks that every declared key in `required_keys` appears as a `KEY=...`
/// assignment in `env_path`, without retaining or logging any secret value.
pub(super) fn verify_env_keys_present(
    env_path: &Path,
    required_keys: &[String],
) -> Result<(), ExecutorError> {
    if required_keys.is_empty() {
        return Ok(());
    }
    let (file, meta) = open_regular_nofollow(env_path, None, false)?;
    if meta.len() > MAX_ENV_FILE_BYTES || meta.mode() & 0o077 != 0 {
        return Err(ExecutorError::PreconditionChanged);
    }
    let mut text = String::new();
    file.take(MAX_ENV_FILE_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|_| ExecutorError::PreconditionChanged)?;
    if text.len() as u64 > MAX_ENV_FILE_BYTES {
        return Err(ExecutorError::PreconditionChanged);
    }
    let mut present = BTreeSet::new();
    for raw_line in text.lines() {
        let trimmed = raw_line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((key, _value)) = trimmed.split_once('=') {
            present.insert(key.trim().to_owned());
        }
    }
    if required_keys.iter().all(|key| present.contains(key)) {
        Ok(())
    } else {
        Err(ExecutorError::PreconditionChanged)
    }
}

/// Safely creates or opens a private `0700` directory owned by this process
/// without following symlinks at the final component, preventing a tenant-planted
/// symlink inside `tmp/` from redirecting `chmod` or file writes.
pub(super) fn create_private_snap_dir(
    snap_dir: &Path,
) -> Result<rustix::fd::OwnedFd, ExecutorError> {
    use rustix::fs::{Mode, OFlags, fchmod, fstat, mkdirat, open, openat};
    let parent = snap_dir.parent().ok_or(ExecutorError::StepFailed)?;
    let name = snap_dir.file_name().ok_or(ExecutorError::StepFailed)?;
    let parent_fd = open(
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| ExecutorError::StepFailed)?;
    match mkdirat(&parent_fd, name, Mode::from_raw_mode(0o700)) {
        Ok(()) | Err(rustix::io::Errno::EXIST) => {}
        Err(_) => return Err(ExecutorError::StepFailed),
    }
    let dir_fd = openat(
        &parent_fd,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| ExecutorError::StepFailed)?;
    let stat = fstat(&dir_fd).map_err(|_| ExecutorError::StepFailed)?;
    if stat.st_uid != rustix::process::geteuid().as_raw() {
        return Err(ExecutorError::StepFailed);
    }
    fchmod(&dir_fd, Mode::from_raw_mode(0o700)).map_err(|_| ExecutorError::StepFailed)?;
    Ok(dir_fd)
}

/// W633 (H-21 / M-26): opens `path` without following symlinks and without
/// blocking on FIFOs, then verifies `fstat` invariants on the open descriptor
/// so callers never face a check-then-open TOCTOU race.
pub(super) fn open_regular_nofollow(
    path: &Path,
    expected_uid: Option<u32>,
    require_single_link: bool,
) -> Result<(File, fs::Metadata), ExecutorError> {
    use rustix::fs::{Mode, OFlags, open};

    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| ExecutorError::PreconditionChanged)?;
    let file = File::from(fd);
    let meta = file
        .metadata()
        .map_err(|_| ExecutorError::PreconditionChanged)?;
    if !meta.is_file() {
        return Err(ExecutorError::PreconditionChanged);
    }
    if require_single_link && meta.nlink() != 1 {
        return Err(ExecutorError::PreconditionChanged);
    }
    if let Some(uid) = expected_uid
        && meta.uid() != uid
    {
        return Err(ExecutorError::PreconditionChanged);
    }
    Ok((file, meta))
}

pub(super) fn copy_verified_file(
    src_file: &mut File,
    dst: &Path,
    mode: u32,
    chown_uid: Option<u32>,
) -> Result<(), ExecutorError> {
    use rustix::fs::{OFlags, fchown};

    let mut dst_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(OFlags::NOFOLLOW.bits() as i32)
        .open(dst)
        .map_err(|_| ExecutorError::StepFailed)?;
    std::io::copy(src_file, &mut dst_file).map_err(|_| ExecutorError::StepFailed)?;
    dst_file.sync_all().map_err(|_| ExecutorError::StepFailed)?;
    if let Some(uid) = chown_uid {
        fchown(
            &dst_file,
            Some(rustix::process::Uid::from_raw(uid)),
            Some(rustix::process::Gid::from_raw(uid)),
        )
        .map_err(|_| ExecutorError::StepFailed)?;
    }
    Ok(())
}

/// W633 (H-21): snapshots site-owned SQLite databases from `data_dir` into a
/// root-only `0700` `snap_dir` using `O_NOFOLLOW|O_NONBLOCK` + `fstat` checks.
/// Refuses any symlink, FIFO, hardlink, or foreign-owned file matching a DB name.
pub(super) fn snapshot_sqlite_for_migration(
    data_dir: &Path,
    snap_dir: &Path,
    site_uid: u32,
) -> Result<(), ExecutorError> {
    let _snap_fd = create_private_snap_dir(snap_dir)?;
    let Ok(read) = fs::read_dir(data_dir) else {
        return Ok(());
    };
    for entry in read {
        let entry = entry.map_err(|_| ExecutorError::StepFailed)?;
        let path = entry.path();
        let is_db_name = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| matches!(e, "sqlite" | "sqlite3" | "db"));
        if !is_db_name {
            continue;
        }
        let Some(name) = path.file_name() else {
            continue;
        };
        let (mut src_file, _) = open_regular_nofollow(&path, Some(site_uid), true)
            .map_err(|_| ExecutorError::StepFailed)?;
        let dst = snap_dir.join(name);
        let _ = fs::remove_file(&dst);
        copy_verified_file(&mut src_file, &dst, 0o600, None)?;

        let wal = PathBuf::from(format!("{}-wal", path.display()));
        if fs::symlink_metadata(&wal).is_ok()
            && let Some(wname) = wal.file_name()
        {
            let (mut wal_file, _) = open_regular_nofollow(&wal, Some(site_uid), true)
                .map_err(|_| ExecutorError::StepFailed)?;
            let wal_dst = snap_dir.join(wname);
            let _ = fs::remove_file(&wal_dst);
            copy_verified_file(&mut wal_file, &wal_dst, 0o600, None)?;
        }
    }
    Ok(())
}

/// W633 (H-21): restores a root-owned pre-migration SQLite snapshot back into
/// `data_dir` via `O_NOFOLLOW` temp staging, `fchown`, and atomic rename so
/// site-planted symlinks in `data_dir` are never followed.
pub(super) fn restore_sqlite_snapshot(
    snap_dir: &Path,
    data_dir: &Path,
    chown_uid: Option<u32>,
) -> Result<(), ExecutorError> {
    use rustix::fs::{Mode, OFlags, fstat, open};
    let snap_fd = match open(
        snap_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(()),
        Err(_) => return Err(ExecutorError::StepFailed),
    };
    let owner_uid = rustix::process::geteuid().as_raw();
    let snap_stat = fstat(&snap_fd).map_err(|_| ExecutorError::StepFailed)?;
    if snap_stat.st_uid != owner_uid || snap_stat.st_mode & 0o077 != 0 {
        return Err(ExecutorError::StepFailed);
    }
    drop(snap_fd);
    let read = fs::read_dir(snap_dir).map_err(|_| ExecutorError::StepFailed)?;
    let mut saved = Vec::new();
    for entry in read {
        let entry = entry.map_err(|_| ExecutorError::StepFailed)?;
        let src = entry.path();
        let meta = fs::symlink_metadata(&src).map_err(|_| ExecutorError::StepFailed)?;
        if !meta.is_file() {
            return Err(ExecutorError::StepFailed);
        }
        if let Some(name) = src.file_name().map(std::ffi::OsStr::to_os_string) {
            saved.push((src, name));
        }
    }
    // Clear stale -wal/-shm sidecars for every snapshotted DB first.
    for (_, name) in &saved {
        let name_s = name.to_string_lossy();
        if !name_s.ends_with("-wal") {
            let base = data_dir.join(name);
            let _ = fs::remove_file(format!("{}-wal", base.display()));
            let _ = fs::remove_file(format!("{}-shm", base.display()));
        }
    }
    for (src, name) in &saved {
        let (mut src_file, _) = open_regular_nofollow(src, Some(owner_uid), true)
            .map_err(|_| ExecutorError::StepFailed)?;
        let tmp_dst = data_dir.join(format!(".rustiron-restore-{}.tmp", name.to_string_lossy()));
        let _ = fs::remove_file(&tmp_dst);
        copy_verified_file(&mut src_file, &tmp_dst, 0o600, chown_uid)?;
        let dst = data_dir.join(name);
        fs::rename(&tmp_dst, &dst).map_err(|_| {
            let _ = fs::remove_file(&tmp_dst);
            ExecutorError::StepFailed
        })?;
    }
    Ok(())
}

pub(super) fn sha256_file(path: &Path, max_bytes: u64) -> Result<(String, u64), ExecutorError> {
    let (mut file, meta) = open_regular_nofollow(path, None, false)?;
    if meta.len() > max_bytes {
        return Err(ExecutorError::PreconditionChanged);
    }
    let mut hasher = Sha256::new();
    let mut buf = [0_u8; 16384];
    let mut total = 0_u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|_| ExecutorError::PreconditionChanged)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(ExecutorError::PreconditionChanged);
        }
        hasher.update(&buf[..n]);
    }
    let digest: String = crate::manifest::format::lower_hex(&hasher.finalize());
    Ok((digest, total))
}

/// Verifies that the parsed manifest contains every required entrypoint or
/// frontend index file for the site's enrolled topology (W659, D-102).
pub(super) fn verify_manifest_entrypoints(
    entries: &BTreeMap<String, String>,
    facts: &AppFacts,
    spec: Option<&AppFullstackSpec>,
    migration_entrypoint: Option<&str>,
) -> Result<(), ExecutorError> {
    let topology = spec.map_or(AppTopology::BackendApi, |s| s.topology);
    match topology {
        AppTopology::StaticSpa => {
            let dir = spec
                .and_then(|s| s.frontend_dir.as_deref())
                .ok_or(ExecutorError::PreconditionChanged)?;
            let index = format!("{dir}/index.html");
            if !entries.contains_key(&index) {
                return Err(ExecutorError::PreconditionChanged);
            }
        }
        AppTopology::BackendApi => {
            if !entries.contains_key(&facts.entrypoint) {
                return Err(ExecutorError::PreconditionChanged);
            }
        }
        AppTopology::FullstackSplit => {
            let dir = spec
                .and_then(|s| s.frontend_dir.as_deref())
                .ok_or(ExecutorError::PreconditionChanged)?;
            let index = format!("{dir}/index.html");
            if !entries.contains_key(&facts.entrypoint) || !entries.contains_key(&index) {
                return Err(ExecutorError::PreconditionChanged);
            }
        }
        AppTopology::FullstackDualSsr => {
            let fe_entry = spec
                .and_then(|s| s.frontend_entrypoint.as_deref())
                .ok_or(ExecutorError::PreconditionChanged)?;
            if !entries.contains_key(&facts.entrypoint) || !entries.contains_key(fe_entry) {
                return Err(ExecutorError::PreconditionChanged);
            }
        }
    }
    if let Some(worker) = facts.worker_entrypoint.as_deref()
        && !entries.contains_key(worker)
    {
        return Err(ExecutorError::PreconditionChanged);
    }
    if let Some(migration) = migration_entrypoint
        && !entries.contains_key(migration)
    {
        return Err(ExecutorError::PreconditionChanged);
    }
    Ok(())
}

/// Verifies the intake archive and manifest SHA-256 digests and `app.env` keys
/// before committing or executing an `app_deploy`.
pub(super) fn verify_intake(
    intake_root: &Path,
    release: &AppRelease,
    facts: &AppFacts,
    spec: Option<&AppFullstackSpec>,
    site_root: &Path,
) -> Result<(PathBuf, BTreeMap<String, String>), ExecutorError> {
    let dir = intake_root
        .join(release.site_id.as_str())
        .join(&release.release_id);
    let bundle = dir.join("bundle.tar.gz");
    let manifest_path = dir.join("manifest.sha256");
    let (bundle_sha, _) = sha256_file(&bundle, MAX_APP_RELEASE_BYTES)?;
    if bundle_sha != release.artifact_sha256.as_str() {
        return Err(ExecutorError::PreconditionChanged);
    }
    // Read manifest.sha256 once via O_NOFOLLOW|O_NONBLOCK and hash the exact
    // in-memory bytes parsed below (eliminates hash-to-parse TOCTOU and double I/O).
    let (manifest_file, manifest_meta) = open_regular_nofollow(&manifest_path, None, false)?;
    if manifest_meta.len() > MAX_APP_RELEASE_MANIFEST_BYTES {
        return Err(ExecutorError::PreconditionChanged);
    }
    let mut manifest_bytes = Vec::with_capacity(usize::try_from(manifest_meta.len()).unwrap_or(0));
    manifest_file
        .take(MAX_APP_RELEASE_MANIFEST_BYTES + 1)
        .read_to_end(&mut manifest_bytes)
        .map_err(|_| ExecutorError::PreconditionChanged)?;
    if manifest_bytes.len() as u64 > MAX_APP_RELEASE_MANIFEST_BYTES {
        return Err(ExecutorError::PreconditionChanged);
    }
    let manifest_sha = crate::manifest::format::lower_hex(&Sha256::digest(&manifest_bytes));
    if manifest_sha != release.manifest_sha256.as_str() {
        return Err(ExecutorError::PreconditionChanged);
    }
    let manifest_text =
        String::from_utf8(manifest_bytes).map_err(|_| ExecutorError::PreconditionChanged)?;
    let entries = parse_manifest(&manifest_text)?;
    if entries.len() as u64 != release.file_count {
        return Err(ExecutorError::PreconditionChanged);
    }
    verify_manifest_entrypoints(
        &entries,
        facts,
        spec,
        release.migration_entrypoint.as_deref(),
    )?;
    if spec.map(|s| s.topology) != Some(AppTopology::StaticSpa) {
        verify_env_keys_present(&site_root.join("private").join("app.env"), &facts.env_keys)?;
    }
    Ok((bundle, entries))
}

/// Runs one confined command as `account` via `systemd-run`, optionally
/// entering a dedicated SELinux MCS context (`domain:level`). When
/// `allow_loopback_db` is `false` (default for unpack and SQLite/none jobs),
/// `PrivateNetwork=yes` is enforced; when `true` (MariaDB/PostgreSQL 18
/// migrations), `IPAddressDeny=any` + `IPAddressAllow=127.0.0.1/32` permits
/// loopback DB connectivity only while blocking all external networks.
#[expect(
    clippy::too_many_arguments,
    reason = "the systemd-run properties are listed explicitly so each confinement choice is visible at the call site"
)]
pub(super) fn run_confined_as_site(
    account: &str,
    selinux_context: Option<&str>,
    rw_paths: &[&str],
    env: &[(&str, &str)],
    memory_mib: u64,
    tasks_max: u64,
    allow_loopback_db: bool,
    argv: &[&str],
) -> Result<(), ExecutorError> {
    let mut args: Vec<String> = vec![
        "--wait".to_owned(),
        "--quiet".to_owned(),
        "--collect".to_owned(),
        format!("--property=User={account}"),
        format!("--property=Group={account}"),
        "--property=NoNewPrivileges=yes".to_owned(),
        "--property=ProtectSystem=strict".to_owned(),
        "--property=ProtectHome=yes".to_owned(),
        "--property=PrivateTmp=yes".to_owned(),
        "--property=PrivateDevices=yes".to_owned(),
        "--property=CapabilityBoundingSet=".to_owned(),
        "--property=RestrictSUIDSGID=yes".to_owned(),
        "--property=RuntimeMaxSec=120".to_owned(),
        format!("--property=MemoryMax={memory_mib}M"),
        format!("--property=TasksMax={tasks_max}"),
    ];
    if allow_loopback_db {
        args.push("--property=IPAddressDeny=any".to_owned());
        args.push("--property=IPAddressAllow=127.0.0.1/32".to_owned());
    } else {
        args.push("--property=PrivateNetwork=yes".to_owned());
    }
    if let Some(ctx) = selinux_context {
        args.push(format!("--property=SELinuxContext={ctx}"));
    }
    for path in rw_paths {
        args.push(format!("--property=ReadWritePaths={path}"));
    }
    for (k, v) in env {
        args.push(format!("--property=Environment={k}={v}"));
    }
    args.push("--".to_owned());
    args.extend(argv.iter().map(|s| (*s).to_owned()));
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    provision::output("/usr/bin/systemd-run", &refs).map(drop)
}

/// Walks `dir` verifying every unpacked file is regular, has no setuid/setgid,
/// matches `expected` SHA-256 and counts, and returns total unpacked bytes.
pub(super) fn verify_unpacked_tree(
    dir: &Path,
    expected: &BTreeMap<String, String>,
    expected_bytes: u64,
) -> Result<(), ExecutorError> {
    let mut seen = BTreeMap::new();
    let mut total_bytes = 0_u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        for entry in fs::read_dir(&current).map_err(|_| ExecutorError::StepFailed)? {
            let entry = entry.map_err(|_| ExecutorError::StepFailed)?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).map_err(|_| ExecutorError::StepFailed)?;
            if meta.mode() & 0o6000 != 0 {
                return Err(ExecutorError::StepFailed);
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                if meta.nlink() != 1 {
                    return Err(ExecutorError::StepFailed);
                }
                let rel = path
                    .strip_prefix(dir)
                    .map_err(|_| ExecutorError::StepFailed)?
                    .to_string_lossy()
                    .into_owned();
                let (digest, size) = sha256_file(&path, MAX_APP_RELEASE_BYTES)?;
                total_bytes = total_bytes.saturating_add(size);
                seen.insert(rel, digest);
            } else {
                // Symlinks, FIFOs, sockets, and device nodes are refused.
                return Err(ExecutorError::StepFailed);
            }
        }
    }
    if seen != *expected || total_bytes != expected_bytes {
        return Err(ExecutorError::StepFailed);
    }
    Ok(())
}
