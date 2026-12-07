//! W882 (item 121): the bounded command runner every provision step uses: run, output, spawn, streaming, and the error page.

use super::*;

/// A redacted, fixed-text reason on stderr (the service journal) for review;
/// never values, paths from requests or secrets.
pub(super) fn failed(what: &'static str) -> ExecutorError {
    eprintln!("{{\"scope\":\"site_provision\",\"step_failure\":\"{what}\"}}");
    ExecutorError::StepFailed
}

/// W473-F2: a fixed tool's failure, for any step that runs it; the step logs
/// its own scope beside this line.
pub(super) fn command_failed(what: &'static str) -> ExecutorError {
    eprintln!("{{\"scope\":\"fixed_command\",\"step_failure\":\"{what}\"}}");
    ExecutorError::StepFailed
}

pub(crate) fn account_uid(passwd: &str, name: &str) -> Option<u32> {
    passwd.lines().find_map(|line| {
        let mut parts = line.split(':');
        (parts.next() == Some(name)).then(|| parts.nth(1)?.parse().ok())?
    })
}

pub(super) fn exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

pub(crate) fn path_str(path: &Path) -> Result<&str, ExecutorError> {
    path.to_str().ok_or(ExecutorError::StepFailed)
}

pub(crate) fn read_etc(name: &str) -> Result<String, ExecutorError> {
    let etc = files::open_traversable_directory(Path::new("/etc"), 0)?;
    let fd = fs::openat(
        &etc,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| ExecutorError::Unavailable)?;
    let mut text = String::new();
    std::io::Read::read_to_string(&mut std::fs::File::from(fd), &mut text)
        .map_err(|_| ExecutorError::Unavailable)?;
    Ok(text)
}

/// Creates one directory that must not exist yet, then sets owner and mode.
/// B09-503: the root-owned static 503 page, created exclusively (never
/// following or replacing an existing entry). An identical existing page is
/// accepted so a retried provision or an ensure is safe (W269).
pub(super) fn write_error_page(root: &OwnedFd) -> Result<(), ExecutorError> {
    let dir = fs::openat(
        root,
        "errors",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| ExecutorError::StepFailed)?;
    match fs::openat(
        &dir,
        "503.html",
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o644),
    ) {
        Ok(file) => {
            fs::fchmod(&file, Mode::from_raw_mode(0o644)).map_err(|_| ExecutorError::StepFailed)?;
            let mut file = std::fs::File::from(file);
            std::io::Write::write_all(&mut file, crate::ols::MAINTENANCE_PAGE.as_bytes())
                .map_err(|_| ExecutorError::StepFailed)
        }
        Err(rustix::io::Errno::EXIST) => {
            let fd = fs::openat(
                &dir,
                "503.html",
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| ExecutorError::Collision)?;
            let stat = fs::fstat(&fd).map_err(|_| ExecutorError::Collision)?;
            if fs::FileType::from_raw_mode(stat.st_mode) != fs::FileType::RegularFile
                || stat.st_nlink != 1
                || stat.st_mode & 0o022 != 0
            {
                return Err(ExecutorError::Collision);
            }
            let mut existing = Vec::new();
            std::io::Read::read_to_end(&mut std::fs::File::from(fd), &mut existing)
                .map_err(|_| ExecutorError::Collision)?;
            if existing == crate::ols::MAINTENANCE_PAGE.as_bytes() {
                Ok(())
            } else {
                Err(ExecutorError::Collision)
            }
        }
        Err(_) => Err(ExecutorError::StepFailed),
    }
}

/// W269: make sure a site has the W260 error page before its vhost joins a
/// generation. Pre-W260 provisions lack `errors/503.html`, and OLS `-t`
/// then fails with an opaque exit 2. Idempotent; never overwrites a foreign page.
pub fn ensure_error_page(layout: &SiteLayout) -> Result<(), ExecutorError> {
    let sites = files::open_traversable_directory(Path::new(SITES_ROOT), 0)?;
    let root = files::open_child_directory(&sites, &layout.account, 0)?;
    match fs::mkdirat(&root, "errors", Mode::from_raw_mode(0o755)) {
        Ok(()) => {
            let dir = files::open_child_directory(&root, "errors", 0)?;
            fs::fchmod(&dir, Mode::from_raw_mode(0o755)).map_err(|_| ExecutorError::StepFailed)?;
            fs::fchown(
                &dir,
                Some(rustix::fs::Uid::from_raw(0)),
                Some(rustix::fs::Gid::from_raw(0)),
            )
            .map_err(|_| ExecutorError::StepFailed)?;
        }
        Err(rustix::io::Errno::EXIST) => {}
        Err(_) => return Err(ExecutorError::StepFailed),
    }
    write_error_page(&root)
}

pub(super) fn make_directory(
    parent: &OwnedFd,
    name: &str,
    uid: u32,
    gid: u32,
    mode: u32,
) -> Result<(), ExecutorError> {
    match fs::mkdirat(parent, name, Mode::from_raw_mode(0o700)) {
        Ok(()) => {}
        Err(rustix::io::Errno::EXIST) => return Err(ExecutorError::Collision),
        Err(_) => return Err(ExecutorError::StepFailed),
    }
    let fd = fs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| ExecutorError::StepFailed)?;
    fs::fchown(
        &fd,
        Some(rustix::fs::Uid::from_raw(uid)),
        Some(rustix::fs::Gid::from_raw(gid)),
    )
    .map_err(|_| ExecutorError::StepFailed)?;
    fs::fchmod(&fd, Mode::from_raw_mode(mode)).map_err(|_| ExecutorError::StepFailed)?;
    fs::fsync(parent).map_err(|_| ExecutorError::StepFailed)
}

pub(crate) fn write_new(
    directory: &OwnedFd,
    name: &str,
    bytes: &[u8],
) -> Result<(), ExecutorError> {
    let fd = fs::openat(
        directory,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o644),
    )
    .map_err(|error| match error {
        rustix::io::Errno::EXIST => ExecutorError::Collision,
        _ => ExecutorError::StepFailed,
    })?;
    // The service umask (0077) masks the create mode; set it explicitly.
    fs::fchmod(&fd, Mode::from_raw_mode(0o644)).map_err(|_| ExecutorError::StepFailed)?;
    let mut file = std::fs::File::from(fd);
    file.write_all(bytes)
        .map_err(|_| ExecutorError::StepFailed)?;
    file.sync_all().map_err(|_| ExecutorError::StepFailed)
}

/// Like `write_new`, then owned by `uid` with `mode` before any byte is written.
pub(crate) fn write_owned(
    directory: &OwnedFd,
    name: &str,
    bytes: &[u8],
    uid: u32,
    mode: u32,
) -> Result<(), ExecutorError> {
    let fd = fs::openat(
        directory,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|error| match error {
        rustix::io::Errno::EXIST => ExecutorError::Collision,
        _ => ExecutorError::StepFailed,
    })?;
    fs::fchown(
        &fd,
        Some(rustix::fs::Uid::from_raw(uid)),
        Some(rustix::fs::Gid::from_raw(uid)),
    )
    .and_then(|()| fs::fchmod(&fd, Mode::from_raw_mode(mode)))
    .map_err(|_| ExecutorError::StepFailed)?;
    let mut file = std::fs::File::from(fd);
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|_| ExecutorError::StepFailed)
}

/// Runs fixed administrative SQL as the database root over the local socket
/// (identifiers only from executor-derived values; nothing from requests).
pub(crate) fn mariadb_admin(sql: &str) -> Result<(), ExecutorError> {
    spawn(
        MARIADB,
        &["--batch", "--socket", DB_SOCKET],
        false,
        Some(sql.as_bytes()),
    )
    .map(drop)
}

/// Runs a fixed read-only query as the database root over the local socket
/// and returns its tab-separated rows without column names.
pub(crate) fn mariadb_query(sql: &str) -> Result<String, ExecutorError> {
    spawn(
        MARIADB,
        &["--batch", "--skip-column-names", "--socket", DB_SOCKET],
        true,
        Some(sql.as_bytes()),
    )
}

/// Fixed program, derived arguments, empty environment, bounded time.
pub(crate) fn run(program: &str, args: &[&str]) -> Result<(), ExecutorError> {
    spawn(program, args, false, None).map(drop)
}

pub(crate) fn output(program: &str, args: &[&str]) -> Result<String, ExecutorError> {
    spawn(program, args, true, None)
}

/// Like [`output`] for a tool whose fixed exit codes in `success` are all
/// normal results (W335: `quotaon -p` exits with the count of quotas on).
pub(crate) fn output_allowing(
    program: &str,
    args: &[&str],
    success: &[i32],
) -> Result<String, ExecutorError> {
    spawn_with(program, args, true, None, success)
}

pub(crate) fn spawn(
    program: &str,
    args: &[&str],
    capture: bool,
    input: Option<&[u8]>,
) -> Result<String, ExecutorError> {
    spawn_with(program, args, capture, input, &[0])
}

struct ChildGuard(Option<std::process::Child>);

impl ChildGuard {
    fn as_mut(&mut self) -> Option<&mut std::process::Child> {
        self.0.as_mut()
    }

    fn disarm(&mut self) {
        let _ = self.0.take();
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

pub(super) fn spawn_with(
    program: &str,
    args: &[&str],
    capture: bool,
    input: Option<&[u8]>,
    success: &[i32],
) -> Result<String, ExecutorError> {
    check_program(program)?;
    let stdout = if capture {
        Stdio::piped()
    } else {
        Stdio::null()
    };
    let mut guard = ChildGuard(Some(
        Command::new(program)
            .args(args)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin")
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(stdout)
            // Tool diagnostics go to the service journal for review, except the
            // database client, whose errors can quote SQL text that carries a secret.
            .stderr(if program == MARIADB {
                Stdio::null()
            } else {
                Stdio::inherit()
            })
            .spawn()
            .map_err(|_| ExecutorError::Unavailable)?,
    ));
    let deadline = Instant::now() + COMMAND_TIMEOUT;
    // Read output on a helper thread so the deadline still applies if the
    // tool hangs with its stdout open.
    let reader = match guard.as_mut().and_then(|c| c.stdout.take()) {
        Some(out) => Some(
            thread::Builder::new()
                .name("cmd-stdout".into())
                .spawn(move || {
                    let mut text = String::new();
                    std::io::Read::read_to_string(&mut std::io::Read::take(out, 1 << 20), &mut text)
                        .map(|_| text)
                })
                .map_err(|_| ExecutorError::Unavailable)?,
        ),
        None => None,
    };
    // Feed stdin on its own thread too: a tool may emit output before it has
    // consumed all input (tar listing), so a blocking write here deadlocks.
    // Secrets travel only on stdin, never in argv or the environment.
    let writer = match (input, guard.as_mut().and_then(|c| c.stdin.take())) {
        (Some(bytes), Some(mut stdin)) => {
            let bytes = bytes.to_vec();
            Some(
                thread::Builder::new()
                    .name("cmd-stdin".into())
                    .spawn(move || stdin.write_all(&bytes))
                    .map_err(|_| ExecutorError::Unavailable)?,
            )
        }
        _ => None,
    };
    let collect = |reader: Option<thread::JoinHandle<std::io::Result<String>>>| match reader {
        Some(handle) => handle
            .join()
            .ok()
            .and_then(Result::ok)
            .ok_or(ExecutorError::StepFailed),
        None => Ok(String::new()),
    };
    let mut poll_ms = 2_u64;
    loop {
        let Some(child) = guard.as_mut() else {
            return Err(ExecutorError::StepFailed);
        };
        match child.try_wait() {
            Ok(Some(status)) if status.code().is_some_and(|code| success.contains(&code)) => {
                guard.disarm();
                let fed = writer.is_none_or(|handle| handle.join().is_ok_and(|r| r.is_ok()));
                let text = collect(reader)?;
                return if fed {
                    Ok(text)
                } else {
                    Err(ExecutorError::StepFailed)
                };
            }
            Ok(Some(_)) => {
                guard.disarm();
                if let Some(handle) = writer {
                    let _ = handle.join();
                }
                if let Some(handle) = reader {
                    let _ = handle.join();
                }
                return Err(command_failed(command_label(program, args)));
            }
            Ok(None) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(poll_ms));
                poll_ms = (poll_ms * 2).min(20);
            }
            _ => {
                drop(guard);
                if let Some(handle) = writer {
                    let _ = handle.join();
                }
                if let Some(handle) = reader {
                    let _ = handle.join();
                }
                return Err(command_failed("command deadline"));
            }
        }
    }
}

/// Fixed names for the fixed tools, so the reason text is never caller data.
pub(super) fn command_name(program: &str) -> &'static str {
    match program {
        "/usr/sbin/groupadd" => "groupadd failed",
        "/usr/sbin/useradd" => "useradd failed",
        "/usr/sbin/semanage" => "semanage failed",
        "/usr/sbin/restorecon" => "restorecon failed",
        "/usr/bin/systemctl" => "systemctl failed",
        "/usr/bin/systemd-run" => "systemd-run failed",
        "/usr/bin/tar" => "tar failed",
        "/usr/bin/mariadb" => "mariadb failed",
        "/usr/bin/mariadb-dump" => "mariadb-dump failed",
        "/usr/pgsql-18/bin/pg_dump" => "pg_dump failed",
        "/usr/pgsql-18/bin/pg_restore" => "pg_restore failed",
        "/usr/bin/stat" => "stat failed",
        "/usr/local/lsws/bin/openlitespeed" => "openlitespeed config test failed",
        "/usr/sbin/setquota" => "setquota failed",
        "/usr/sbin/repquota" => "repquota failed",
        "/usr/sbin/quotaon" => "quotaon failed",
        _ => "command failed",
    }
}

/// W271: the OLS config test is wrapped in systemd-run (W238); name the
/// inner failure so a missing vhost path is not logged as "systemd-run failed".
/// W335: the quota tools also run inside systemd-run and are named the same way.
pub(super) fn command_label(program: &str, args: &[&str]) -> &'static str {
    const WRAPPED: [&str; 4] = [
        "/usr/local/lsws/bin/openlitespeed",
        "/usr/sbin/setquota",
        "/usr/sbin/repquota",
        "/usr/sbin/quotaon",
    ];
    match WRAPPED.iter().find(|tool| args.contains(tool)) {
        Some(tool) if program == "/usr/bin/systemd-run" => command_name(tool),
        _ => command_name(program),
    }
}

/// W675: runs a fixed tool with stdin and stdout bound to files the caller
/// already opened and verified, so a database dump or restore streams through
/// the kernel instead of this process's memory (no 1 MiB capture cap and no
/// UTF-8 requirement). The environment holds only `PATH` and `envs`; stderr
/// is discarded because database tools can quote SQL that carries a secret.
pub(crate) fn run_streaming(
    program: &str,
    args: &[&str],
    envs: &[(&str, &std::ffi::OsStr)],
    stdin: Option<std::fs::File>,
    stdout: Option<std::fs::File>,
) -> Result<(), ExecutorError> {
    check_program(program)?;
    let mut guard = ChildGuard(Some(
        Command::new(program)
            .args(args)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin")
            .envs(envs.iter().copied())
            .stdin(stdin.map_or_else(Stdio::null, Stdio::from))
            .stdout(stdout.map_or_else(Stdio::null, Stdio::from))
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| ExecutorError::Unavailable)?,
    ));
    let deadline = Instant::now() + DUMP_TIMEOUT;
    let mut poll_ms = 5_u64;
    loop {
        let Some(child) = guard.as_mut() else {
            return Err(ExecutorError::StepFailed);
        };
        match child.try_wait() {
            Ok(Some(status)) if status.success() => {
                guard.disarm();
                return Ok(());
            }
            Ok(Some(_)) => {
                guard.disarm();
                return Err(command_failed(command_name(program)));
            }
            Ok(None) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(poll_ms));
                poll_ms = (poll_ms * 2).min(100);
            }
            _ => {
                drop(guard);
                return Err(command_failed("command deadline"));
            }
        }
    }
}

/// Tools must be root-owned regular files that nobody else can modify.
pub(crate) fn check_program(program: &str) -> Result<(), ExecutorError> {
    let stat = fs::stat(program).map_err(|_| ExecutorError::Unavailable)?;
    if fs::FileType::from_raw_mode(stat.st_mode) != fs::FileType::RegularFile
        || stat.st_uid != 0
        || stat.st_mode & 0o022 != 0
    {
        return Err(ExecutorError::Unavailable);
    }
    Ok(())
}
