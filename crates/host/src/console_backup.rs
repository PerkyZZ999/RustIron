//! v0.6 item 170: consistent copies of the Console's own state (`auth.sqlite`,
//! its `.secret`, and `mail.sqlite`), a check, and a restore.
//!
//! The copy uses SQLite's online backup, so it is safe while the Console runs
//! with WAL. A restore needs the Console stopped and keeps the replaced files.

use std::{
    collections::BTreeMap,
    fs::{self, DirBuilder, File},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::ExitCode,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use clap::{Args, Subcommand};
use rusqlite::{
    Connection, OpenFlags,
    backup::{Backup, StepResult},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use rustiron_host::command::{HOST_TIMEOUT, fixed_command, read_bounded, regular_file, wait};

const STATE: &str = "/var/lib/rustiron-console";
const SCHEMA: &str = "rustiron-console-backup/1";
const MANIFEST: &str = "manifest.json";
const SECRET: &str = "auth.sqlite.secret";
/// The databases in order; only `auth.sqlite` is required.
const DATABASES: [(&str, bool); 2] = [("auth.sqlite", true), ("mail.sqlite", false)];
/// The newest schema this tool restores (`PRAGMA user_version` of the Console).
const MAX_USER_VERSION: i64 = 1;
const READ_ONLY: OpenFlags =
    OpenFlags::SQLITE_OPEN_READ_ONLY.union(OpenFlags::SQLITE_OPEN_NOFOLLOW);

#[derive(Args)]
pub(crate) struct ConsoleBackup {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Copy the Console state into a new directory.
    Create {
        /// A new directory with an existing parent.
        output: PathBuf,
        #[arg(long, default_value = STATE)]
        state: PathBuf,
    },
    /// Check a backup's files, digests, and SQLite integrity.
    Check { backup: PathBuf },
    /// Restore a checked backup; the Console service must be stopped.
    Restore {
        backup: PathBuf,
        #[arg(long, default_value = STATE)]
        state: PathBuf,
    },
}

impl ConsoleBackup {
    pub(crate) fn run(self) -> ExitCode {
        let result = match self.command {
            Command::Create { output, state } => create(&state, &output),
            Command::Check { backup } => check(&backup),
            Command::Restore { backup, state } => {
                if state == Path::new(STATE) && console_active() {
                    Err(io::Error::other(
                        "stop rustiron-console.service before a restore",
                    ))
                } else {
                    restore(&backup, &state)
                }
            }
        };
        match result.and_then(|value| {
            let text = serde_json::to_string_pretty(&value).map_err(io::Error::other)?;
            writeln!(io::stdout().lock(), "{text}")
        }) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("REFUSED {error}");
                ExitCode::FAILURE
            }
        }
    }
}

fn console_active() -> bool {
    let Ok(mut child) = fixed_command("/usr/bin/systemctl")
        .args(["is-active", "--quiet", "rustiron-console.service"])
        .spawn()
    else {
        return false;
    };
    wait(&mut child, HOST_TIMEOUT).is_ok_and(|status| status.success())
}

fn missing(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound
}

fn hex_bytes(raw: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(raw.len() * 2);
    for &b in raw {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    hex_bytes(&Sha256::digest(bytes))
}

fn harden_sqlite(connection: &Connection) -> io::Result<()> {
    connection
        .pragma_update(None, "trusted_schema", "OFF")
        .map_err(io::Error::other)?;
    let trusted: i64 = connection
        .pragma_query_value(None, "trusted_schema", |row| row.get(0))
        .map_err(io::Error::other)?;
    if trusted != 0 {
        return Err(io::Error::other("SQLite refused trusted_schema=OFF"));
    }
    connection
        .pragma_update(None, "temp_store", "MEMORY")
        .map_err(io::Error::other)
}

/// A new private file; it never replaces or follows an existing name.
fn new_private(path: &Path) -> io::Result<File> {
    File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)
}

fn copy_database(source: &Path, destination: &Path) -> io::Result<i64> {
    let source = Connection::open_with_flags(source, READ_ONLY).map_err(io::Error::other)?;
    harden_sqlite(&source)?;
    source
        .busy_timeout(Duration::from_secs(5))
        .map_err(io::Error::other)?;
    drop(new_private(destination)?);
    let mut target = Connection::open_with_flags(
        destination,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(io::Error::other)?;
    harden_sqlite(&target)?;
    {
        let backup = Backup::new(&source, &mut target).map_err(io::Error::other)?;
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if Instant::now() >= deadline {
                return Err(io::Error::other(
                    "SQLite backup did not finish within 60 seconds",
                ));
            }
            match backup.step(256).map_err(io::Error::other)? {
                StepResult::Done => break,
                StepResult::More => (),
                _ => thread::sleep(Duration::from_millis(25)),
            }
        }
    }
    // The copy carries the WAL flag; one self-contained file has no sidecars to lose.
    target
        .pragma_update_and_check(None, "journal_mode", "DELETE", |row| {
            row.get::<_, String>(0)
        })
        .map_err(io::Error::other)?;
    target
        .close()
        .map_err(|(_, error)| io::Error::other(error))?;
    inspect(destination)
}

/// The `user_version` of a database that passes `integrity_check`.
fn inspect(path: &Path) -> io::Result<i64> {
    let db = Connection::open_with_flags(path, READ_ONLY).map_err(io::Error::other)?;
    harden_sqlite(&db)?;
    let check: String = db
        .query_row("PRAGMA integrity_check(1)", [], |row| row.get(0))
        .map_err(io::Error::other)?;
    if check != "ok" {
        return Err(io::Error::other(format!(
            "{} failed the SQLite integrity check",
            path.display()
        )));
    }
    db.pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(io::Error::other)
}

const MAX_FILE_BYTES: u64 = 1 << 30;

fn digest(path: &Path) -> io::Result<String> {
    let (mut file, stat) = regular_file(path)?;
    if u64::try_from(stat.st_size).map_err(io::Error::other)? > MAX_FILE_BYTES {
        return Err(io::Error::other("backup file exceeds 1 GiB limit"));
    }
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 16 * 1024];
    let mut total = 0_u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            return Ok(hex_bytes(&hasher.finalize()));
        }
        total = total.saturating_add(read as u64);
        if total > MAX_FILE_BYTES {
            return Err(io::Error::other("backup file exceeds 1 GiB limit"));
        }
        hasher.update(&buffer[..read]);
    }
}

fn copy_and_hash(mut source: File, destination: &mut File) -> io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 16 * 1024];
    let mut total = 0_u64;
    loop {
        let read = source.read(&mut buffer)?;
        if read == 0 {
            return Ok(hex_bytes(&hasher.finalize()));
        }
        total = total.saturating_add(read as u64);
        if total > MAX_FILE_BYTES {
            return Err(io::Error::other("backup file exceeds 1 GiB limit"));
        }
        hasher.update(&buffer[..read]);
        destination.write_all(&buffer[..read])?;
    }
}

pub(crate) fn create(state: &Path, output: &Path) -> io::Result<Value> {
    DirBuilder::new().mode(0o700).create(output)?;
    let mut files = BTreeMap::new();
    for (name, required) in DATABASES {
        match regular_file(&state.join(name)) {
            Err(error) if missing(&error) && !required => continue,
            Err(error) => return Err(io::Error::new(error.kind(), format!("{name}: {error}"))),
            Ok(_) => (),
        }
        let version = copy_database(&state.join(name), &output.join(name))?;
        files.insert(
            name,
            json!({"sha256": digest(&output.join(name))?, "user_version": version}),
        );
    }
    let (file, _) = regular_file(&state.join(SECRET))?;
    let secret = read_bounded(file, 4096)?;
    new_private(&output.join(SECRET))?.write_all(&secret)?;
    files.insert(SECRET, json!({"sha256": hex(&secret)}));
    let created = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs();
    let manifest = json!({"schema": SCHEMA, "created_at": created, "files": files});
    let mut out = new_private(&output.join(MANIFEST))?;
    out.write_all(&serde_json::to_vec_pretty(&manifest).map_err(io::Error::other)?)?;
    out.sync_all()?;
    for name in files.keys() {
        File::open(output.join(name))?.sync_all()?;
    }
    File::open(output)?.sync_all()?;
    if let Some(parent) = output.parent().filter(|p| !p.as_os_str().is_empty()) {
        File::open(parent)?.sync_all()?;
    }
    Ok(manifest)
}

/// The manifest of a backup whose every file matches it, and nothing more.
pub(crate) fn check(backup: &Path) -> io::Result<Value> {
    let (file, _) = regular_file(&backup.join(MANIFEST))?;
    let manifest: Value =
        serde_json::from_slice(&read_bounded(file, 64 * 1024)?).map_err(io::Error::other)?;
    let files = manifest["files"]
        .as_object()
        .filter(|_| manifest["schema"] == SCHEMA)
        .ok_or_else(|| io::Error::other("not a Console backup manifest"))?;
    let allowed = |name: &str| name == SECRET || DATABASES.iter().any(|(db, _)| *db == name);
    if !files.contains_key(SECRET)
        || !files.contains_key(DATABASES[0].0)
        || !files.keys().all(|name| allowed(name))
    {
        return Err(io::Error::other("the manifest lists unexpected files"));
    }
    let mut present: Vec<String> = fs::read_dir(backup)?
        .map(|entry| entry.map(|e| e.file_name().to_string_lossy().into_owned()))
        .collect::<io::Result<_>>()?;
    present.sort();
    let mut expected: Vec<String> = files.keys().cloned().chain([MANIFEST.into()]).collect();
    expected.sort();
    if present != expected {
        return Err(io::Error::other(
            "the backup holds files the manifest does not list",
        ));
    }
    for (name, entry) in files {
        let path = backup.join(name);
        if digest(&path)? != entry["sha256"].as_str().unwrap_or_default() {
            return Err(io::Error::other(format!(
                "{name} does not match its digest"
            )));
        }
        if name != SECRET {
            let version = inspect(&path)?;
            if Some(version) != entry["user_version"].as_i64() || version > MAX_USER_VERSION {
                return Err(io::Error::other(format!(
                    "{name} has schema {version}, which this tool does not restore"
                )));
            }
        }
    }
    Ok(manifest)
}

/// Move the current state files aside, then install the backup's copies with
/// the state directory's owner and mode 0600.
pub(crate) fn restore(backup: &Path, state: &Path) -> io::Result<Value> {
    let manifest = check(backup)?;
    let owner = fs::symlink_metadata(state)?;
    if !owner.is_dir() {
        return Err(io::Error::other(
            "the Console state path is not a directory",
        ));
    }
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_nanos();
    let kept = state.join(format!("before-restore-{stamp}"));
    DirBuilder::new().mode(0o700).create(&kept)?;
    let mut moved = Vec::new();
    for (name, _) in DATABASES {
        for suffix in ["", "-wal", "-shm"] {
            moved.push(format!("{name}{suffix}"));
        }
    }
    moved.push(SECRET.into());
    for name in &moved {
        match fs::rename(state.join(name), kept.join(name)) {
            Err(error) if missing(&error) => (),
            other => other?,
        }
    }
    File::open(&kept)?.sync_all()?;
    let files = manifest["files"].as_object().cloned().unwrap_or_default();
    for (name, entry) in &files {
        let expected_sha = entry["sha256"].as_str().unwrap_or_default();
        let staged = state.join(format!(".{name}.restoring-{stamp}"));
        let result = (|| -> io::Result<()> {
            let (file, _) = regular_file(&backup.join(name))?;
            let mut out = new_private(&staged)?;
            let actual_sha = copy_and_hash(file, &mut out)?;
            if actual_sha != expected_sha {
                return Err(io::Error::other(format!(
                    "{name} changed between check and restore"
                )));
            }
            if rustix::process::geteuid().is_root() {
                rustix::fs::fchown(
                    &out,
                    Some(rustix::fs::Uid::from_raw(owner.uid())),
                    Some(rustix::fs::Gid::from_raw(owner.gid())),
                )?;
            }
            rustix::fs::fchmod(&out, rustix::fs::Mode::from_raw_mode(0o600))?;
            out.sync_all()?;
            fs::rename(&staged, state.join(name))?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&staged);
            result?;
        }
    }
    File::open(state)?.sync_all()?;
    if state == Path::new(STATE)
        && let Ok(mut child) = fixed_command("/usr/sbin/restorecon")
            .args(["-R", STATE])
            .spawn()
    {
        let _ = wait(&mut child, Duration::from_secs(60));
    }
    Ok(json!({"restored": files.keys().collect::<Vec<_>>(), "kept": kept}))
}

#[cfg(test)]
mod tests;
