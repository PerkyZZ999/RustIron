//! Keep a consistent journal copy and migrate only to the signed schema.

use std::{
    fs, io,
    path::Path,
    thread,
    time::{Duration, Instant},
};

use rusqlite::{
    Connection, OpenFlags,
    backup::{Backup, StepResult},
};
use rustix::fs::Mode;

use super::installed::{JOURNAL, journal_version};
use crate::{
    command::{read_bounded, regular_file},
    install::host::run,
    target::Target,
};

pub(super) const BACKUP: &str = "fixture-journal.before-migrate.sqlite";
pub(super) const MARK: &str = "var/lib/rustiron/admission/admission-mark";
const EXECUTOR: &str = "/usr/libexec/rustiron/rustiron-executor";
const READ_ONLY: OpenFlags =
    OpenFlags::SQLITE_OPEN_READ_ONLY.union(OpenFlags::SQLITE_OPEN_NOFOLLOW);

pub(super) fn schema() -> io::Result<Option<u64>> {
    let path = Path::new("/").join(JOURNAL);
    if !exists(&path)? {
        return Ok(None);
    }
    let version = journal_version(&path)
        .ok_or_else(|| io::Error::other("could not verify the existing executor journal schema"))?;
    Ok(Some(version))
}

pub(super) fn optional_bytes(name: &str, limit: usize) -> io::Result<Option<Vec<u8>>> {
    let path = Path::new("/").join(name);
    if !exists(&path)? {
        return Ok(None);
    }
    let (file, stat) = regular_file(&path)?;
    if stat.st_uid != 0 || stat.st_mode & 0o022 != 0 {
        return Err(io::Error::other(format!(
            "untrusted update state file /{name}"
        )));
    }
    Ok(Some(read_bounded(file, limit)?))
}

pub(super) fn admission_mark() -> io::Result<Option<Vec<u8>>> {
    optional_bytes(MARK, 4096)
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

pub(super) fn keep(target: &Target, folder: &str, expected: u64) -> io::Result<()> {
    let relative = format!("{folder}/{BACKUP}");
    target.write_new(&relative, b"", 0o600)?;
    let name = Path::new("/").join(&relative);
    let result = (|| -> io::Result<()> {
        let source = Connection::open_with_flags(Path::new("/").join(JOURNAL), READ_ONLY)
            .map_err(io::Error::other)?;
        harden_sqlite(&source)?;
        source
            .busy_timeout(Duration::from_secs(5))
            .map_err(io::Error::other)?;
        let mut destination = Connection::open_with_flags(
            &name,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(io::Error::other)?;
        harden_sqlite(&destination)?;
        copy(&source, &mut destination)?;
        destination
            .pragma_update_and_check(None, "journal_mode", "DELETE", |row| {
                row.get::<_, String>(0)
            })
            .map_err(io::Error::other)?;
        let version = destination
            .pragma_query_value(None, "user_version", |row| row.get::<_, u64>(0))
            .map_err(io::Error::other)?;
        if version != expected {
            return Err(io::Error::other("journal schema changed before the backup"));
        }
        let check = destination
            .query_row("PRAGMA integrity_check(1)", [], |row| {
                row.get::<_, String>(0)
            })
            .map_err(io::Error::other)?;
        if check != "ok" {
            return Err(io::Error::other(
                "retained journal did not pass SQLite integrity check",
            ));
        }
        destination
            .close()
            .map_err(|(_, error)| io::Error::other(error))?;
        let (file, _) = regular_file(&name)?;
        rustix::fs::fchmod(&file, Mode::RUSR)?;
        file.sync_all()?;
        rustix::fs::fsync(target.folder(Path::new(folder))?)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&name);
        result?;
    }
    println!("KEPT /{folder}/{BACKUP}");
    Ok(())
}

fn copy(source: &Connection, destination: &mut Connection) -> io::Result<()> {
    let backup = Backup::new(source, destination).map_err(io::Error::other)?;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if Instant::now() >= deadline {
            return Err(io::Error::other(
                "SQLite journal backup did not finish within 30 seconds",
            ));
        }
        match backup.step(128).map_err(io::Error::other)? {
            StepResult::Done => return Ok(()),
            StepResult::More => (),
            _ => thread::sleep(Duration::from_millis(25)),
        }
    }
}

pub(super) fn migrate(expected: u64, mark_before: Option<&[u8]>) -> io::Result<()> {
    run(EXECUTOR, &["migrate"])?;
    if schema()? != Some(expected) {
        return Err(io::Error::other(
            "executor migration did not reach the signed journal schema",
        ));
    }
    if admission_mark()?.as_deref() != mark_before {
        return Err(io::Error::other(
            "executor migration changed the admission mark",
        ));
    }
    run("/usr/sbin/restorecon", &["-R", "/var/lib/rustiron"])
}

fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(true),
        Ok(_) => Err(io::Error::other(format!(
            "expected a regular state file: {}",
            path.display()
        ))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_preserves_committed_rows_and_schema() {
        let source = Connection::open_in_memory().unwrap();
        source.execute_batch("CREATE TABLE admission (mark INTEGER); INSERT INTO admission VALUES(117); PRAGMA user_version=32;").unwrap();
        let mut backup = Connection::open_in_memory().unwrap();
        copy(&source, &mut backup).unwrap();
        let version: u64 = backup
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        let mark: i64 = backup
            .query_row("SELECT mark FROM admission", [], |row| row.get(0))
            .unwrap();
        assert_eq!((version, mark), (32, 117));
    }
}
