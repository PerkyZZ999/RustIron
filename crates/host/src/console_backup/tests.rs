use std::fs;

use rusqlite::Connection;

use super::*;
use std::os::unix::fs::PermissionsExt;

struct Temp(PathBuf);

impl Drop for Temp {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}

/// A Console state directory with live WAL databases, as the Console opens them.
fn state() -> (Temp, Connection) {
    let root = std::env::temp_dir()
        .join(rustiron_host::workspace::unique_name("console-backup-").unwrap());
    fs::create_dir(&root).unwrap();
    let state = root.join("state");
    fs::create_dir(&state).unwrap();
    let auth = Connection::open(state.join("auth.sqlite")).unwrap();
    auth.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA user_version=1;
         CREATE TABLE user(name TEXT); INSERT INTO user VALUES ('admin');",
    )
    .unwrap();
    let mail = Connection::open(state.join("mail.sqlite")).unwrap();
    mail.execute_batch("PRAGMA journal_mode=WAL; PRAGMA user_version=1; CREATE TABLE box(a);")
        .unwrap();
    fs::write(state.join(SECRET), b"secret-bytes").unwrap();
    (Temp(root), auth)
}

fn users(path: &Path) -> Vec<String> {
    let db = Connection::open(path).unwrap();
    let mut rows = db.prepare("SELECT name FROM user ORDER BY name").unwrap();
    rows.query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

#[test]
fn a_backup_taken_while_the_console_writes_restores_its_rows() {
    let (temp, auth) = state();
    let state = temp.0.join("state");
    let backup = temp.0.join("backup");
    // The open connection keeps rows in the WAL, which a raw file copy would miss.
    let manifest = create(&state, &backup).unwrap();
    assert_eq!(manifest["files"]["auth.sqlite"]["user_version"], 1);
    assert_eq!(users(&backup.join("auth.sqlite")), ["admin"]);
    check(&backup).unwrap();
    assert_eq!(
        create(&state, &backup).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );

    auth.execute("INSERT INTO user VALUES ('later')", [])
        .unwrap();
    drop(auth);
    let restored = restore(&backup, &state).unwrap();
    assert_eq!(users(&state.join("auth.sqlite")), ["admin"]);
    assert_eq!(fs::read(state.join(SECRET)).unwrap(), b"secret-bytes");
    let mode = fs::metadata(state.join("auth.sqlite"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    let kept = PathBuf::from(restored["kept"].as_str().unwrap());
    assert_eq!(users(&kept.join("auth.sqlite")), ["admin", "later"]);
}

#[test]
fn mail_is_optional_and_auth_is_required() {
    let (temp, _auth) = state();
    let state = temp.0.join("state");
    fs::remove_file(state.join("mail.sqlite")).unwrap();
    let manifest = create(&state, &temp.0.join("a")).unwrap();
    assert!(manifest["files"].get("mail.sqlite").is_none());
    check(&temp.0.join("a")).unwrap();
    fs::rename(state.join("auth.sqlite"), temp.0.join("moved")).unwrap();
    assert!(create(&state, &temp.0.join("b")).is_err());
}

#[test]
fn a_changed_extra_or_newer_backup_is_refused() {
    let (temp, _auth) = state();
    let state = temp.0.join("state");
    let backup = temp.0.join("backup");
    create(&state, &backup).unwrap();

    fs::write(backup.join("extra"), b"x").unwrap();
    assert!(check(&backup).is_err());
    fs::remove_file(backup.join("extra")).unwrap();

    let secret = backup.join(SECRET);
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&secret, b"changed").unwrap();
    assert!(check(&backup).is_err());
    assert!(restore(&backup, &state).is_err());
    assert_eq!(fs::read(state.join(SECRET)).unwrap(), b"secret-bytes");

    let newer = temp.0.join("newer");
    Connection::open(state.join("auth.sqlite"))
        .unwrap()
        .execute_batch("PRAGMA user_version=2;")
        .unwrap();
    create(&state, &newer).unwrap();
    assert!(check(&newer).unwrap_err().to_string().contains("schema 2"));
}
