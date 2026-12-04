//! Exercise the uninstall archive on disposable filesystem fixtures.

use std::{
    fs::{self, DirBuilder, File},
    io,
    os::{
        fd::OwnedFd,
        unix::{
            fs::{DirBuilderExt, PermissionsExt, symlink},
            net::UnixListener,
        },
    },
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU32, Ordering},
};

use rustiron_host::uninstall_archive::Archive;

static NEXT: AtomicU32 = AtomicU32::new(0);
const STAMP: &str = "uninstall-20261202T120000Z";
const RECORD: &str = "var/lib/rustiron/install-record.json";

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "rustiron-uninstall-archive-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        private(&path);
        private(&path.join("archives"));
        Self(path)
    }

    fn archive(&self) -> Archive {
        Archive::create(&open(&self.0.join("archives")), STAMP).unwrap()
    }

    fn archived(&self, relative: &str) -> PathBuf {
        self.0.join("archives").join(STAMP).join(relative)
    }

    fn credentials(&self) -> PathBuf {
        let etc = self.0.join("etc");
        private(&etc);
        private(&etc.join("rustiron"));
        private(&etc.join("rustiron/receipt-key"));
        fs::write(
            etc.join("rustiron/receipt-key/ed25519"),
            b"fixture private key",
        )
        .unwrap();
        fs::write(
            etc.join("rustiron/receipt-key/ed25519.pub"),
            b"fixture public key",
        )
        .unwrap();
        fs::write(
            etc.join("rustiron/alert-push.url"),
            b"fixture push credential",
        )
        .unwrap();
        etc
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0) {
            eprintln!("fixture cleanup failed for {}: {error}", self.0.display());
        }
    }
}

fn private(path: &Path) {
    DirBuilder::new().mode(0o700).create(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn open(path: &Path) -> OwnedFd {
    File::open(path).unwrap().into()
}

#[test]
fn archive_preserves_evidence_and_the_public_receipt_key() -> io::Result<()> {
    let fixture = Fixture::new();
    let etc = fixture.credentials();
    let source = fixture.0.join("var/lib/rustiron");
    fs::create_dir_all(&source)?;
    let record = fixture.0.join(RECORD);
    fs::write(&record, b"installed record\n")?;
    fs::set_permissions(&record, fs::Permissions::from_mode(0o600))?;

    let journal = source.join("journal");
    private(&journal);
    fs::write(journal.join("events.sqlite"), b"fixture journal")?;
    fs::set_permissions(
        journal.join("events.sqlite"),
        fs::Permissions::from_mode(0o640),
    )?;
    fs::write(journal.join("back\\slash"), b"filename escape")?;
    symlink("../external", journal.join("current"))?;

    let archive = fixture.archive();
    archive.save_selinux(b"local ports\n", b"local contexts\n")?;
    archive.copy_install_record(&open(&fixture.0))?;
    archive.move_entry(&open(&fixture.0), "etc/rustiron")?;
    archive.move_entry(&open(&fixture.0), "var/lib/rustiron/journal")?;
    archive.finish()?;

    assert!(!etc.join("rustiron").exists());
    assert!(!journal.exists());
    assert!(
        !fixture
            .archived("etc/rustiron/receipt-key/ed25519")
            .exists()
    );
    assert!(!fixture.archived("etc/rustiron/alert-push.url").exists());
    assert_eq!(
        fs::read(fixture.archived("etc/rustiron/receipt-key/ed25519.pub"))?,
        b"fixture public key"
    );
    assert_eq!(fs::read(&record)?, fs::read(fixture.archived(RECORD))?);
    assert_eq!(
        fs::metadata(fixture.archived(RECORD))?.permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::read_link(fixture.archived("var/lib/rustiron/journal/current"))?,
        Path::new("../external")
    );
    let manifest = fs::read_to_string(fixture.archived("MANIFEST"))?;
    assert!(!manifest.contains("journal/current"));
    let metadata = fs::read_to_string(fixture.archived("METADATA"))?;
    assert!(metadata.lines().any(|line| line.starts_with("file ")
        && line.ends_with(" 0640 var/lib/rustiron/journal/events.sqlite")));
    assert!(metadata.lines().any(
        |line| line.starts_with("link ") && line.ends_with(" var/lib/rustiron/journal/current")
    ));
    assert_eq!(
        fs::metadata(fixture.archived("MANIFEST"))?
            .permissions()
            .mode()
            & 0o777,
        0o400
    );

    let check = Command::new("sha256sum")
        .args(["-c", "--strict", "--quiet", "MANIFEST"])
        .current_dir(fixture.archived(""))
        .status()?;
    assert!(check.success());
    Ok(())
}

#[test]
fn archive_collision_preserves_existing_destination_and_source_credentials() -> io::Result<()> {
    let fixture = Fixture::new();
    let etc = fixture.credentials();
    let archive = fixture.archive();
    private(&fixture.archived("etc"));
    private(&fixture.archived("etc/rustiron"));
    fs::write(fixture.archived("etc/rustiron/existing"), b"prior evidence")?;
    let error = archive
        .move_entry(&open(&fixture.0), "etc/rustiron")
        .unwrap_err();
    assert!(error.to_string().contains("already exists"));
    assert!(etc.join("rustiron/alert-push.url").exists());
    assert!(etc.join("rustiron/receipt-key/ed25519").exists());
    assert_eq!(
        fs::read(fixture.archived("etc/rustiron/existing"))?,
        b"prior evidence"
    );
    Ok(())
}

#[test]
fn failed_index_leaves_the_moved_evidence_without_a_completion_manifest() -> io::Result<()> {
    let fixture = Fixture::new();
    let source = fixture.0.join("var/lib/rustiron");
    fs::create_dir_all(&source)?;
    let journal = source.join("journal");
    private(&journal);
    let socket = UnixListener::bind(journal.join("fixture.sock"))?;
    let archive = fixture.archive();
    archive.move_entry(&open(&fixture.0), "var/lib/rustiron/journal")?;
    let error = archive.finish().unwrap_err();
    assert!(error.to_string().contains("unsupported file type"));
    assert!(!fixture.archived("MANIFEST").exists());
    assert!(
        fixture
            .archived("var/lib/rustiron/journal/fixture.sock")
            .exists()
    );
    drop(socket);
    Ok(())
}

#[test]
fn archive_refuses_a_source_parent_link() -> io::Result<()> {
    let fixture = Fixture::new();
    private(&fixture.0.join("var"));
    let outside = fixture.0.join("outside");
    private(&outside);
    fs::write(outside.join("journal"), b"other directory")?;
    symlink(&outside, fixture.0.join("var/lib"))?;

    let archive = fixture.archive();
    assert!(
        archive
            .move_entry(&open(&fixture.0), "var/lib/journal")
            .is_err()
    );
    assert!(
        archive
            .move_entry(&open(&fixture.0), "../outside/journal")
            .is_err()
    );
    assert_eq!(fs::read(outside.join("journal"))?, b"other directory");
    assert!(fs::read_dir(fixture.archived(""))?.next().is_none());
    Ok(())
}
