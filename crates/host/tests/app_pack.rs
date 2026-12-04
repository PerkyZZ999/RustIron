//! Exercise the native packer through its normal CLI.

use std::{
    fs,
    io::Read,
    os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output},
};

use flate2::read::GzDecoder;
use rustix::rand::{GetRandomFlags, getrandom};
use serde_json::Value;

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let mut random = [0; 8];
        assert_eq!(
            getrandom(&mut random, GetRandomFlags::empty()).unwrap(),
            random.len()
        );
        let directory = std::env::temp_dir().join(format!(
            "rustiron-app-pack-test-{:016x}",
            u64::from_ne_bytes(random)
        ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        fs::create_dir(directory.join("dist")).unwrap();
        fs::write(directory.join("dist/index.html"), b"app data").unwrap();
        Self(directory)
    }

    fn pack(&self, out: &Path, extra: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_rustiron-host"))
            .args([
                "app-pack",
                "pack",
                "--preset",
                "static-spa",
                "--site-id",
                "app1",
                "--release-id",
                "r1",
                "--json",
            ])
            .arg("--frontend-dist")
            .arg(self.0.join("dist"))
            .arg("--out")
            .arg(out)
            .args(extra)
            .output()
            .unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn publishes_deterministic_long_paths_and_preserves_existing_bundle() {
    let fixture = Fixture::new();
    let filename = format!("[{}].mjs", "a".repeat(160));
    fs::write(
        fixture.0.join("dist").join(&filename),
        b"long passive member",
    )
    .unwrap();
    let output = fixture.0.join("prepared release");
    fs::create_dir(&output).unwrap();
    let first = fixture.pack(&output, &[]);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert_eq!(
        fs::metadata(&output).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let second = fixture.0.join("second");
    assert!(fixture.pack(&second, &[]).status.success());
    let archive = fs::read(output.join("bundle.tar.gz")).unwrap();
    assert_eq!(archive, fs::read(second.join("bundle.tar.gz")).unwrap());
    let meta: Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(meta["file_count"], 2);
    assert_eq!(meta["total_bytes"], 27);
    let mut tar = tar::Archive::new(GzDecoder::new(archive.as_slice()));
    let mut entries = tar.entries().unwrap();
    let mut file = entries.next().unwrap().unwrap();
    assert_eq!(
        file.path().unwrap().as_ref(),
        Path::new("frontend").join(filename)
    );
    assert_eq!(file.header().uid().unwrap(), 0);
    assert_eq!(file.header().mtime().unwrap(), 0);
    assert_eq!(file.header().mode().unwrap(), 0o644);
    let mut contents = Vec::new();
    file.read_to_end(&mut contents).unwrap();
    assert_eq!(contents, b"long passive member");
    assert_eq!(fixture.pack(&output, &[]).status.code(), Some(1));
    assert_eq!(archive, fs::read(output.join("bundle.tar.gz")).unwrap());
    assert_eq!(
        first.stdout,
        fs::read(output.join("release-meta.json")).unwrap()
    );
    assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 3);
}

#[test]
fn refuses_environment_secrets_and_symlinks_before_publication() {
    let fixture = Fixture::new();
    let secret = fixture.0.join("dist/.env.staging");
    let output = fixture.0.join("release");
    fs::write(&secret, b"SECRET=fixture-value").unwrap();
    let refused = fixture.pack(&output, &[]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("environment file refused"));
    assert!(!String::from_utf8_lossy(&refused.stderr).contains("fixture-value"));
    assert!(!output.exists());
    fs::remove_file(secret).unwrap();
    symlink(
        fixture.0.join("dist/index.html"),
        fixture.0.join("dist/copy.html"),
    )
    .unwrap();
    let refused = fixture.pack(&output, &[]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("symlink"));
    assert!(!output.exists());
}
