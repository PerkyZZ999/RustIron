//! Check both EmDash commands through the native host CLI.

use std::{
    fs,
    os::unix::fs::{DirBuilderExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output},
};

use rustiron_host::staged_payload::sha256;
use rustix::rand::{GetRandomFlags, getrandom};
use serde_json::Value;

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let mut nonce = [0_u8; 8];
        assert_eq!(
            getrandom(&mut nonce, GetRandomFlags::empty()).unwrap(),
            nonce.len()
        );
        let root = std::env::temp_dir().join(format!(
            "rustiron-emdash-recipe-{:016x}",
            u64::from_ne_bytes(nonce)
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        Self(root)
    }

    fn source(&self, name: &str, version: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::create_dir_all(path.join("dist/server")).unwrap();
        fs::write(path.join("dist/server/entry.mjs"), "export {};\n").unwrap();
        fs::write(path.join("dist/migrate.mjs"), "export {};\n").unwrap();
        fs::write(path.join("LICENSE"), "MIT License\n").unwrap();
        fs::write(path.join("bun.lock"), "{}\n").unwrap();
        fs::write(
            path.join("package.json"),
            format!(r#"{{"dependencies":{{"emdash":"{version}"}}}}"#),
        )
        .unwrap();
        path
    }

    fn run(&self, command: &str, source: &str, out: &str, options: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_rustiron-host"))
            .current_dir(&self.0)
            .args([
                "emdash-recipe",
                command,
                "--src",
                source,
                "--out",
                out,
                "--release-id",
                "emdash-release",
                "--entrypoint",
                "dist/server/entry.mjs",
            ])
            .args(options)
            .output()
            .unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn metadata(root: &Path, file: &str, result: Output) -> Value {
    assert!(result.status.success(), "{result:?}");
    assert_eq!(fs::read(root.join(file)).unwrap(), result.stdout);
    let document: Value = serde_json::from_slice(&result.stdout).unwrap();
    for (key, filename) in [
        ("artifact_sha256", "bundle.tar.gz"),
        ("manifest_sha256", "manifest.sha256"),
    ] {
        assert_eq!(
            document[key],
            sha256(fs::File::open(root.join(filename)).unwrap()).unwrap()
        );
    }
    document
}

#[test]
fn packages_a_deterministic_release_and_reads_its_metadata_for_an_upgrade() {
    let fixture = Fixture::new();
    let source = fixture.source("starter", "1.6.0");
    let passive = source.join("node_modules/@emdash-cms/blocks");
    fs::create_dir_all(&passive).unwrap();
    fs::write(passive.join("sitemap-[collection].mjs"), "export {};\n").unwrap();
    let args = ["--migration-entrypoint", "dist/migrate.mjs"];
    let output = fixture.0.join("release");
    let release = metadata(
        &output,
        "release-meta.json",
        fixture.run("package-release", "starter", "release", &args),
    );
    assert_eq!(release["runtime"], "node_22_v1");
    assert_eq!(release["emdash_version"], "1.6.0");
    assert_eq!(release["lockfile"], "bun.lock");
    assert!(
        fs::read_to_string(output.join("manifest.sha256"))
            .unwrap()
            .contains("node_modules/@emdash-cms/blocks/sitemap-[collection].mjs")
    );
    let second = fixture.run("package-release", "starter", "second", &args);
    assert!(second.status.success(), "{second:?}");
    assert_eq!(
        fs::read(output.join("bundle.tar.gz")).unwrap(),
        fs::read(fixture.0.join("second/bundle.tar.gz")).unwrap()
    );
    assert_eq!(
        fixture
            .run("package-release", "starter", "release", &args)
            .status
            .code(),
        Some(1)
    );

    fixture.source("candidate", "1.6.1");
    let args = [
        "--baseline-meta",
        "release/release-meta.json",
        "--migration-entrypoint",
        "dist/migrate.mjs",
        "--to-version",
        "1.6.1",
    ];
    let upgrade = metadata(
        &fixture.0.join("upgrade"),
        "upgrade-meta.json",
        fixture.run("prepare-upgrade", "candidate", "upgrade", &args),
    );
    assert_eq!(upgrade["from_emdash_version"], "1.6.0");
    assert_eq!(upgrade["to_emdash_version"], "1.6.1");
    assert_eq!(upgrade["from_lockfile_sha256"], release["lockfile_sha256"]);
    assert_eq!(upgrade["requires_capture"], true);
    assert_eq!(upgrade["target_fingerprint"].as_str().unwrap().len(), 64);
}

#[test]
fn refuses_unapproved_source_inputs_before_creating_output() {
    let fixture = Fixture::new();
    let source = fixture.source("starter", "1.6.0");
    symlink("package.json", source.join("link")).unwrap();
    assert_eq!(
        fixture
            .run("package-release", "starter", "linked", &[])
            .status
            .code(),
        Some(1)
    );
    assert!(!fixture.0.join("linked").exists());
    fs::remove_file(source.join("link")).unwrap();
    fs::write(source.join(".env"), "FIXTURE=private\n").unwrap();
    assert_eq!(
        fixture
            .run("package-release", "starter", "dotenv", &[])
            .status
            .code(),
        Some(1)
    );
    assert!(!fixture.0.join("dotenv").exists());
    fs::remove_file(source.join(".env")).unwrap();
    fs::write(
        source.join("package-lock.json"),
        r#"{"packages":{"node_modules/emdash":{"version":"1.6.0","integrity":"wrong"}}}"#,
    )
    .unwrap();
    assert_eq!(
        fixture
            .run("package-release", "starter", "integrity", &[])
            .status
            .code(),
        Some(1)
    );
    assert!(!fixture.0.join("integrity").exists());
}
