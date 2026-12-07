//! Exercise the public export and audit commands with a synthetic source tree.

use std::{
    fs::{self, DirBuilder},
    os::unix::fs::{DirBuilderExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output},
};

use rustix::rand::{GetRandomFlags, getrandom};
use serde_json::{Value, json};

const POLICY: &str = "scripts/release/public-export-policy.json";

struct Fixture {
    root: PathBuf,
    source: PathBuf,
    output: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let mut nonce = [0; 16];
        assert_eq!(
            getrandom(&mut nonce, GetRandomFlags::empty()).unwrap(),
            nonce.len()
        );
        let root = std::env::temp_dir().join(format!(
            "rustiron-public-export-{:032x}",
            u128::from_ne_bytes(nonce)
        ));
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        let fixture = Self {
            source: root.join("internal"),
            output: root.join("public"),
            root,
        };
        let required_files = [
            "CHANGELOG.md",
            "CONTRIBUTING.md",
            "docs/PROJECT_BRIEF.md",
            "docs/DESIGN.md",
            "docs/terminology.md",
            "packaging/README.md",
        ];
        for file in required_files {
            fixture.source_file(file, b"# Public fixture\n");
        }
        fixture.source_file(
            POLICY,
            serde_json::to_vec(&json!({
                "schema": "rustiron-public-export-policy/1",
                "required_files": required_files,
                "source_dirs": ["console", "scripts"],
                "excluded_dir_names": ["node_modules", ".live"],
                "excluded_file_suffixes": [".sqlite", ".log"],
                "excluded_technical_prefixes": ["FIXTURE-"],
                "excluded_technical_names": [],
                "excluded_operator_names": ["README.md"],
                "excluded_source_paths": [POLICY, "scripts/release/public-README.md", "scripts/release/public-SECURITY.md"],
                "forbidden_paths": [POLICY, "HANDOFF.md"],
                "content_rules": [{"label": "private_fixture", "pattern": r"\breserved-fixture\b"}],
                "secret_pattern_allowlist": [],
                "curated_docs": ["README.md", "SECURITY.md", "docs/README.md", "docs/operator/README.md"],
            })).unwrap(),
        );
        fixture.source_file(
            "scripts/release/public-README.md",
            b"# Public template\n\n[Guide](docs/README.md)\n",
        );
        fixture.source_file(
            "scripts/release/public-SECURITY.md",
            b"# Security template\n",
        );
        fixture.source_file("console/README.md", b"# Console\n");
        fixture.source_file("console/.env.local", b"reserved-fixture\n");
        fixture.source_file("console/.live/payload.json", b"reserved-fixture\n");
        fixture.source_file("docs/technical/PRODUCT.md", b"# Product public contract\n");
        fixture.source_file("docs/technical/FIXTURE-PRIVATE.md", b"reserved-fixture\n");
        fixture.source_file("docs/operator/01-BOOTSTRAP.md", b"# Operator contract\n");
        fixture.source_file("HANDOFF.md", b"reserved-fixture\n");
        fixture.git(&["init", "-q"]);
        fixture
    }

    /// The exporter copies only tracked files, so each run first tracks every fixture file.
    fn git(&self, args: &[&str]) {
        let status = Command::new("/usr/bin/git")
            .args(["-c", "core.hooksPath=/dev/null", "-C"])
            .arg(&self.source)
            .args(args)
            .status()
            .unwrap();
        assert!(status.success());
    }

    fn source_file(&self, relative: &str, data: impl AsRef<[u8]>) {
        let path = self.source.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
    }

    fn run(&self, operation: &str, path: &Path, more: &[&str]) -> Output {
        self.git(&["add", "-A"]);
        Command::new(env!("CARGO_BIN_EXE_rustiron-host"))
            .args(["export-public", "--repo"])
            .arg(&self.source)
            .arg(operation)
            .arg(path)
            .args(more)
            .output()
            .unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

fn success(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn refused(output: Output) -> String {
    assert_eq!(
        output.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stderr).unwrap()
}

#[test]
fn exports_and_initializes_a_local_snapshot_from_the_existing_template() {
    let fixture = Fixture::new();
    let report = success(fixture.run("--out", &fixture.output, &["--init-git"]));
    assert_eq!(report["audit"]["violations"], 0);
    assert_eq!(report["git_initialized"], true);
    assert_eq!(
        fs::read(fixture.output.join("README.md")).unwrap(),
        fs::read(fixture.source.join("scripts/release/public-README.md")).unwrap(),
    );
    assert!(!fixture.output.join(POLICY).exists());
    assert!(!fixture.output.join("HANDOFF.md").exists());
    assert!(!fixture.output.join("console/.live").exists());
    assert!(!fixture.output.join("console/.env.local").exists());
    assert!(
        fixture
            .output
            .join("docs/operator/01-BOOTSTRAP.md")
            .is_file()
    );
    assert_eq!(
        success(fixture.run("--audit-only", &fixture.output, &[])),
        report["audit"],
    );
    success(fixture.run("--out", &fixture.output, &["--clean", "--init-git"]));
}

#[test]
fn a_failed_audit_keeps_the_prior_snapshot_during_clean_export() {
    let fixture = Fixture::new();
    fs::create_dir(&fixture.output).unwrap();
    let sentinel = fixture.output.join("keep.txt");
    fs::write(&sentinel, b"previous export\n").unwrap();
    fixture.source_file("console/leak.txt", b"reserved-fixture\n");
    let error = refused(fixture.run("--out", &fixture.output, &["--clean"]));
    assert!(error.contains("private_fixture matched in console/leak.txt"));
    assert!(!error.contains("reserved-fixture"));
    assert_eq!(fs::read(sentinel).unwrap(), b"previous export\n");
    assert!(!fixture.output.join("console").exists());
}

#[test]
fn audit_refuses_directory_symlinks_and_curated_links_outside_the_export() {
    let fixture = Fixture::new();
    success(fixture.run("--out", &fixture.output, &[]));
    let external = fixture.root.join("outside.txt");
    fs::write(external, b"outside the snapshot\n").unwrap();
    fs::write(
        fixture.output.join("README.md"),
        b"[Outside](../outside.txt)\n",
    )
    .unwrap();
    symlink(&fixture.source, fixture.output.join("linked-directory")).unwrap();
    let error = refused(fixture.run("--audit-only", &fixture.output, &[]));
    assert!(error.contains("symlink present in export: linked-directory"));
    assert!(error.contains("broken curated link: README.md -> ../outside.txt"));
}

#[test]
fn clean_refuses_a_destination_that_contains_the_source_checkout() {
    let fixture = Fixture::new();
    let error = refused(fixture.run("--out", &fixture.root, &["--clean"]));
    assert!(error.contains("must be separate from the source repository"));
    assert!(fixture.source.join(POLICY).exists());
}
