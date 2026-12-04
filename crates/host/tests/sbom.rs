//! Exercise the release SBOM commands at the input and schema boundaries.

use std::{
    fs::{self, DirBuilder},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use rustix::rand::{GetRandomFlags, getrandom};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const SCHEMA_DIR: &str = "scripts/release/schemas/cyclonedx-1.6";

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let mut nonce = [0; 16];
        assert_eq!(
            getrandom(&mut nonce, GetRandomFlags::empty()).unwrap(),
            nonce.len()
        );
        let path =
            std::env::temp_dir().join(format!("rustiron-sbom-{:032x}", u128::from_ne_bytes(nonce)));
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }

    fn command(&self, operation: &str, repo: &Path) -> Output {
        Command::new(env!("CARGO_BIN_EXE_rustiron-host"))
            .args(["sbom", operation, "--repo"])
            .arg(repo)
            .arg(self.0.join("bom.json"))
            .output()
            .unwrap()
    }

    fn write(&self, name: &str, bytes: impl AsRef<[u8]>) {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    fn sbom(&self, bom: &Value) {
        self.write("bom.json", serde_json::to_vec(bom).unwrap());
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn accepted(output: Output) {
    assert!(output.status.success(), "{output:?}");
}

fn refused(output: Output, code: i32, message: &str) {
    assert_eq!(output.status.code(), Some(code), "{output:?}");
    let diagnostics = [output.stdout, output.stderr].concat();
    let diagnostics = String::from_utf8(diagnostics).unwrap();
    assert!(diagnostics.contains(message), "{diagnostics}");
    assert!(
        !diagnostics.contains("UNTRUSTED_INPUT_MARKER"),
        "{diagnostics}"
    );
}

#[test]
fn full_schema_checks_linked_formats_and_the_spdx_subschema() {
    let work = Fixture::new();
    let repo = repository();
    let mut bom = json!({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"timestamp": "2026-12-03T12:34:56Z", "authors": [{"email": "fixture@bücher.example"}]},
        "components": [{"type": "library", "name": "fixture",
                        "licenses": [{"license": {"id": "MIT"}}]}],
        "signature": {"algorithm": "RS256", "value": "fixture"},
    });
    work.sbom(&bom);
    accepted(work.command("validate", &repo));
    bom["components"][0]["licenses"][0]["license"]["id"] = json!("UNTRUSTED_INPUT_MARKER");
    work.sbom(&bom);
    refused(work.command("validate", &repo), 1, "schema rule");
    bom["components"][0]["licenses"][0]["license"]["id"] = json!("MIT");
    bom["metadata"]["authors"][0]["email"] = json!("UNTRUSTED_INPUT_MARKER");
    work.sbom(&bom);
    refused(work.command("validate", &repo), 1, "schema rule format");
}

#[test]
fn schema_validation_refuses_duplicate_members_before_schema_evaluation() {
    let fixture = Fixture::new();
    fixture.write(
        "bom.json",
        br#"{"bomFormat":"CycloneDX","specVersion":"UNTRUSTED_INPUT_MARKER","specVersion":"1.6","version":1}"#,
    );
    refused(
        fixture.command("validate", &repository()),
        1,
        "unique object members",
    );
}

#[test]
fn changed_schema_bytes_are_a_setup_failure() {
    let fixture = Fixture::new();
    let source = repository().join(SCHEMA_DIR);
    for filename in [
        "pin.toml",
        "bom-1.6.schema.json",
        "spdx.schema.json",
        "jsf-0.82.schema.json",
    ] {
        fixture.write(
            &format!("{SCHEMA_DIR}/{filename}"),
            fs::read(source.join(filename)).unwrap(),
        );
    }
    let path = format!("{SCHEMA_DIR}/spdx.schema.json");
    let mut modified = fs::read(fixture.0.join(&path)).unwrap();
    modified.push(b' ');
    fixture.write(&path, modified);
    fixture.sbom(&json!({"bomFormat":"CycloneDX","specVersion":"1.6","version":1}));
    refused(
        fixture.command("validate", &fixture.0),
        2,
        "pinned schema checksum differs",
    );
}

#[test]
fn check_requires_both_the_locked_cargo_hash_and_exact_sqlite_component() {
    let fixture = Fixture::new();
    let lock = format!(
        "version = 4\n[[package]]\nname = \"example\"\nversion = \"1.0.0\"\nchecksum = \"{}\"\n",
        "a".repeat(64)
    );
    fixture.write("Cargo.lock", &lock);
    fixture.write(
        "native/sqlite.toml",
        format!("version = \"3.54.1\"\nurl = \"https://example.invalid/sqlite.zip\"\narchive_sha3_256 = \"{}\"\n", "b".repeat(64)),
    );
    let mut bom = json!({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"properties": [{"name": "rustiron:cargo_lock_sha256", "value": digest(lock.as_bytes())}]},
        "components": [
            {"type": "library", "name": "example", "version": "1.0.0",
             "purl": "pkg:cargo/example@1.0.0", "bom-ref": "pkg:cargo/example@1.0.0",
             "hashes": [{"alg": "SHA-256", "content": "a".repeat(64)}]},
            {"type": "library", "name": "sqlite", "version": "3.54.1", "bom-ref": "native/sqlite@3.54.1",
             "hashes": [{"alg": "SHA3-256", "content": "b".repeat(64)}],
             "licenses": [{"license": {"name": "blessing (public domain)"}}],
             "externalReferences": [{"type": "distribution", "url": "https://example.invalid/sqlite.zip"}],
             "properties": [{"name": "rustiron:source", "value": "native/sqlite.toml"}]}
         ],
    });
    fixture.sbom(&bom);
    accepted(fixture.command("check", &fixture.0));
    bom["components"][0]["hashes"][0]["content"] = json!("0".repeat(64));
    fixture.sbom(&bom);
    refused(
        fixture.command("check", &fixture.0),
        1,
        "checksums differ from Cargo.lock",
    );
    bom["components"][0]["hashes"][0]["content"] = json!("a".repeat(64));
    bom["components"][1]["hashes"][0]["content"] = json!("0".repeat(64));
    fixture.sbom(&bom);
    refused(
        fixture.command("check", &fixture.0),
        1,
        "expected exactly the pinned SQLite component",
    );
}
