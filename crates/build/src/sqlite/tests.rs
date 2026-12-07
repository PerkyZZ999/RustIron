//! Changed upstream source and a corrupted project-local cache are refused.
//! These tests read the prepared `target/native` cache and its download.

use std::{fs, path::PathBuf};

use super::*;

pub(crate) fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

/// A temporary directory removed on drop.
pub(crate) fn temp() -> Scratch {
    let path = std::env::temp_dir().join(unique_name("rustiron-build-test-").unwrap());
    fs::create_dir(&path).unwrap();
    Scratch(path)
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &to.join(entry.file_name()));
        } else {
            fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
        }
    }
}

fn cache() -> (Pin, String, PathBuf) {
    let root = root();
    let (pin, pin_sha256) = Pin::load(&root).unwrap();
    let destination = pin.default_destination(&root);
    (pin, pin_sha256, destination)
}

fn copied_cache(temp: &Scratch) -> PathBuf {
    let copy = temp.0.join("cache");
    copy_tree(&cache().2, &copy);
    copy
}

fn message(error: io::Error) -> String {
    error.to_string()
}

#[test]
fn append_to_a_valid_archive_is_refused_before_extraction() {
    let (pin, ..) = cache();
    let mut archive = fs::read(pin.download_cache(&root())).unwrap();
    verify_archive(&pin, &archive).unwrap();
    archive.extend_from_slice(b"changed");
    assert!(message(verify_archive(&pin, &archive).unwrap_err()).contains("archive checksum"));
}

#[test]
fn the_independent_amalgamation_checksum_is_enforced() {
    let (mut pin, ..) = cache();
    let archive = fs::read(pin.download_cache(&root())).unwrap();
    pin.source_sha3_256 = "0".repeat(64);
    assert!(message(verify_archive(&pin, &archive).unwrap_err()).contains("amalgamation checksum"));
}

#[test]
fn the_cache_check_covers_every_published_artifact() {
    let (_, pin_sha256, _) = cache();
    let temp = temp();
    let copy = copied_cache(&temp);
    check_cache(&pin_sha256, &copy).unwrap();
    fs::write(copy.join("lib/libsqlite3.a"), b"changed native library").unwrap();
    assert!(message(check_cache(&pin_sha256, &copy).unwrap_err()).contains("artifact checksum"));
}

#[test]
fn the_cache_receipt_cannot_name_other_files() {
    let (_, pin_sha256, destination) = cache();
    let temp = temp();
    let copy = temp.0.join("cache");
    fs::create_dir(&copy).unwrap();
    fs::write(temp.0.join("INPUT_CANARY"), b"known fixture").unwrap();
    let mut receipt: Value =
        serde_json::from_slice(&fs::read(destination.join("receipt.json")).unwrap()).unwrap();
    receipt["artifacts"] = json!({"../INPUT_CANARY": sha256_hex(b"known fixture")});
    fs::write(copy.join("receipt.json"), receipt.to_string()).unwrap();
    assert!(
        message(check_cache(&pin_sha256, &copy).unwrap_err())
            .contains("Unexpected native artifacts")
    );
}

#[test]
fn a_pin_change_refuses_the_cached_native_input() {
    let temp = temp();
    let copy = copied_cache(&temp);
    let (_, pin_sha256, _) = cache();
    check_cache(&pin_sha256, &copy).unwrap();
    assert!(message(check_cache(&"0".repeat(64), &copy).unwrap_err()).contains("pin changed"));
}

#[test]
fn an_explicit_destination_checks_its_own_cache() {
    let temp = temp();
    let copy = copied_cache(&temp);
    let expected: Value =
        serde_json::from_slice(&fs::read(copy.join("receipt.json")).unwrap()).unwrap();
    assert_eq!(prepare(&root(), false, &copy, &[]).unwrap(), expected);
    fs::write(copy.join("lib/libsqlite3.a"), b"changed").unwrap();
    assert!(
        message(prepare(&root(), false, &copy, &[]).unwrap_err()).contains("artifact checksum")
    );
}

fn sides(temp: &Scratch) -> PathBuf {
    let output = temp.0.join("output");
    fs::create_dir(&output).unwrap();
    copy_tree(&cache().2, &output.join("a"));
    copy_tree(&cache().2, &output.join("b"));
    output
}

#[test]
fn identical_verified_caches_match() {
    let temp = temp();
    let result = compare(&root(), &sides(&temp)).unwrap();
    assert_eq!(result["status"], "reproducible");
    assert_eq!(result["differences"], json!([]));
}

#[test]
fn different_but_internally_consistent_builds_do_not_match() {
    let temp = temp();
    let output = sides(&temp);
    let library = output.join("b/lib/libsqlite3.a");
    fs::write(&library, b"another consistent build").unwrap();
    let mut receipt: Value =
        serde_json::from_slice(&fs::read(output.join("b/receipt.json")).unwrap()).unwrap();
    receipt["artifacts"]["lib/libsqlite3.a"] = json!(sha256_file(&library).unwrap());
    fs::write(output.join("b/receipt.json"), receipt.to_string()).unwrap();
    let result = compare(&root(), &output).unwrap();
    assert_eq!(result["status"], "different");
    assert_eq!(result["differences"], json!(["lib/libsqlite3.a"]));
}

#[test]
fn a_missing_or_corrupt_artifact_is_not_reproducible() {
    let temp = temp();
    let output = sides(&temp);
    fs::write(output.join("a/include/sqlite3.h"), b"stale").unwrap();
    assert!(compare(&root(), &output).is_err());
    fs::remove_file(output.join("a/include/sqlite3.h")).unwrap();
    assert!(compare(&root(), &output).is_err());
}

#[test]
fn an_existing_output_is_preserved() {
    let temp = temp();
    fs::write(temp.0.join("keep"), b"keep").unwrap();
    let error = build_twice(&root(), &temp.0).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(temp.0.join("keep")).unwrap(), b"keep");
}
