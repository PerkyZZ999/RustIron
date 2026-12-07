//! Binary inventory, native link provenance, source and tool identity checks.

use std::{fs, os::unix::fs::symlink, path::PathBuf};

use super::*;
use crate::sqlite::{
    Scratch,
    tests::{root, temp},
};

fn metadata(root: &Path) -> Value {
    json!({
        "workspace_members": ["member"],
        "packages": [
            {
                "id": "member", "name": "member", "source": null,
                "manifest_path": root.join("crates/member/Cargo.toml"),
                "targets": [{"kind": ["bin"], "name": "rustiron"}],
            },
            {
                "id": "dependency", "name": "dependency", "source": "registry+fixture",
                "targets": [{"kind": ["bin"], "name": "dependency-tool"}],
            },
            {"id": "binding", "name": "libsqlite3-sys", "source": "registry+fixture", "targets": []},
        ],
    })
}

fn binary(directory: &Path, name: &str, content: &[u8]) {
    fs::create_dir_all(directory).unwrap();
    let path = directory.join(name);
    fs::write(&path, content).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|name| (*name).to_owned()).collect()
}

#[test]
fn the_expected_inventory_uses_only_workspace_binaries() {
    assert_eq!(expected_binaries(&metadata(&root())).unwrap(), ["rustiron"]);
}

#[test]
fn duplicate_empty_or_conditional_inventories_are_refused() {
    let mut duplicate = metadata(&root());
    duplicate["packages"][0]["targets"]
        .as_array_mut()
        .unwrap()
        .push(json!({"kind": ["bin"], "name": "rustiron"}));
    assert!(expected_binaries(&duplicate).is_err());
    let mut empty = metadata(&root());
    empty["packages"][0]["targets"] = json!([]);
    assert!(expected_binaries(&empty).is_err());
    let mut conditional = metadata(&root());
    conditional["packages"][0]["targets"][0]["required-features"] = json!(["extra"]);
    assert!(expected_binaries(&conditional).is_err());
}

#[test]
fn binary_comparison_needs_the_exact_inventory_with_regular_files() {
    let temp = temp();
    let (left, right) = (temp.0.join("a"), temp.0.join("b"));
    binary(&left, "rustiron", b"same binary");
    binary(&right, "rustiron", b"same binary");
    let expected = names(&["rustiron"]);
    assert_eq!(
        compare_binaries(&left, &right, &expected).unwrap()["status"],
        "reproducible"
    );
    assert!(compare_binaries(&left, &right, &names(&["missing", "rustiron"])).is_err());
    binary(&right, "rustiron", b"changed binary");
    let result = compare_binaries(&left, &right, &expected).unwrap();
    assert_eq!(result["status"], "different");
    assert_eq!(result["differences"], json!(["rustiron"]));
    binary(&right, "extra", b"unexpected");
    assert!(compare_binaries(&left, &right, &expected).is_err());
    fs::remove_file(right.join("extra")).unwrap();
    fs::remove_file(left.join("rustiron")).unwrap();
    symlink(right.join("rustiron"), left.join("rustiron")).unwrap();
    assert!(compare_binaries(&left, &right, &expected).is_err());
}

fn link_record(log: &Path, native: &Path, libraries: Value) {
    let record = json!({
        "reason": "build-script-executed",
        "package_id": "binding",
        "linked_paths": [format!("native={}", native.join("lib").display())],
        "linked_libs": libraries,
    });
    fs::write(log, format!("{record}\n")).unwrap();
}

#[test]
fn only_the_private_static_sqlite_link_passes() {
    let temp = temp();
    let (left, right) = (temp.0.join("a"), temp.0.join("b"));
    fs::create_dir_all(left.join("lib")).unwrap();
    fs::create_dir_all(right.join("lib")).unwrap();
    let log = temp.0.join("cargo.jsonl");
    link_record(&log, &left, json!(["static=sqlite3", "m"]));
    assert_eq!(
        verify_sqlite_linkage(&log, "binding", &left).unwrap(),
        left.join("lib").to_str().unwrap()
    );
    assert!(verify_sqlite_linkage(&log, "binding", &right).is_err());
    link_record(&log, &left, json!(["sqlite3"]));
    assert!(verify_sqlite_linkage(&log, "binding", &left).is_err());
    link_record(&log, &left, json!([42]));
    assert!(verify_sqlite_linkage(&log, "binding", &left).is_err());
    fs::write(&log, "{\"reason\":\"build-finished\",\"success\":true}\n").unwrap();
    assert!(verify_sqlite_linkage(&log, "binding", &left).is_err());
}

#[test]
fn an_existing_output_is_preserved() {
    let temp = temp();
    fs::write(temp.0.join("keep"), b"keep").unwrap();
    let metadata = metadata(&root());
    let error = build(&root(), &temp.0, &metadata, "fixture", "host", &json!({})).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(temp.0.join("keep")).unwrap(), b"keep");
}

/// A complete fixture output for `check`, linked with copies of the real native cache.
fn complete(output: &Path) {
    let (pin, _) = sqlite::Pin::load(&root()).unwrap();
    for side in ["a", "b"] {
        let native = output.join("native").join(side);
        fs::create_dir_all(native.join("lib/pkgconfig")).unwrap();
        fs::create_dir_all(native.join("include")).unwrap();
        let cache = pin.default_destination(&root());
        for name in sqlite::ARTIFACTS.into_iter().chain(["receipt.json"]) {
            fs::copy(cache.join(name), native.join(name)).unwrap();
        }
        binary(
            &output.join(format!("target-{side}/fixture-host/release")),
            "rustiron",
            b"same binary",
        );
        link_record(
            &output.join(format!("cargo-{side}.jsonl")),
            &native,
            json!(["static=sqlite3"]),
        );
    }
}

#[test]
fn complete_outputs_match_and_native_differences_propagate() {
    let temp = temp();
    complete(&temp.0);
    let metadata = metadata(&root());
    let result = check(&root(), &temp.0, &metadata, "fixture-host").unwrap();
    assert_eq!(result["status"], "reproducible");
    assert_eq!(result["expected_binaries"], json!(["rustiron"]));
    let header = temp.0.join("native/b/include/sqlite3.h");
    fs::write(&header, b"different native header").unwrap();
    let receipt = temp.0.join("native/b/receipt.json");
    let mut record: Value = serde_json::from_slice(&fs::read(&receipt).unwrap()).unwrap();
    record["artifacts"]["include/sqlite3.h"] = json!(sha256_file(&header).unwrap());
    fs::write(&receipt, record.to_string()).unwrap();
    let result = check(&root(), &temp.0, &metadata, "fixture-host").unwrap();
    assert_eq!(result["status"], "different");
    assert_eq!(result["differences"], json!(["native/include/sqlite3.h"]));
}

#[test]
fn the_second_build_cannot_use_the_first_native_library() {
    let temp = temp();
    complete(&temp.0);
    link_record(
        &temp.0.join("cargo-b.jsonl"),
        &temp.0.join("native/a"),
        json!(["static=sqlite3"]),
    );
    assert!(check(&root(), &temp.0, &metadata(&root()), "fixture-host").is_err());
}

/// A fixture source tree with a recorded `result.json`.
fn source_fixture(temp: &Scratch) -> (PathBuf, PathBuf, Value) {
    let source = temp.0.join("source");
    for name in SOURCE_FILES.into_iter().chain([
        "crates/member/Cargo.toml",
        "crates/member/src/main.rs",
        "crates/member/src/asset.php",
    ]) {
        let path = source.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, format!("fixture {name}")).unwrap();
    }
    let toolchain = toml::from_str::<toml::Table>(
        &fs::read_to_string(root().join("rust-toolchain.toml")).unwrap(),
    )
    .unwrap()["toolchain"]["channel"]
        .as_str()
        .unwrap()
        .to_owned();
    let inputs = build_inputs(&source, &toolchain, Some("fixture-host")).unwrap();
    let output = temp.0.join("output");
    fs::create_dir(&output).unwrap();
    fs::write(output.join("result.json"), inputs.to_string()).unwrap();
    (source, output, inputs)
}

fn verify(source: &Path, output: &Path, inputs: &Value) -> io::Result<Value> {
    verify_build_inputs(
        source,
        output,
        inputs["toolchain"].as_str().unwrap(),
        "fixture-host",
    )
}

#[test]
fn recorded_inputs_must_equal_the_current_ones() {
    let temp = temp();
    let (source, output, inputs) = source_fixture(&temp);
    assert_eq!(verify(&source, &output, &inputs).unwrap(), inputs);
    for (field, value) in [
        ("cargo_lock_sha256", json!("0".repeat(64))),
        ("toolchain", json!("other-toolchain")),
        ("host", json!("other-host")),
        ("build_tools", json!({"profile": TOOL_PROFILE, "tools": {}})),
        ("source_inputs", Value::Null),
    ] {
        let mut changed = inputs.clone();
        changed[field] = value;
        fs::write(output.join("result.json"), changed.to_string()).unwrap();
        assert!(verify(&source, &output, &inputs).is_err(), "{field}");
    }
}

#[test]
fn every_source_change_is_refused() {
    type Change = fn(&Path);
    let changes: [Change; 8] = [
        |source| fs::write(source.join("crates/member/src/main.rs"), "changed").unwrap(),
        |source| fs::remove_file(source.join("crates/member/src/asset.php")).unwrap(),
        |source| fs::write(source.join("crates/member/src/extra.rs"), "untracked").unwrap(),
        |source| fs::write(source.join(".cargo/config.toml"), "different").unwrap(),
        |source| fs::write(source.join(".cargo/config"), "new legacy").unwrap(),
        |source| fs::write(source.join("native/sqlite.toml"), "different pin").unwrap(),
        |source| {
            let file = source.join("crates/member/src/main.rs");
            let outside = source.join("../outside.rs");
            fs::rename(&file, &outside).unwrap();
            symlink(&outside, &file).unwrap();
        },
        |source| {
            let directory = source.join("crates/member/src");
            let outside = source.join("../outside");
            fs::rename(&directory, &outside).unwrap();
            symlink(&outside, &directory).unwrap();
        },
    ];
    for (index, change) in changes.into_iter().enumerate() {
        let temp = temp();
        let (source, output, inputs) = source_fixture(&temp);
        change(&source);
        assert!(verify(&source, &output, &inputs).is_err(), "change {index}");
    }
    let temp = temp();
    let (source, output, inputs) = source_fixture(&temp);
    let file = source.join("crates/member/src/main.rs");
    fs::remove_file(&file).unwrap();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &file,
        rustix::fs::FileType::Fifo,
        0o600.into(),
        0,
    )
    .unwrap();
    assert!(verify(&source, &output, &inputs).is_err());
}

#[test]
fn local_packages_outside_the_crate_tree_are_refused() {
    let temp = temp();
    let (source, ..) = source_fixture(&temp);
    validate_source_layout(&source, &metadata(&source)).unwrap();
    let mut outside = metadata(&source);
    fs::create_dir(source.join("vendor")).unwrap();
    fs::write(source.join("vendor/Cargo.toml"), "").unwrap();
    outside["packages"][0]["manifest_path"] = json!(source.join("vendor/Cargo.toml"));
    assert!(validate_source_layout(&source, &outside).is_err());
}

fn tool(temp: &Scratch, script: &str) -> PathBuf {
    let path = temp.0.join("tool");
    fs::write(&path, script).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[test]
fn tool_identity_records_the_resolved_bytes_and_selected_path() {
    let temp = temp();
    let tool = tool(&temp, "#!/bin/sh\nprintf 'fixture tool 1\\n'\n");
    let link = temp.0.join("link");
    symlink(&tool, &link).unwrap();
    let identity = tool_identity(&link, &["--version"]).unwrap();
    assert_eq!(identity["requested_path"], link.to_str().unwrap());
    assert_eq!(identity["path"], tool.to_str().unwrap());
    assert_eq!(identity["sha256"], sha256_file(&tool).unwrap());
    assert_eq!(identity["version"], "fixture tool 1");
    let twin = temp.0.join("twin");
    fs::copy(&tool, &twin).unwrap();
    fs::remove_file(&link).unwrap();
    symlink(&twin, &link).unwrap();
    let retargeted = tool_identity(&link, &["--version"]).unwrap();
    assert_eq!(retargeted["sha256"], identity["sha256"]);
    assert_ne!(retargeted, identity);
    fs::write(&tool, "#!/bin/sh\nprintf '%s\\n' \"$0\"\n").unwrap();
    fs::remove_file(&link).unwrap();
    symlink(&tool, &link).unwrap();
    assert_eq!(
        tool_identity(&link, &["--version"]).unwrap()["version"],
        link.to_str().unwrap()
    );
}

#[test]
fn unusable_tools_are_refused() {
    let temp = temp();
    let path = tool(&temp, "#!/bin/sh\nexit 0\n");
    assert!(tool_identity(&path, &["--version"]).is_err());
    fs::write(&path, "#!/bin/sh\nexit 1\n").unwrap();
    assert!(tool_identity(&path, &["--version"]).is_err());
    fs::write(&path, "#!/bin/sh\necho fine\n").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(tool_identity(&path, &["--version"]).is_err());
    fs::remove_file(&path).unwrap();
    assert_eq!(
        tool_identity(&path, &["--version"]).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &path,
        rustix::fs::FileType::Fifo,
        0o700.into(),
        0,
    )
    .unwrap();
    assert!(tool_identity(&path, &["--version"]).is_err());
}

#[test]
fn recorded_tools_override_inherited_selection_and_wrappers() {
    let tools = json!({"tools": {"cargo": {"path": "/fixture/cargo"}, "rustc": {"path": "/fixture/rustc"}}});
    // The test process environment holds no compiler selection to clear, so check the result alone.
    let environment: BTreeMap<_, _> = tool_environment("fixture", &tools).into_iter().collect();
    assert_eq!(environment["CARGO"], "/fixture/cargo");
    assert_eq!(environment["RUSTC"], "/fixture/rustc");
    assert_eq!(environment["RUSTC_WRAPPER"], "");
    assert_eq!(environment["RUSTC_WORKSPACE_WRAPPER"], "");
    assert_eq!(environment["RUSTUP_TOOLCHAIN"], "fixture");
    for name in [
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_BUILD_RUSTC",
        "CARGO_BUILD_TARGET",
    ] {
        assert!(!environment.contains_key(name), "{name}");
    }
}

#[test]
fn compilation_executes_the_recorded_cargo() {
    let temp = temp();
    let cargo = tool(
        &temp,
        "#!/bin/sh\nprintf '%s|%s|%s\\n' \"$1\" \"$RUSTC\" \"$CARGO\"\n",
    );
    let tools = json!({"tools": {"cargo": {"path": cargo}, "rustc": {"path": "/fixture/rustc"}}});
    let output = temp.0.join("out");
    fs::create_dir_all(output.join("native/a")).unwrap();
    let result = compile_side(&temp.0, &output, "a", "fixture", "host", 1, &tools).unwrap();
    assert_eq!(result["command"][0], cargo.to_str().unwrap());
    assert_eq!(
        fs::read_to_string(output.join("cargo-a.jsonl")).unwrap(),
        format!("--config|/fixture/rustc|{}\n", cargo.display())
    );
}
