//! Exercise WordPress recipe production through the host CLI.

use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{Read, Write},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use md5::Md5;
use rustix::rand::{GetRandomFlags, getrandom};
use serde_json::json;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let mut nonce = [0; 8];
        assert_eq!(
            getrandom(&mut nonce, GetRandomFlags::empty()).unwrap(),
            nonce.len()
        );
        let directory = std::env::temp_dir().join(format!(
            "rustiron-wordpress-recipe-{:016x}",
            u64::from_ne_bytes(nonce)
        ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        Self(directory)
    }

    fn command(&self, out: &str, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_rustiron-host"))
            .current_dir(&self.0)
            .args(["wordpress-recipe", out])
            .args(args)
            .output()
            .unwrap()
    }

    fn write(&self, name: &str, bytes: impl AsRef<[u8]>) {
        fs::write(self.0.join(name), bytes).unwrap();
    }

    fn folder(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::create_dir(&path).unwrap();
        path
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn write_zip(path: &Path, members: &[(&str, &[u8])], symlink: bool) {
    let mut archive = ZipWriter::new(File::create(path).unwrap());
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    for (name, bytes) in members {
        archive.start_file(*name, options).unwrap();
        archive.write_all(bytes).unwrap();
    }
    if symlink {
        archive
            .add_symlink("sample/link", "readme.txt", options)
            .unwrap();
    }
    archive.finish().unwrap();
}

fn recipe_members(recipe: &[u8]) -> BTreeMap<String, Vec<u8>> {
    let mut archive = tar::Archive::new(recipe);
    archive
        .entries()
        .unwrap()
        .map(|entry| {
            let mut entry = entry.unwrap();
            assert!(entry.header().entry_type().is_file());
            assert_eq!(entry.header().mode().unwrap(), 0o644);
            assert_eq!(entry.header().mtime().unwrap(), 0);
            let name = entry.path().unwrap().to_string_lossy().into_owned();
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes).unwrap();
            (name, bytes)
        })
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn builds_deterministic_core_recipe_and_checks_both_upstream_digests() {
    let work = Fixture::new();
    let version = b"<?php\n$wp_version = '7.1.4';\n";
    let archive = work.0.join("core.zip");
    write_zip(
        &archive,
        &[
            ("wordpress/wp-includes/version.php", version),
            ("wordpress/wp-content/index.php", b"<?php\n"),
        ],
        false,
    );
    let bytes = fs::read(&archive).unwrap();
    let published = hex(&Sha1::digest(&bytes));
    let md5 = hex(&Md5::digest(version));
    work.write("core.sha1", format!("{published}  core.zip\n"));
    let checksums = json!({"checksums":{"7.1.4":{"wp-includes/version.php": md5}}});
    work.write("core.json", serde_json::to_vec(&checksums).unwrap());
    let args = ["--core", "7.1.4", "core.zip", "core.sha1", "core.json"];
    let first = work.folder("first");
    let second = work.folder("second");
    let invalid = work.folder("invalid");
    let report = work.command("first", &args);
    assert!(report.status.success(), "{report:?}");
    let recipe = fs::read(first.join("recipe.tar")).unwrap();
    assert_eq!(work.command("second", &args).stdout, report.stdout);
    assert_eq!(fs::read(second.join("recipe.tar")).unwrap(), recipe);
    let members = recipe_members(&recipe);
    assert_eq!(members.len(), 3);
    assert_eq!(members["core/wordpress/wp-includes/version.php"], version);
    let manifest = &members["manifest"];
    assert!(
        String::from_utf8(report.stdout)
            .unwrap()
            .starts_with(&format!(
                "recipe_digest {}\n",
                hex(&Sha256::digest(manifest))
            ))
    );
    assert_eq!(work.command("first", &args).status.code(), Some(1));
    assert_eq!(fs::read(first.join("recipe.tar")).unwrap(), recipe);

    work.write(
        "core.json",
        br#"{"checksums":{"wp-includes/version.php":"00000000000000000000000000000000"}}"#,
    );
    assert_eq!(work.command("invalid", &args).status.code(), Some(1));
    assert!(!invalid.join("recipe.tar").exists());
    work.write("core.json", serde_json::to_vec(&checksums).unwrap());
    work.write("core.sha1", "0000000000000000000000000000000000000000");
    assert_eq!(work.command("invalid", &args).status.code(), Some(1));
    assert!(!invalid.join("recipe.tar").exists());
}

#[test]
fn verifies_plugin_checksums_and_refuses_a_zip_symlink_without_publication() {
    let work = Fixture::new();
    let out = work.folder("out");
    let archive = work.0.join("plugin.zip");
    let readme = b"fixture plugin\n";
    let members = [("sample/path/readme.txt", readme.as_slice())];
    let checksums = json!({
        "plugin":"sample",
        "version":"1.2",
        "files":{"path/readme.txt":{"sha256":hex(&Sha256::digest(readme))}}
    });
    work.write("plugin.json", serde_json::to_vec(&checksums).unwrap());
    let args = ["--plugin", "sample", "1.2", "plugin.zip", "plugin.json"];
    write_zip(&archive, &members, true);
    assert_eq!(work.command("out", &args).status.code(), Some(1));
    assert_eq!(out.read_dir().unwrap().count(), 0);
    write_zip(&archive, &members, false);
    let report = work.command("out", &args);
    assert!(report.status.success(), "{report:?}");
    let files = recipe_members(&fs::read(out.join("recipe.tar")).unwrap());
    assert_eq!(files["plugin/sample/path/readme.txt"], readme);
}

#[test]
fn accepts_a_plugin_file_that_matches_one_digest_of_a_list() {
    let work = Fixture::new();
    let readme = b"fixture plugin\n";
    write_zip(
        &work.0.join("plugin.zip"),
        &[("sample/readme.txt", readme.as_slice())],
        false,
    );
    let other = hex(&Sha256::digest(b"another tag\n"));
    let args = ["--plugin", "sample", "1.2", "plugin.zip", "plugin.json"];
    let run = |out: &str, digests: serde_json::Value| {
        let checksums = json!({
            "plugin": "sample",
            "version": "1.2",
            "source": ["https://plugins.svn.wordpress.org/sample/tags/1.2/"],
            "files": {"readme.txt": {"md5": [], "sha256": digests}},
        });
        work.write("plugin.json", serde_json::to_vec(&checksums).unwrap());
        work.folder(out);
        work.command(out, &args)
    };
    let report = run("one", json!([other, hex(&Sha256::digest(readme))]));
    assert!(report.status.success(), "{report:?}");
    for (out, digests) in [
        ("none", json!([other])),
        ("empty", json!([])),
        ("number", json!(7)),
    ] {
        assert_eq!(run(out, digests).status.code(), Some(1), "{out}");
        assert_eq!(work.0.join(out).read_dir().unwrap().count(), 0);
    }
}
