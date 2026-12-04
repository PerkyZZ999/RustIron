//! Contract tests for the staged payload verifier.

use std::{
    collections::BTreeMap,
    fs::{self, DirBuilder, File, OpenOptions},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, symlink},
    path::PathBuf,
};

use rustiron_host::staged_payload::StagedPayload;

const HASH: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

struct Stage(PathBuf);

impl Stage {
    fn new() -> Self {
        let mut nonce = [0; 16];
        assert_eq!(
            rustix::rand::getrandom(&mut nonce, rustix::rand::GetRandomFlags::empty()).unwrap(),
            nonce.len()
        );
        let token = u128::from_ne_bytes(nonce);
        let path = std::env::temp_dir().join(format!("rustiron-stage-{token:032x}"));
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        let stage = Self(path);
        stage.write("usr/bin/tool", b"abc", 0o755);
        stage.write(
            "SHA256SUMS",
            format!("{HASH}  usr/bin/tool\n").as_bytes(),
            0o600,
        );
        stage
    }

    fn write(&self, name: &str, contents: &[u8], mode: u32) {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, contents).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn refusal(&self) -> String {
        StagedPayload::open(&self.0).err().unwrap().to_string()
    }

    fn output(&self) -> File {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.0.join("output"))
            .unwrap()
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn returns_the_same_canonical_bytes_that_were_staged() {
    let stage = Stage::new();
    let payload = StagedPayload::open(&stage.0).unwrap();
    assert_eq!(
        payload.manifest(),
        format!("{HASH}  usr/bin/tool\n").as_bytes()
    );
    payload
        .verify_inventory(&BTreeMap::from([("usr/bin/tool", 0o755)]))
        .unwrap();
    assert_eq!(payload.digest("usr/bin/tool"), Some(HASH));
}

#[test]
fn sorts_all_names_and_hashes_nested_metadata_as_payload() {
    let stage = Stage::new();
    stage.write("usr/SHA256SUMS.sig", b"abc", 0o644);
    stage.write("SHA256SUMS.sig", b"the root signature is excluded", 0o400);
    let expected = format!("{HASH}  usr/SHA256SUMS.sig\n{HASH}  usr/bin/tool\n");
    stage.write("SHA256SUMS", expected.as_bytes(), 0o600);
    let payload = StagedPayload::open(&stage.0).unwrap();
    assert_eq!(payload.manifest(), expected.as_bytes());
    assert_eq!(
        payload.signature(64).unwrap(),
        b"the root signature is excluded"
    );
    assert!(
        payload
            .signature(2)
            .unwrap_err()
            .to_string()
            .contains("too large")
    );
}

#[test]
fn refuses_changed_payload_bytes() {
    let stage = Stage::new();
    stage.write("usr/bin/tool", b"changed bytes", 0o755);
    assert_eq!(stage.refusal(), "staged bytes differ from the manifest");
}

#[test]
fn refuses_hard_links_and_dangling_symlinks() {
    let stage = Stage::new();
    let path = stage.0.join("link");
    fs::hard_link(stage.0.join("usr/bin/tool"), &path).unwrap();
    assert_eq!(stage.refusal(), "expected single-link regular files");
    fs::remove_file(&path).unwrap();
    symlink("absent", &path).unwrap();
    assert_eq!(stage.refusal(), "expected single-link regular files");
}

#[test]
fn refuses_a_manifested_file_outside_the_expected_inventory() {
    let stage = Stage::new();
    stage.write("extra", b"abc", 0o644);
    stage.write(
        "SHA256SUMS",
        format!("{HASH}  extra\n{HASH}  usr/bin/tool\n").as_bytes(),
        0o600,
    );
    let payload = StagedPayload::open(&stage.0).unwrap();
    let error = payload
        .verify_inventory(&BTreeMap::from([("usr/bin/tool", 0o755)]))
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "unexpected payload inventory (missing=[], extra=[\"extra\"])"
    );
}

#[test]
fn refuses_privileged_mode_bits_even_with_the_same_payload_bytes() {
    let stage = Stage::new();
    stage.write("usr/bin/tool", b"abc", 0o4755);
    let payload = StagedPayload::open(&stage.0).unwrap();
    let error = payload
        .verify_inventory(&BTreeMap::from([("usr/bin/tool", 0o755)]))
        .unwrap_err();
    assert_eq!(error.to_string(), "unexpected mode for usr/bin/tool");
}

#[test]
fn copies_verified_bytes_and_applies_the_inventoried_mode() {
    let stage = Stage::new();
    let payload = StagedPayload::open(&stage.0).unwrap();
    let mut file = stage.output();
    payload.copy_file("usr/bin/tool", &mut file).unwrap();
    assert_eq!(fs::read(stage.0.join("output")).unwrap(), b"abc");
    assert_eq!(
        file.metadata().unwrap().permissions().mode() & 0o7777,
        0o755
    );
}

#[test]
fn refuses_bytes_changed_after_inventory_verification_without_enabling_execution() {
    let stage = Stage::new();
    let payload = StagedPayload::open(&stage.0).unwrap();
    stage.write("usr/bin/tool", b"replacement", 0o755);
    let mut file = stage.output();
    let error = payload.copy_file("usr/bin/tool", &mut file).unwrap_err();
    assert_eq!(error.to_string(), "source bytes changed for usr/bin/tool");
    assert_eq!(
        file.metadata().unwrap().permissions().mode() & 0o7777,
        0o600
    );
}

#[test]
fn refuses_a_parent_replaced_with_a_link_even_if_the_bytes_match() {
    let stage = Stage::new();
    let payload = StagedPayload::open(&stage.0).unwrap();
    fs::rename(stage.0.join("usr/bin"), stage.0.join("usr/moved")).unwrap();
    symlink("moved", stage.0.join("usr/bin")).unwrap();
    let mut file = stage.output();
    assert!(payload.copy_file("usr/bin/tool", &mut file).is_err());
    assert_eq!(file.metadata().unwrap().len(), 0);
}

#[test]
fn refuses_a_mode_changed_after_inventory_verification() {
    let stage = Stage::new();
    let payload = StagedPayload::open(&stage.0).unwrap();
    fs::set_permissions(
        stage.0.join("usr/bin/tool"),
        fs::Permissions::from_mode(0o4755),
    )
    .unwrap();
    let mut file = stage.output();
    let error = payload.copy_file("usr/bin/tool", &mut file).unwrap_err();
    assert_eq!(error.to_string(), "source mode changed for usr/bin/tool");
    assert_eq!(file.metadata().unwrap().len(), 0);
}
