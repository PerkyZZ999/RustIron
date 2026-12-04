//! Exercise release artifact production and refusal through the maintainer CLI.

use std::{
    fs::{self, DirBuilder, Permissions},
    io::Read,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::PathBuf,
    process::{Command, Output},
};

use flate2::read::GzDecoder;
use rustix::rand::{GetRandomFlags, getrandom};
use serde_json::Value;
use sha2::{Digest, Sha256};

const BUNDLE: &str = "out/rustiron-0.5.0-rc.2-almalinux10-x86_64.tar.gz";
const HOST: &str = "usr/libexec/rustiron/rustiron-host";

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let mut nonce = [0; 16];
        assert_eq!(
            getrandom(&mut nonce, GetRandomFlags::empty()).unwrap(),
            nonce.len()
        );
        let path = std::env::temp_dir().join(format!(
            "rustiron-release-{:032x}",
            u128::from_ne_bytes(nonce)
        ));
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        let fixture = Self(path);
        fs::create_dir(fixture.0.join("management")).unwrap();
        fs::set_permissions(fixture.0.join("management"), Permissions::from_mode(0o700)).unwrap();
        fixture.write(&format!("management/{HOST}"), b"host fixture\n");
        fs::set_permissions(
            fixture.0.join("management").join(HOST),
            Permissions::from_mode(0o755),
        )
        .unwrap();
        fixture.write(
            "management/SHA256SUMS",
            format!("{}  {HOST}\n", digest(b"host fixture\n")),
        );
        fs::set_permissions(
            fixture.0.join("management/SHA256SUMS"),
            Permissions::from_mode(0o600),
        )
        .unwrap();
        let generated = Command::new("/usr/bin/ssh-keygen")
            .current_dir(&fixture.0)
            .args(["-q", "-t", "ed25519", "-N", "", "-f", "release-key"])
            .output()
            .unwrap();
        assert_success(generated);
        let key = fs::read_to_string(fixture.0.join("release-key.pub")).unwrap();
        fixture.write("signers", format!("lab {key}"));
        assert_success(fixture.run(&["sign", "management/SHA256SUMS", "--key", "release-key"]));
        fixture
    }

    fn write(&self, name: &str, bytes: impl AsRef<[u8]>) {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_rustiron-host"))
            .current_dir(&self.0)
            .arg("release-bundle")
            .args(args)
            .output()
            .unwrap()
    }

    fn pack(&self, more: &[&str]) -> Output {
        let mut args = vec![
            "pack",
            "--version",
            "0.5.0-rc.2",
            "--git-commit",
            "1234567",
            "--management-root",
            "management",
            "--out-dir",
            "out",
            "--channel",
            "beta",
            "--built-at",
            "2026-12-01T00:00:00Z",
        ];
        args.extend_from_slice(more);
        self.run(&args)
    }

    fn verify(&self, signer: &str) -> Output {
        self.run(&[
            "verify",
            BUNDLE,
            "--release-signers",
            "signers",
            "--release-signer-id",
            signer,
        ])
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn assert_success(output: Output) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn members(source: impl Read) -> Vec<String> {
    tar::Archive::new(GzDecoder::new(source))
        .entries()
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            entry.path().unwrap().to_str().unwrap().to_owned()
        })
        .collect()
}

#[test]
fn signed_bundle_round_trip_keeps_only_console_source_and_reproduces_the_archive() {
    let fixture = Fixture::new();
    fixture.write("console/package.json", b"{}\n");
    fixture.write("console/src/server.ts", b"export {};\n");
    fixture.write("console/.env.local", b"excluded\n");
    fixture.write("console/.live/state.sqlite", b"excluded\n");
    fixture.write("console/node_modules/package/index.js", b"excluded\n");
    fixture.write("sbom.json", b"{}\n");
    let args = ["--console-dir", "console", "--sbom", "sbom.json"];
    assert_success(fixture.pack(&args));
    let bytes = fs::read(fixture.0.join(BUNDLE)).unwrap();
    assert_success(fixture.pack(&args));
    assert_eq!(fs::read(fixture.0.join(BUNDLE)).unwrap(), bytes);
    assert_eq!(
        fs::read_to_string(fixture.0.join(format!("{BUNDLE}.sha256"))).unwrap(),
        format!(
            "{}  {}\n",
            digest(&bytes),
            BUNDLE.trim_start_matches("out/")
        ),
    );
    assert_success(fixture.run(&["sign", BUNDLE, "--key", "release-key"]));
    let verified: Value = serde_json::from_slice(&assert_success(fixture.verify("lab"))).unwrap();
    assert_eq!(verified["metadata"]["journal_schema_version"], 46);
    assert_eq!(verified["metadata"]["includes_console"], true);
    let mut outer = tar::Archive::new(GzDecoder::new(bytes.as_slice()));
    let manifest_mode = outer.entries().unwrap().find_map(|entry| {
        let entry = entry.unwrap();
        (entry.path().unwrap().to_str() == Some("management/SHA256SUMS"))
            .then(|| entry.header().mode().unwrap())
    });
    assert_eq!(manifest_mode, Some(0o600));
    let mut outer = tar::Archive::new(GzDecoder::new(bytes.as_slice()));
    let console = outer
        .entries()
        .unwrap()
        .find_map(|entry| {
            let mut entry = entry.unwrap();
            if entry.path().unwrap().to_str() != Some("console.tar.gz") {
                return None;
            }
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes).unwrap();
            Some(bytes)
        })
        .unwrap();
    assert_eq!(
        members(console.as_slice()),
        ["package.json", "src/server.ts"]
    );
    let refused = fixture.verify("wrong-signer");
    assert_eq!(refused.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("outer bundle signature"));
}

#[test]
fn pack_rejects_wrong_host_mode_before_publishing_outputs() {
    let fixture = Fixture::new();
    let path = fixture.0.join("management").join(HOST);
    fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();
    let refused = fixture.pack(&[]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("mode is not 0755"));
    assert!(!fixture.0.join(BUNDLE).exists());
    assert!(!fixture.0.join(format!("{BUNDLE}.sha256")).exists());
}

#[test]
fn index_adds_the_prerelease_without_replacing_the_stable_channel() {
    let fixture = Fixture::new();
    fixture.write("releases.json", br#"{"schema":"rustiron-release-index/1","releases":[{"version":"0.4.0","channel":"stable"}]}"#);
    assert_success(fixture.pack(&[]));
    let index = fixture.run(&[
        "index",
        "--index",
        "releases.json",
        "--bundle",
        BUNDLE,
        "--bundle-url",
        "https://example.invalid/releases/beta.tar.gz",
        "--min-upgrade-from",
        "0.4.0",
    ]);
    let printed: Value = serde_json::from_slice(&assert_success(index)).unwrap();
    let written: Value =
        serde_json::from_slice(&fs::read(fixture.0.join("releases.json")).unwrap()).unwrap();
    assert_eq!(printed, written);
    assert_eq!(
        written["channels"],
        serde_json::json!({"stable":"0.4.0","beta":"0.5.0-rc.2"})
    );
    assert_eq!(
        written["releases"][0]["sig_url"],
        "https://example.invalid/releases/beta.tar.gz.sig"
    );
    assert_eq!(written["releases"][0]["min_upgrade_from"], "0.4.0");
}
