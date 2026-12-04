use std::{
    fs::{self, File},
    io,
    path::{Path, PathBuf},
    process::Command,
};

use rustiron_host::staged_payload::sha256;
use serde_json::{Value, json};

use super::super::{contains, execute, expect_exit, require};
use super::TIMEOUT;

const KEYGEN: &str = "/usr/bin/ssh-keygen";
pub(super) const NAMESPACE: &str = "rustiron-plan-v1";
// Assemble the marker without placing a private-key header in the exported source.
pub(super) const PRIVATE_KEY: &[u8] = concat!("-----BEGIN ", "OPENSSH PRIVATE KEY-----").as_bytes();

pub(super) struct Fixture<'a> {
    binary: &'a Path,
    directory: &'a Path,
    pub(super) source_plan: PathBuf,
    pub(super) plan: PathBuf,
    pub(super) grant: PathBuf,
    pub(super) policy: PathBuf,
    pub(super) revoked: PathBuf,
    pub(super) allowed: PathBuf,
    pub(super) message: PathBuf,
    pub(super) original_plan: Value,
    pub(super) original_grant: Value,
    pub(super) original_policy: Value,
    pub(super) public_key: String,
}

impl<'a> Fixture<'a> {
    pub(super) fn create(binary: &'a Path, directory: &'a Path, repo: &Path) -> io::Result<Self> {
        let source = repo.join("crates/contracts/tests/fixtures");
        let source_plan = source.join("fixture-plan.json").canonicalize()?;
        let original_plan = serde_json::from_slice(&fs::read(&source_plan)?)?;
        let original_grant: Value =
            serde_json::from_slice(&fs::read(source.join("fixture-grant.json"))?)?;
        let original_policy = json!({
            "host_id": original_grant["host_id"],
            "host_epoch": original_grant["host_epoch"],
            "profile_digest": original_grant["profile_digest"],
            "requester": original_grant["requester"],
            "issuer": original_grant["issuer"],
            "signer_policy_epoch": original_grant["signer_policy_epoch"],
            "schema_version": 1,
            "verifier_sha256": sha256(File::open(KEYGEN)?)?,
        });

        for name in ["key", "wrong-key"] {
            let mut command = clean_command(KEYGEN);
            command
                .args([
                    "-q",
                    "-t",
                    "ed25519",
                    "-N",
                    "",
                    "-C",
                    "SYNTHETIC_ONLY",
                    "-f",
                ])
                .arg(directory.join(name));
            expect_exit(
                &execute(&mut command, TIMEOUT)?,
                0,
                "fixture key generation",
            )?;
        }
        let public = fs::read_to_string(directory.join("key.pub"))?;
        let (kind, rest) = public
            .split_once(' ')
            .ok_or_else(|| io::Error::other("missing fixture public key"))?;
        let key = rest
            .split_whitespace()
            .next()
            .ok_or_else(|| io::Error::other("missing fixture key data"))?;
        require(kind == "ssh-ed25519", || "wrong fixture key type".into())?;

        let fixture = Self {
            binary,
            directory,
            source_plan,
            plan: directory.join("plan.json"),
            grant: directory.join("grant.json"),
            policy: directory.join("policy.json"),
            revoked: directory.join("revoked"),
            allowed: directory.join("allowed"),
            message: directory.join("message"),
            original_plan,
            original_grant,
            original_policy,
            public_key: format!("{kind} {key}"),
        };
        write_json(&fixture.plan, &fixture.original_plan)?;
        write_json(&fixture.grant, &fixture.original_grant)?;
        write_json(&fixture.policy, &fixture.original_policy)?;
        fs::write(&fixture.revoked, b"")?;
        fixture.allow("operator_1")?;
        Ok(fixture)
    }

    pub(super) fn allow(&self, principal: &str) -> io::Result<()> {
        fs::write(
            &self.allowed,
            format!(
                "{principal} namespaces=\"{NAMESPACE}\" {}\n",
                self.public_key
            ),
        )
    }

    pub(super) fn command(&self, plan: &Path, time: &str) -> Command {
        let mut command = clean_command(self.binary);
        command
            .arg("--plan")
            .arg(plan)
            .arg("--grant")
            .arg(&self.grant)
            .arg("--policy")
            .arg(&self.policy)
            .args(["--synthetic-time", time]);
        command
    }

    pub(super) fn add_signature<'b>(
        &self,
        command: &'b mut Command,
        sig: &Path,
    ) -> &'b mut Command {
        command
            .arg("--signature")
            .arg(sig)
            .arg("--allowed-signers")
            .arg(&self.allowed)
            .arg("--revocations")
            .arg(&self.revoked)
    }

    pub(super) fn sign(&self, source: &Path, key: &str, namespace: &str) -> io::Result<PathBuf> {
        let mut name = source.as_os_str().to_os_string();
        name.push(".sig");
        let signature = PathBuf::from(name);
        match fs::remove_file(&signature) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
        let mut command = clean_command(KEYGEN);
        command
            .args(["-q", "-Y", "sign", "-f"])
            .arg(self.directory.join(key))
            .args(["-n", namespace])
            .arg(source);
        expect_exit(&execute(&mut command, TIMEOUT)?, 0, "fixture signing")?;
        Ok(signature)
    }

    pub(super) fn verify_no_private_key_in_inputs(&self) -> io::Result<()> {
        for path in [
            &self.allowed,
            &self.revoked,
            &self.plan,
            &self.grant,
            &self.policy,
        ] {
            require(!contains(&fs::read(path)?, PRIVATE_KEY), || {
                "synthetic private key appeared in public fixture inputs".into()
            })?;
        }
        Ok(())
    }
}

pub(super) fn clean_command(program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut command = Command::new(program);
    command.env_clear().envs([
        ("PATH", "/usr/bin:/bin"),
        ("SSH_AUTH_SOCK", "/nonexistent/SYNTHETIC_AGENT_CANARY"),
    ]);
    command
}

pub(super) fn write_json(path: &Path, value: &Value) -> io::Result<()> {
    fs::write(path, serde_json::to_vec(value)?)
}
