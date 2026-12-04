//! Detached SSHSIG verification in the Rustiron release namespace.

use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Seek, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

use clap::Args;
use rustiron_host::staged_payload::StagedPayload;
use rustix::fs::{MemfdFlags, memfd_create};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::command::{fixed_command, read_bounded, regular_file, trusted_regular, wait};

pub(crate) const SIGNATURE_LIMIT: usize = 16 * 1024;
const ALLOWED_SIGNERS_LIMIT: usize = 64 * 1024;
pub(crate) const NAMESPACE: &str = "rustiron-release-v1";

#[derive(Args, Default)]
pub(crate) struct ReleaseOptions {
    /// OpenSSH allowed-signers file for rustiron-release-v1 verification.
    #[arg(long)]
    release_signers: Option<PathBuf>,
    /// Expected signer identity in the allowed-signers file.
    #[arg(long)]
    release_signer_id: Option<String>,
    /// Explicitly allow unsigned management staging on disposable lab hosts.
    #[arg(long)]
    allow_unsigned_lab: bool,
}

#[derive(Serialize)]
#[serde(untagged)]
pub(crate) enum ReleaseTrust<'a> {
    Signed {
        verified: bool,
        namespace: &'static str,
        signer_id: &'a str,
        sha256sums_sha256: String,
    },
    UnsignedLab {
        verified: bool,
        mode: &'static str,
    },
}

impl ReleaseOptions {
    pub(crate) fn specified(&self) -> bool {
        self.release_signers.is_some()
            || self.release_signer_id.is_some()
            || self.allow_unsigned_lab
    }

    pub(crate) fn verify(
        &self,
        staged: &io::Result<StagedPayload>,
    ) -> io::Result<ReleaseTrust<'_>> {
        let signers = self.release_signers.as_deref();
        let signer_id = self.release_signer_id.as_deref();
        if self.allow_unsigned_lab {
            if signers.is_some() || signer_id.is_some() {
                return Err(io::Error::other(
                    "--allow-unsigned-lab cannot be combined with --release-signers or --release-signer-id",
                ));
            }
            return Ok(ReleaseTrust::UnsignedLab {
                verified: false,
                mode: "unsigned_lab",
            });
        }
        let (Some(signers), Some(signer_id)) = (signers, signer_id.filter(|id| !id.is_empty()))
        else {
            return Err(io::Error::other(
                "release signature verification is required: pass --release-signers PATH and --release-signer-id ID (or --allow-unsigned-lab for lab-only unsigned staging)",
            ));
        };
        validate_signer(signer_id)?;
        let allowed = trusted_regular(signers, ALLOWED_SIGNERS_LIMIT)
            .map_err(|error| io::Error::other(format!("release allowed-signers: {error}")))?;
        let staged = staged
            .as_ref()
            .map_err(|error| io::Error::new(error.kind(), error.to_string()))?;
        let signature = staged.signature(SIGNATURE_LIMIT)?;
        verify_bytes(signer_id, &allowed, &signature, staged.manifest())?;
        let digest = Sha256::digest(staged.manifest());
        Ok(ReleaseTrust::Signed {
            verified: true,
            namespace: NAMESPACE,
            signer_id,
            sha256sums_sha256: digest.iter().map(|byte| format!("{byte:02x}")).collect(),
        })
    }
}

#[derive(Args)]
pub(crate) struct DetachedTrust {
    #[arg(long)]
    release_signers: PathBuf,
    #[arg(long)]
    release_signer_id: String,
}

impl DetachedTrust {
    pub(crate) fn signer_id(&self) -> &str {
        &self.release_signer_id
    }

    pub(crate) fn verifier(&self) -> io::Result<DetachedVerifier<'_>> {
        validate_signer(&self.release_signer_id)?;
        let (file, stat) = regular_file(&self.release_signers)
            .map_err(|error| io::Error::other(format!("release allowed-signers: {error}")))?;
        if stat.st_mode & 0o022 != 0 {
            return Err(io::Error::other(
                "release allowed-signers must not be group/world-writable",
            ));
        }
        Ok(DetachedVerifier {
            signer: &self.release_signer_id,
            allowed: read_bounded(file, ALLOWED_SIGNERS_LIMIT)?,
        })
    }

    pub(crate) fn verify(&self, contents: &[u8], signature: &[u8]) -> io::Result<()> {
        self.verifier()?.verify_bytes(contents, signature)
    }

    pub(crate) fn staged_options(&self) -> ReleaseOptions {
        ReleaseOptions {
            release_signers: Some(self.release_signers.clone()),
            release_signer_id: Some(self.release_signer_id.clone()),
            allow_unsigned_lab: false,
        }
    }
}

pub(crate) struct DetachedVerifier<'a> {
    signer: &'a str,
    allowed: Vec<u8>,
}

impl DetachedVerifier<'_> {
    pub(crate) fn verify_bytes(&self, contents: &[u8], signature: &[u8]) -> io::Result<()> {
        verify_bytes(self.signer, &self.allowed, signature, contents)
    }

    pub(crate) fn verify_file(&self, input: File, signature: &[u8]) -> io::Result<()> {
        validate_signature(signature)?;
        verify_ssh(self.signer, &self.allowed, signature, input)
    }
}

fn validate_signer(signer: &str) -> io::Result<()> {
    if signer.is_empty()
        || signer.len() > 128
        || !signer.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(io::Error::other("invalid release signer identity"));
    }
    Ok(())
}

fn verify_bytes(signer: &str, allowed: &[u8], signature: &[u8], contents: &[u8]) -> io::Result<()> {
    validate_signature(signature)?;
    let mut input = File::from(memfd_create("rustiron-manifest", MemfdFlags::CLOEXEC)?);
    input.write_all(contents)?;
    input.rewind()?;
    verify_ssh(signer, allowed, signature, input)
}

fn validate_signature(signature: &[u8]) -> io::Result<()> {
    if !signature.is_ascii()
        || !signature
            .trim_ascii_start()
            .starts_with(b"-----BEGIN SSH SIGNATURE-----")
    {
        return Err(io::Error::other(
            "release signature is not an armored SSHSIG block",
        ));
    }
    Ok(())
}

fn verify_ssh(signer_id: &str, allowed: &[u8], signature: &[u8], input: File) -> io::Result<()> {
    let scratch = Path::new("/tmp").join(crate::workspace::unique_name("rustiron-relsig-")?);
    DirBuilder::new().mode(0o700).create(&scratch)?;
    let result = (|| {
        let allowed_path = scratch.join("allowed_signers");
        let sig_path = scratch.join("SHA256SUMS.sig");
        write_private(&allowed_path, allowed)?;
        write_private(&sig_path, signature)?;
        let mut child = fixed_command("/usr/bin/ssh-keygen")
            .args(["-Y", "verify", "-f"])
            .arg(allowed_path)
            .args(["-I", signer_id, "-n", NAMESPACE, "-s"])
            .arg(sig_path)
            .stdin(input)
            .spawn()?;
        if !wait(&mut child, Duration::from_secs(30))?.success() {
            return Err(io::Error::other(format!(
                "release signature verification failed (namespace={NAMESPACE}, signer={signer_id})"
            )));
        }
        Ok(())
    })();
    let cleanup = fs::remove_dir_all(&scratch);
    result.and(cleanup)
}

fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o400)
        .open(path)?
        .write_all(bytes)
}
