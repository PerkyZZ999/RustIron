//! Verify one exact bundle before exposing its staged components.

use std::{
    fs::{self, File, OpenOptions, Permissions},
    io::{self, Read, Seek},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use rustiron_host::staged_payload::{StagedPayload, sha256};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::{archive, index, transport, version::Version};
use crate::{command::regular_file, release::DetachedTrust};

const SIGNATURE_LIMIT: usize = 64 * 1024;
const METADATA_LIMIT: usize = 1024 * 1024;

pub(super) enum Input<'a> {
    Local {
        path: &'a Path,
        signature: Option<&'a Path>,
        expected: Option<&'a str>,
    },
    Remote {
        url: &'a str,
        signature_url: &'a str,
        expected: &'a str,
    },
}

pub(super) struct Verified {
    pub(super) management: PathBuf,
    pub(super) console: Option<PathBuf>,
    pub(super) digest: String,
    pub(super) metadata: Value,
}

impl Verified {
    pub(super) fn read(
        workspace: &Path,
        input: Input<'_>,
        trust: &DetachedTrust,
    ) -> io::Result<Self> {
        let verifier = trust.verifier()?;
        let (mut snapshot, signature, expected) = prepare_input(workspace, input)?;
        let digest = sha256(snapshot.try_clone()?)?;
        if let Some(expected) = expected
            && expected != digest
        {
            return Err(io::Error::other("bundle SHA-256 mismatch"));
        }
        snapshot.rewind()?;
        verifier
            .verify_file(snapshot.try_clone()?, &signature)
            .map_err(|error| io::Error::other(format!("outer bundle signature: {error}")))?;
        snapshot.rewind()?;

        let (contents, metadata) = unpack(workspace, snapshot)?;
        let version = validate_metadata(&metadata)?;
        let management = contents.join("management");
        fs::set_permissions(&management, Permissions::from_mode(0o700))?;
        let staged = StagedPayload::open(&management)?;
        if digest_bytes(staged.manifest()) != metadata["management_sha256sums_sha256"] {
            return Err(io::Error::other(
                "release.json management_sha256sums_sha256 mismatch",
            ));
        }
        verifier
            .verify_bytes(staged.manifest(), &staged.signature(SIGNATURE_LIMIT)?)
            .map_err(|error| io::Error::other(format!("inner management signature: {error}")))?;
        check_host_tool(&staged, &version)?;

        let console = if metadata["includes_console"] == true {
            let path = contents.join("console.tar.gz");
            require_digest(&path, &metadata["console_archive_sha256"])?;
            Some(path)
        } else {
            None
        };
        if let Some(expected) = metadata.get("sbom_sha256") {
            require_digest(&contents.join("sbom.cdx.json"), expected)?;
        }
        Ok(Self {
            management,
            console,
            digest,
            metadata,
        })
    }
}

fn prepare_input<'a>(
    workspace: &Path,
    input: Input<'a>,
) -> io::Result<(File, Vec<u8>, Option<&'a str>)> {
    let mut snapshot = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(workspace.join("bundle.tar.gz"))?;
    let (signature, expected) = match input {
        Input::Local {
            path,
            signature,
            expected,
        } => {
            let default = index::signature_path(path);
            let signature = index::read(signature.unwrap_or(&default), SIGNATURE_LIMIT)?;
            copy_local(path, &mut snapshot)?;
            (signature, expected)
        }
        Input::Remote {
            url,
            signature_url,
            expected,
        } => {
            transport::download(url, archive::MAX_BYTES, &mut snapshot)?;
            (
                transport::fetch(signature_url, SIGNATURE_LIMIT)?,
                Some(expected),
            )
        }
    };
    snapshot.rewind()?;
    Ok((snapshot, signature, expected))
}

pub(super) fn copy_local(path: &Path, output: &mut File) -> io::Result<()> {
    let (source, _) = regular_file(path)?;
    if io::copy(&mut source.take(archive::MAX_BYTES as u64 + 1), output)?
        > archive::MAX_BYTES as u64
    {
        return Err(io::Error::other("bundle exceeds compressed byte limit"));
    }
    Ok(())
}

pub(super) fn unpack(workspace: &Path, snapshot: File) -> io::Result<(PathBuf, Value)> {
    let contents = workspace.join("release");
    fs::create_dir(&contents)?;
    archive::extract(snapshot, &contents)?;
    let metadata = serde_json::from_slice(&index::read(
        &contents.join("release.json"),
        METADATA_LIMIT,
    )?)
    .map_err(io::Error::other)?;
    Ok((contents, metadata))
}

pub(super) fn check_host_tool(staged: &StagedPayload, version: &Version<'_>) -> io::Result<()> {
    let mode = staged.mode(crate::inventory::HOST_TOOL);
    if (version.requires_host_tool() || mode.is_some()) && mode != Some(0o755) {
        return Err(io::Error::other(
            "management/rustiron-host missing or mode is not 0755",
        ));
    }
    Ok(())
}

pub(super) fn validate_metadata(metadata: &Value) -> io::Result<Version<'_>> {
    if metadata["schema"] != "rustiron-release-bundle/1" {
        return Err(io::Error::other("unrecognized release.json schema"));
    }
    let version = Version::parse(metadata["version"].as_str().unwrap_or_default())?;
    if !matches!(
        metadata["channel"].as_str(),
        Some("stable" | "beta" | "nightly")
    ) {
        return Err(io::Error::other("invalid channel in release.json"));
    }
    if metadata["arch"] != "x86_64" || metadata["os"] != "almalinux-10" {
        return Err(io::Error::other(
            "release.json targets an unsupported platform",
        ));
    }
    if !metadata["journal_schema_version"]
        .as_u64()
        .is_some_and(|version| (1..=1000).contains(&version))
        || !metadata["git_commit"].as_str().is_some_and(|commit| {
            (7..=40).contains(&commit.len())
                && commit
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
        || !metadata["includes_console"].is_boolean()
    {
        return Err(io::Error::other(
            "invalid journal version, commit or Console flag in release.json",
        ));
    }
    Ok(version)
}

pub(super) fn digest_bytes(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn require_digest(path: &Path, expected: &Value) -> io::Result<()> {
    let (file, _) = regular_file(path)?;
    if sha256(file)? != *expected {
        return Err(io::Error::other(format!(
            "SHA-256 mismatch for {}",
            path.file_name().unwrap_or_default().to_string_lossy()
        )));
    }
    Ok(())
}
