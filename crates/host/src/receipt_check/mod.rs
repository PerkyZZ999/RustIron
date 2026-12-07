//! Offline validation of an exported self-attested recovery receipt.

mod body;
mod signature;

use std::{
    fs::File,
    io,
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::Args;
use rustiron_contracts::{
    CanonicalObject, MAX_RESPONSE_BYTES,
    approval::Sha256Digest,
    execution::{EvidenceReceipt, RECEIPT_ATTESTATION_SIGNED, RECEIPT_ATTESTATION_UNSIGNED},
};
use rustix::fs::{Mode, OFlags, open};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{command::read_bounded, unique_json};

const MAX_PUBLIC_KEY_BYTES: usize = 1024;

/// `rustiron-host check-receipt` arguments.
#[derive(Args)]
pub struct CheckReceipt {
    /// Exported recovery receipt JSON.
    receipt: PathBuf,
    /// Recorded off-host Ed25519 public key. Its use requires a valid receipt signature.
    #[arg(long)]
    public_key: Option<PathBuf>,
}

impl CheckReceipt {
    /// Print the verdict and return exit code 0 for a consistent receipt.
    pub fn run(&self) -> ExitCode {
        match check(&self.receipt, self.public_key.as_deref()) {
            Ok(message) => {
                println!("{message}");
                ExitCode::SUCCESS
            }
            Err(problems) => {
                for problem in problems {
                    println!("FAIL: {problem}");
                }
                ExitCode::FAILURE
            }
        }
    }
}

/// Check one exported receipt file, with the recorded public key when given.
/// Returns the `PASS:` line, or each problem found.
pub fn check(receipt: &Path, public_key: Option<&Path>) -> Result<String, Vec<String>> {
    let bytes = read_input(receipt, MAX_RESPONSE_BYTES).map_err(|error| vec![error.to_string()])?;
    let document = unique_json::parse(&bytes)
        .map_err(|error| vec![format!("invalid receipt JSON: {error}")])?;
    let body = document
        .get("body")
        .filter(|value| value.is_object())
        .ok_or_else(|| vec!["missing body".into()])?;
    let canonical = canonical_body(body).map_err(|problem| vec![problem])?;
    let digest = Sha256Digest::from_bytes(Sha256::digest(canonical.as_bytes()).into());
    let mut problems = Vec::new();
    if document["body_sha256"] != digest.as_str() {
        problems.push("body_sha256 does not match the canonical body".into());
    }
    body::check(body, &mut problems);

    // The same envelope rules also guard a receipt exported by the executor.
    let Ok(wire) = EvidenceReceipt::deserialize(&document) else {
        signature::report_invalid_envelope(&document, &mut problems);
        return Err(problems);
    };
    let label = if wire.signature.is_some() {
        RECEIPT_ATTESTATION_SIGNED
    } else {
        RECEIPT_ATTESTATION_UNSIGNED
    };
    let note = if let Some(path) = public_key {
        match read_input(path, MAX_PUBLIC_KEY_BYTES) {
            Ok(key) => signature::check(
                wire.signature.as_ref(),
                canonical.as_bytes(),
                &key,
                &mut problems,
            ),
            Err(error) => {
                problems.push(error.to_string());
                None
            }
        }
    } else if wire.signature.is_some() {
        Some("signature present, not verified: no --public-key given".into())
    } else {
        Some("no signature".into())
    };
    if !problems.is_empty() {
        return Err(problems);
    }
    let note = note.ok_or_else(|| vec!["receipt signature status was unavailable".into()])?;
    let statuses = body::statuses(body);
    Ok(format!(
        "PASS: consistent {label} receipt; {note}; {statuses}"
    ))
}

fn canonical_body(body: &Value) -> Result<CanonicalObject, String> {
    let bytes =
        serde_json::to_vec(body).map_err(|_| "could not serialize the receipt body".to_owned())?;
    CanonicalObject::decode(&bytes)
        .map_err(|_| "body does not match the canonical receipt profile".into())
}

fn read_input(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let read = || {
        let file: File = open(
            path,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?
        .into();
        if !file.metadata()?.is_file() {
            return Err(io::Error::other("expected a regular file"));
        }
        read_bounded(file, limit)
    };
    read().map_err(|error: io::Error| {
        io::Error::new(error.kind(), format!("{}: {error}", path.display()))
    })
}
