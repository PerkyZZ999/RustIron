use std::{collections::HashSet, io, path::Path};

use rustiron_host::staged_payload::sha256;
use serde::{Deserialize, de::DeserializeOwned};

use super::{open_regular, path_error};

const OPUS_SHA256: &str = "aac7823697c171e6887e02b0d328af8dc17576b84129c1af27bb6f5904db364e";

#[derive(Deserialize)]
struct Moves {
    moves: Vec<Relocation>,
}

#[derive(Deserialize)]
struct Relocation {
    from: String,
    to: String,
    preserved_sha256: Option<String>,
}

#[derive(Deserialize)]
struct LintReceipt {
    document: String,
    document_sha256: String,
    summary: LintSummary,
}

#[derive(Deserialize)]
struct LintSummary {
    errors: u64,
}

pub(super) fn preserved_documents(root: &Path, errors: &mut Vec<String>) -> io::Result<usize> {
    let manifest: Moves = json(&root.join("docs/maintenance/DOCUMENT-MOVES.json"))?;
    let mut origins = HashSet::new();
    let mut destinations = HashSet::new();
    let mut preserved = 0;
    for entry in &manifest.moves {
        let new_origin = origins.insert(entry.from.as_str());
        let new_destination = destinations.insert(entry.to.as_str());
        if !new_origin || !new_destination {
            errors.push(format!(
                "duplicate relocation: {} -> {}",
                entry.from, entry.to
            ));
        }
        let path = root.join(&entry.to);
        if !path.is_file() {
            errors.push(format!("missing relocation target: {}", entry.to));
            continue;
        }
        if let Some(expected) = entry
            .preserved_sha256
            .as_deref()
            .filter(|hash| !hash.is_empty())
        {
            preserved += 1;
            if hash_file(&path)? != expected {
                errors.push(format!("preserved document changed: {}", entry.to));
            }
        }
    }
    let opus = root.join("docs/feasibility/g0/G0_OPUS_SYSTEMS_REPORT.md");
    if hash_file(&opus)? != OPUS_SHA256 {
        errors.push("original Opus report hash mismatch".into());
    }
    Ok(preserved)
}

pub(super) fn lint_receipt(root: &Path, errors: &mut Vec<String>) -> io::Result<()> {
    let path = root.join("docs/maintenance/DESIGN-LINT.json");
    if path
        .try_exists()
        .map_err(|error| path_error(&path, error))?
    {
        let receipt: LintReceipt = json(&path)?;
        let candidate = hash_file(&root.join(receipt.document))?;
        if receipt.document_sha256 != candidate || receipt.summary.errors != 0 {
            errors.push("DESIGN.md: official lint receipt is stale or contains errors".into());
        }
    }
    Ok(())
}

fn json<T: DeserializeOwned>(path: &Path) -> io::Result<T> {
    let file = open_regular(path)?;
    serde_json::from_reader(io::BufReader::new(file))
        .map_err(|error| path_error(path, io::Error::new(io::ErrorKind::InvalidData, error)))
}

fn hash_file(path: &Path) -> io::Result<String> {
    sha256(open_regular(path)?).map_err(|error| path_error(path, error))
}
