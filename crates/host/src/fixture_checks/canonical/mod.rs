//! Independent repository checks for golden vectors and fixture semantics.

mod external;
mod oracle;
mod plans;
mod receipts;
mod standing;

use std::{
    fs::File,
    io::{self, BufReader},
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::Args;
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};

use super::require;

const PLAN_DOMAIN: &[u8] = b"rustiron/plan/v1\0";

#[derive(Args)]
pub(crate) struct CheckCanonicalVectors {
    /// Internal checkout containing the golden vectors and destination evidence.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
}

impl CheckCanonicalVectors {
    pub(crate) fn run(&self) -> ExitCode {
        match verify(&self.repo) {
            Ok(report) => {
                println!("{report}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("canonical vector check: {error}");
                ExitCode::FAILURE
            }
        }
    }
}

fn verify(repo: &Path) -> io::Result<Value> {
    let fixtures = repo.join("crates/contracts/tests/fixtures");
    let vectors = golden(&fixtures)?;
    let plan_counts = plans::check(&fixtures)?;
    let standing = standing::check(&fixtures)?;
    let signatures = receipts::check(&fixtures)?;
    let destinations = destination_projections(repo)?;
    Ok(json!({
        "status": "passed",
        "vectors": vectors,
        "product_pairs": plan_counts.product,
        "site_v2_pairs": plan_counts.site_v2,
        "ols_v2_pairs": plan_counts.ols_v2,
        "ols_v3_pairs": plan_counts.ols_v3,
        "ols_cache_on_pairs": plan_counts.ols_cache_on,
        "readopt_pairs": plan_counts.readopt,
        "standing_capture_pairs": standing,
        "receipt_signature_vectors": signatures,
        "destination_projections": destinations,
        "parser": "independent Rust fixture parser and ASCII-key serializer",
        "hash": "coreutils sha256sum independent of RustCrypto",
        "signature": "OpenSSH ssh-keygen -Y verify of vectors that a standard-library Python generator signed",
        "limits": "golden value/digest agreement and ASCII-key product, site v2, OLS v2 and v3, re-adoption, standing capture, receipt body and destination projection canonicalization only",
    }))
}

#[derive(Deserialize)]
struct Golden {
    name: String,
    input: String,
    canonical: String,
    plan_digest: String,
}

fn golden(fixtures: &Path) -> io::Result<usize> {
    let vectors: Vec<Golden> = read_json(&fixtures.join("canonical-vectors.json"))?;
    for vector in &vectors {
        in_case(&vector.name, || {
            require(
                oracle::parse(&vector.input)? == oracle::parse(&vector.canonical)?,
                || "golden input and canonical object differ".into(),
            )?;
            let digest = external::sha256(&[PLAN_DOMAIN, vector.canonical.as_bytes()])?;
            require(digest == vector.plan_digest, || {
                "golden plan digest mismatch".into()
            })
        })?;
    }
    Ok(vectors.len())
}

fn destination_projections(repo: &Path) -> io::Result<usize> {
    use std::fs::read_to_string;

    let projections = [
        (
            "S10-W307/projection.json",
            "S10-W307/projection-digest.txt",
            443,
            "ipv4_tcp_443_v1",
        ),
        (
            "S10-W352/projection-port.json",
            "S10-W352/projection-port-digest.txt",
            9443,
            "ipv4_tcp_port_v1",
        ),
    ];
    let evidence = repo.join("docs/validation");
    for (input, expected, port, profile) in projections {
        in_case(input, || {
            let policy = oracle::parse(&read_to_string(evidence.join(input))?)?;
            let transport = &policy["transport"];
            require(
                transport["port"] == port && transport["egress_profile"] == profile,
                || "destination transport mismatch".into(),
            )?;
            let bytes = oracle::compact(&policy, false)?;
            let digest = external::sha256(&[b"rustiron/backup-policy/v2\0", bytes.as_bytes()])?;
            require(
                digest == read_to_string(evidence.join(expected))?.trim(),
                || "destination policy digest mismatch".into(),
            )
        })?;
    }
    Ok(projections.len())
}

fn read_json<T: DeserializeOwned>(path: &Path) -> io::Result<T> {
    in_case(&path.display().to_string(), || {
        Ok(serde_json::from_reader(BufReader::new(File::open(path)?))?)
    })
}

fn in_case<T>(name: &str, test: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    test().map_err(|error| io::Error::new(error.kind(), format!("{name}: {error}")))
}

fn has_keys(object: &Value, keys: &[&str]) -> bool {
    object
        .as_object()
        .is_some_and(|map| map.len() == keys.len() && keys.iter().all(|key| map.contains_key(*key)))
}

fn sorted_site_ids(value: &Value) -> bool {
    value.as_array().is_some_and(|items| {
        items.iter().all(Value::is_string)
            && items
                .windows(2)
                .all(|pair| pair[0].as_str() < pair[1].as_str())
    })
}
