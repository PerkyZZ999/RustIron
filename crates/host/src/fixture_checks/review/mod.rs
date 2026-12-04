mod fixture;
mod refusals;

use std::{
    collections::BTreeSet,
    ffi::OsString,
    fs, io,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
    time::Duration,
};

use clap::Args;
use rustiron_contracts::approval::Sha256Digest;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{Options, contains, execute, expect_output, require};
use fixture::{Fixture, NAMESPACE, PRIVATE_KEY, write_json};

const TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Args)]
pub(crate) struct CheckReview {
    #[command(flatten)]
    options: Options,
    /// Write public sample reviews after all fixture checks pass.
    #[arg(long)]
    evidence_dir: Option<PathBuf>,
}

impl CheckReview {
    pub(crate) fn run(&self) -> ExitCode {
        self.options.run(
            &["-p", "rustiron-cli", "--bin", "rustiron-review"],
            "target/debug/rustiron-review",
            |binary, directory| {
                verify(
                    binary,
                    directory,
                    &self.options.repo,
                    self.evidence_dir.as_deref(),
                )
            },
        )
    }
}

fn verify(
    binary: &Path,
    directory: &Path,
    repo: &Path,
    evidence: Option<&Path>,
) -> io::Result<Value> {
    let scratch_before = review_scratch()?;
    let fixture = Fixture::create(binary, directory, repo)?;
    let (verified, human, signature) = accepted_reviews(&fixture)?;
    refusals::signed(&fixture, &signature)?;
    refusals::malformed(&fixture, &signature, binary, directory)?;
    check_terminal_controls(&fixture)?;
    require(review_scratch()? == scratch_before, || {
        "reviewer scratch changed after verification and refusal".into()
    })?;
    fixture.verify_no_private_key_in_inputs()?;
    if let Some(evidence) = evidence {
        write_samples(evidence, &verified, &human)?;
    }

    Ok(json!({
        "task": "S02/W010",
        "status": "passed",
        "cases": [
            "unsigned_complete_review_and_exact_grant_export",
            "real_canonical_signature_and_binding_verified",
            "human_review_shows_complete_semantics",
            "noncanonical_transport_reuses_identical_signed_payload",
            "changed_signed_nonce_denied",
            "wrong_signing_key_denied",
            "wrong_namespace_denied",
            "revoked_key_denied",
            "wrong_allowlisted_principal_denied",
            "wildcard_principal_denied",
            "independent_epoch_mismatch_denied",
            "unreviewed_binary_hash_denied",
            "expiry_denied_before_verification",
            "missing_revocation_policy_denied",
            "signature_over_pretty_transport_denied",
            "signature_error_is_redacted",
            "symlink_input_denied",
            "special_file_is_nonblocking_and_denied",
            "partial_signature_arguments_denied",
            "usage_error_is_redacted",
            "human_bidi_and_terminal_controls_escaped",
            "verification_scratch_cleaned_on_success_and_rejection",
        ],
        "key_custody": "synthetic disposable keys only; no real custody proof",
        "verifier_sha256": fixture.original_policy["verifier_sha256"],
        "limits": "offline signature and binding only; no replay, root enrollment or execution authority",
    }))
}

fn accepted_reviews(fixture: &Fixture<'_>) -> io::Result<(Value, Vec<u8>, PathBuf)> {
    let base = || fixture.command(&fixture.plan, "1200");
    let unsigned: Value = serde_json::from_slice(&review(
        base().args(["--output", "json"]),
        0,
        "unsigned review",
    )?)?;
    require(
        unsigned["signature_status"] == "not_checked"
            && unsigned["execution_authority"] == false
            && unsigned["plan"] == fixture.original_plan
            && unsigned["grant"] == fixture.original_grant
            && unsigned["synthetic_time"] == true,
        || "unsigned review changed fixture semantics or authority".into(),
    )?;
    let payload = review(base().args(["--output", "grant-bytes"]), 0, "grant export")?;
    require(
        !payload.ends_with(b"\n")
            && unsigned["canonical_grant_sha256"]
                == Sha256Digest::from_bytes(Sha256::digest(&payload).into()).as_str(),
        || "reviewed digest does not identify the exported grant bytes".into(),
    )?;
    fs::write(&fixture.message, payload)?;

    let signature = fixture.sign(&fixture.message, "key", NAMESPACE)?;
    let verified: Value = serde_json::from_slice(&review(
        fixture
            .add_signature(&mut base(), &signature)
            .args(["--output", "json"]),
        0,
        "signed review",
    )?)?;
    require(
        verified["signature_status"] == "verified"
            && verified["execution_authority"] == false
            && verified["plan"] == fixture.original_plan
            && verified["grant"] == fixture.original_grant,
        || "verified review changed fixture semantics or authority".into(),
    )?;
    let human = review(
        fixture.add_signature(&mut base(), &signature),
        0,
        "human review",
    )?;
    for name in ["compensation", "limitations", "downtime_estimate"] {
        require(contains(&human, format!("\"{name}\"").as_bytes()), || {
            format!("human review omitted {name}")
        })?;
    }
    write_pretty_grant(fixture)?;
    review(
        fixture.add_signature(&mut base(), &signature),
        0,
        "pretty transport with canonical signature",
    )?;
    Ok((verified, human, signature))
}

fn review(command: &mut Command, code: i32, case: &str) -> io::Result<Vec<u8>> {
    let bytes = expect_output(execute(command, TIMEOUT)?, code, case)?;
    require(code == 0 || !contains(&bytes, b"INPUT_CANARY"), || {
        format!("{case}: refusal leaked the input canary")
    })?;
    Ok(bytes)
}

fn check_terminal_controls(fixture: &Fixture<'_>) -> io::Result<()> {
    let mut plan = fixture.original_plan.clone();
    plan["limitations"][0] = json!("Escaped text \u{202e}\u{1b}[31m");

    // This fixture has ASCII property names and exact integers. Serialize it
    // independently of the reviewer's production canonicalizer.
    plan.sort_all_objects();
    let canonical = serde_json::to_vec(&plan)?;
    let mut digest = Sha256::new();
    digest.update(b"rustiron/plan/v1\0");
    digest.update(&canonical);
    let mut grant = fixture.original_grant.clone();
    grant["plan_digest"] = json!(Sha256Digest::from_bytes(digest.finalize().into()));
    fs::write(&fixture.plan, canonical)?;
    write_json(&fixture.grant, &grant)?;
    let safe = review(
        &mut fixture.command(&fixture.plan, "1200"),
        0,
        "human terminal escaping",
    )?;
    require(
        !contains(&safe, "\u{202e}".as_bytes())
            && !safe.contains(&0x1b)
            && contains(&safe, b"\\u{202e}"),
        || "human review did not escape a terminal or bidi control".into(),
    )
}

fn write_pretty_grant(fixture: &Fixture<'_>) -> io::Result<()> {
    let mut pretty = serde_json::to_vec_pretty(&fixture.original_grant)?;
    pretty.push(b'\n');
    fs::write(&fixture.grant, pretty)
}

fn review_scratch() -> io::Result<BTreeSet<OsString>> {
    let mut entries = BTreeSet::new();
    for entry in fs::read_dir("/tmp")? {
        let name = entry?.file_name();
        if name.as_encoded_bytes().starts_with(b"rustiron-review-") {
            entries.insert(name);
        }
    }
    Ok(entries)
}

fn write_samples(directory: &Path, verified: &Value, human: &[u8]) -> io::Result<()> {
    let json = format!("{verified:#}\n");
    require(
        !contains(json.as_bytes(), PRIVATE_KEY) && !contains(human, PRIVATE_KEY),
        || "synthetic private key appeared in the sample review".into(),
    )?;
    fs::create_dir_all(directory)?;
    fs::write(directory.join("sample-review.json"), json)?;
    fs::write(directory.join("sample-review.txt"), human)
}
