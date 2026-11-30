//! W868 (item 110): the unit tests of the executor command line.

use std::path::PathBuf;

use rustiron_contracts::{
    Id, Timestamp,
    approval::{Sha256Digest, SiteId},
};
use rustiron_journal::{Capture, CaptureIntent, CaptureState};

use super::{ExecutorError, capture_receipt};

fn capture(state: CaptureState, snapshot: Option<&str>, finished: bool) -> Capture {
    let id = |text: &str| Id::try_from(text.to_owned()).unwrap();
    let digest = |byte: u8| Sha256Digest::try_from(format!("{byte:02x}").repeat(32)).unwrap();
    let time = |seconds: u64| Timestamp::try_from(seconds).unwrap();
    Capture {
        backup_policy_digest: None,
        intent: CaptureIntent {
            operation_id: id("cap_w050"),
            idempotency_key: id("cap_key_w050"),
            grant_id: id("cap_grant_w050"),
            nonce: id("cap_nonce_w050"),
            plan_digest: digest(0xab),
            grant_digest: digest(0xcd),
            host_id: id("host_fixture"),
            host_epoch: id("epoch_fixture"),
            site_id: SiteId::try_from("blog13".to_owned()).unwrap(),
            expires_at: time(2_000),
        },
        started_at: time(1_000),
        state,
        snapshot_id: snapshot.map(str::to_owned),
        finished_at: finished.then(|| time(1_300)),
        method: Some(rustiron_journal::CaptureMethod::SiteFilesDbV1),
        retention_days: Some(30),
        files: None,
        bytes: None,
        manifest: None,
        consistency: None,
        unclaimed_snapshot_id: None,
        retention_evidence: None,
        refusal: None,
    }
}

fn status(document: &serde_json::Value, field: &str) -> String {
    document["body"]["fields"][field]["status"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn checker(document: &serde_json::Value) -> std::process::Output {
    // W289: one file per call. Tests in this binary build identical
    // receipts concurrently; a shared name let one test remove the file
    // another was checking (1 of 40 runs failed).
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let call = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "rustiron-receipt-{}-{call}.json",
        std::process::id()
    ));
    std::fs::File::create_new(&path)
        .and_then(|mut file| std::io::Write::write_all(&mut file, document.to_string().as_bytes()))
        .unwrap();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let output = std::process::Command::new("python3")
        .arg(root.join("scripts/check_receipt.py"))
        .arg(&path)
        .output()
        .expect("python3");
    std::fs::remove_file(path).ok();
    output
}

#[test]
fn capture_receipts_and_site_ownership_facts_carry_no_secret_shape() {
    use rustiron_executor::redaction::secret_shapes;
    let snapshot = "ab".repeat(32);
    for (state, snapshot, finished) in [
        (CaptureState::Succeeded, Some(snapshot.as_str()), true),
        (CaptureState::Failed, None, true),
    ] {
        let text = capture_receipt(&capture(state, snapshot, finished))
            .unwrap()
            .to_string();
        assert!(
            secret_shapes(&text).is_empty(),
            "{:?}",
            secret_shapes(&text)
        );
    }
    let site = SiteId::try_from("blog13".to_owned()).unwrap();
    let layout = rustiron_executor::provision::SiteLayout::derive(&site);
    let facts = rustiron_executor::provision::ownership_facts(&layout).to_string();
    assert!(secret_shapes(&facts).is_empty(), "{facts}");
    // The check is live: a generated-secret-shaped value in a receipt field is caught.
    let mut planted = capture_receipt(&capture(CaptureState::Failed, None, true)).unwrap();
    planted["body"]["note"] = "0123456789abcdef".repeat(3).into();
    assert_eq!(
        secret_shapes(&planted.to_string()),
        ["generated_secret_hex48"]
    );
}

/// W391 (v18): a succeeded capture with stored evidence exports each
/// object version, and a refused capture exports its code; both pass
/// `check_receipt.py`, and a tampered version ID does not.
#[test]
fn stored_retention_evidence_and_a_refusal_code_export_checker_clean_receipts() {
    let snapshot = "ab".repeat(32);
    let mut succeeded = capture(CaptureState::Succeeded, Some(&snapshot), true);
    succeeded.retention_evidence = Some(rustiron_journal::RetentionEvidence {
        before_days: 30,
        after_days: 30,
        objects: vec![rustiron_journal::ObjectRetention {
            kind: rustiron_journal::RetainedObjectKind::Snapshot,
            object_id: snapshot,
            version_id: "76b01aea-db7c-4b38-b41d-3c031085d108".to_owned(),
            retain_until: 1_000 + 30 * 86_400,
        }],
    });
    let document = capture_receipt(&succeeded).unwrap();
    let retention = &document["body"]["retention"];
    assert_eq!(retention["status"], "recorded");
    assert_eq!(
        retention["objects"][0]["version_id"],
        "76b01aea-db7c-4b38-b41d-3c031085d108"
    );
    assert_eq!(document["body"].get("refusal"), None);
    let output = checker(&document);
    assert!(output.status.success(), "{output:?}");
    let mut tampered = document.clone();
    tampered["body"]["retention"]["objects"][0]["version_id"] = "null".into();
    assert!(!checker(&tampered).status.success());

    let mut refused = capture(CaptureState::Failed, None, true);
    refused.refusal = Some("RETENTION_LOCK_UNVERIFIED".to_owned());
    let document = capture_receipt(&refused).unwrap();
    assert_eq!(document["body"]["refusal"], "RETENTION_LOCK_UNVERIFIED");
    assert_eq!(document["body"]["retention"]["status"], "not_recorded");
    let output = checker(&document);
    assert!(output.status.success(), "{output:?}");
    // A row without v18 records carries no refusal key at all.
    let old = capture_receipt(&capture(CaptureState::Failed, None, true)).unwrap();
    assert_eq!(old["body"].get("refusal"), None);
}

#[test]
fn a_succeeded_capture_exports_a_checker_clean_receipt_without_claiming_independence() {
    let snapshot = "ab".repeat(32);
    let document =
        capture_receipt(&capture(CaptureState::Succeeded, Some(&snapshot), true)).unwrap();
    assert_eq!(status(&document, "repository_integrity_checked"), "pass");
    assert_eq!(
        document["body"]["fields"]["repository_integrity_checked"]["observed_at"],
        1_300
    );
    assert!(
        document["body"]["fields"]["repository_integrity_checked"]["evidence_refs"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(status(&document, "artifacts_complete"), "unknown");
    assert_eq!(status(&document, "decryption_tested"), "not_run");
    assert_eq!(status(&document, "independent_copy_confirmed"), "unknown");
    assert_eq!(
        status(&document, "application_consistency_assessed"),
        "unknown"
    );
    assert_eq!(document["body"]["capture_method"], "site_files_db_v1");
    assert!(
        document["body"]["fields"]["application_consistency_assessed"]["scope"]
            .as_str()
            .unwrap()
            .contains("no shared freeze point")
    );
    assert_eq!(document["body"]["operation"]["verb"], "backup_capture");
    assert!(
        document["body"]["limitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item.as_str().unwrap().contains("retention days"))
    );
    // W216: the measured order is stated, with the operator remedy.
    assert!(
        document["body"]["limitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| {
                let item = item.as_str().unwrap();
                item.contains("database is dumped before the files are read")
                    && item.contains("without their database rows")
                    && item.contains("quiesce")
            })
    );
    assert_eq!(document["body"]["recorded_window_s"], 300);
    let output = checker(&document);
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let tampered = {
        let mut copy = document;
        copy["body"]["fields"]["independent_copy_confirmed"]["status"] = "pass".into();
        copy
    };
    let rejected = checker(&tampered);
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stdout).contains("body_sha256 does not match"));
}

#[test]
fn each_capture_receipt_states_matched_or_unmatched_with_the_reason() {
    use rustiron_journal::{CaptureConsistency as C, UnmatchedReason as R};
    for (label, expected) in [
        (Some(C::Matched), ("matched", None)),
        (
            Some(C::Unmatched(R::DatabaseChanged)),
            ("unmatched", Some("database_changed")),
        ),
        (
            Some(C::Unmatched(R::MarkerUnavailable)),
            ("unmatched", Some("marker_unavailable")),
        ),
        // Recorded before v11, or without the check (D-021 default).
        (None, ("unmatched", Some("not_checked"))),
    ] {
        let mut row = capture(CaptureState::Succeeded, Some(&"ab".repeat(32)), true);
        row.consistency = label;
        let document = capture_receipt(&row).unwrap();
        let body = &document["body"]["consistency"];
        assert_eq!(body["label"], expected.0, "{label:?}");
        assert_eq!(body["reason"].as_str(), expected.1, "{label:?}");
        assert!(body["scope"].as_str().unwrap().contains("marker"));
        let scope = document["body"]["fields"]["application_consistency_assessed"]["scope"]
            .as_str()
            .unwrap();
        assert!(scope.contains(expected.0), "{scope}");
        // Not an aggregate verdict: the field status stays unknown.
        assert_eq!(
            status(&document, "application_consistency_assessed"),
            "unknown"
        );
        let output = checker(&document);
        assert!(
            output.status.success(),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    // A failed capture claims nothing.
    let failed = capture_receipt(&capture(CaptureState::Failed, None, true)).unwrap();
    assert!(failed["body"]["consistency"].is_null());
}

#[test]
fn legacy_capture_receipt_does_not_infer_a_method() {
    let mut legacy = capture(CaptureState::Succeeded, Some(&"ab".repeat(32)), true);
    legacy.method = None;
    let document = capture_receipt(&legacy).unwrap();
    assert!(document["body"]["capture_method"].is_null());
    assert_eq!(
        status(&document, "application_consistency_assessed"),
        "unknown"
    );
    assert!(
        document["body"]["fields"]["application_consistency_assessed"]["scope"]
            .as_str()
            .unwrap()
            .contains("not recorded")
    );
    assert!(checker(&document).status.success());
}

/// W374: the W371 product probe refusal exported `fields` and
/// `limitations` as null, and the offline checker refused it. Each
/// stored receipt of a probe that ran no check now exports a receipt
/// the checker accepts, with no pass.
#[test]
fn a_probe_without_check_results_exports_a_checker_clean_receipt() {
    use rustiron_contracts::approval::SnapshotId;
    use rustiron_journal::{Probe, ProbeIntent, ProbeState};
    let id = |text: &str| Id::try_from(text.to_owned()).unwrap();
    let digest = |byte: u8| Sha256Digest::try_from(format!("{byte:02x}").repeat(32)).unwrap();
    let probe = |state| Probe {
        backup_policy_digest: Some(digest(0xee)),
        intent: ProbeIntent {
            operation_id: id("op_w374_probe"),
            idempotency_key: id("key_w374_probe"),
            grant_id: id("grant_w374_probe"),
            nonce: id("nonce_w374_probe"),
            plan_digest: digest(0xab),
            grant_digest: digest(0xcd),
            host_id: id("host_fixture"),
            host_epoch: id("epoch_fixture"),
            site_id: SiteId::try_from("w371a".to_owned()).unwrap(),
            snapshot_id: SnapshotId::try_from("54".repeat(32)).unwrap(),
            probe_account: "rp_a0e1b9".to_owned(),
            expires_at: Timestamp::try_from(2_000).unwrap(),
        },
        started_at: Timestamp::try_from(1_000).unwrap(),
        state,
        receipt: None,
        finished_at: Some(Timestamp::try_from(1_000).unwrap()),
    };
    // The stored receipt of op_w371_probe_1 (S10-W371/21-after-probe.log).
    let product = r#"{"cleanup":{"leftover_resources":0,"removal_failures":0,"status":"complete","unverified":[]},"note":"the admin helper refused before creating anything; no check is claimed","probe_account":"rp_a0e1b9","receipt_schema":"rustiron-restore-probe/2","refused":"NOT_ADMITTED_FOR_EFFECT"}"#;
    let lab = r#"{"receipt_schema":"rustiron-lab-restore-probe/1","probe_account":"rp_a0e1b9","refused":"PEER_DENIED","note":"the admin helper refused before creating anything; no check is claimed","cleanup":{"status":"complete","leftover_resources":0,"removal_failures":0,"unverified":[]}}"#;
    let cleanup = r#"{"receipt_schema":"rustiron-lab-restore-probe/1","probe_account":"rp_a0e1b9","admin_cleanup":true,"cleanup":{"leftover_resources":null,"status":"unknown","unverified":["passwd"],"removal_failures":0},"note":"probe interrupted or left resources; no check is claimed"}"#;
    for (stored, state, expected) in [
        (product, ProbeState::Failed, "not_run"),
        (lab, ProbeState::Failed, "not_run"),
        (cleanup, ProbeState::CleanupIncomplete, "unknown"),
        (cleanup, ProbeState::Failed, "unknown"),
    ] {
        let document =
            super::recovery_receipt(&probe(state), serde_json::from_str(stored).unwrap()).unwrap();
        for field in [
            "artifacts_complete",
            "repository_integrity_checked",
            "decryption_tested",
            "application_consistency_assessed",
            "restored_in_isolation",
            "health_checks_passed",
            "independent_copy_confirmed",
        ] {
            assert_eq!(status(&document, field), expected, "{field} {stored}");
        }
        assert!(!limitations(&document).is_empty());
        let output = checker(&document);
        assert!(
            output.status.success(),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn a_failed_or_unfinished_capture_does_not_claim_a_checked_snapshot() {
    let failed = capture_receipt(&capture(CaptureState::Failed, None, true)).unwrap();
    assert_eq!(status(&failed, "repository_integrity_checked"), "not_run");
    assert!(failed["body"]["snapshot_id"].is_null());
    assert!(checker(&failed).status.success());
    assert_eq!(
        capture_receipt(&capture(CaptureState::Running, None, false)).unwrap_err(),
        ExecutorError::NotAdmitted
    );
    assert_eq!(
        capture_receipt(&capture(CaptureState::Succeeded, None, true)).unwrap_err(),
        ExecutorError::Unavailable
    );
}

/// W366: a settled capture states its unclaimed snapshot and claims no
/// complete, checked or retained capture. The offline checker accepts
/// it and refuses an unclaimed snapshot beside a success claim.
#[test]
fn a_settled_capture_receipt_keeps_the_snapshot_unclaimed() {
    let snapshot = "a5".repeat(32);
    let mut row = capture(CaptureState::Failed, None, true);
    row.unclaimed_snapshot_id = Some(snapshot.clone());
    let document = capture_receipt(&row).unwrap();
    let body = &document["body"];
    assert_eq!(body["operation"]["state"], "failed");
    assert!(body["snapshot_id"].is_null());
    assert_eq!(body["unclaimed_snapshot"]["snapshot_id"], snapshot.as_str());
    assert_eq!(body["unclaimed_snapshot"]["claimed"], false);
    assert!(body["consistency"].is_null());
    assert!(body["manifest"].is_null());
    assert_eq!(status(&document, "artifacts_complete"), "unknown");
    assert_eq!(status(&document, "repository_integrity_checked"), "not_run");
    assert_eq!(status(&document, "restored_in_isolation"), "not_run");
    assert!(
        limitations(&document)
            .iter()
            .any(|line| line.contains("unclaimed") && line.contains("not a backup of record"))
    );
    assert!(checker(&document).status.success());
    // A plain failed receipt names no unclaimed snapshot.
    let plain = capture_receipt(&capture(CaptureState::Failed, None, true)).unwrap();
    assert!(plain["body"].get("unclaimed_snapshot").is_none());
    // An unclaimed snapshot beside a success claim is refused offline.
    let mut forged = document.clone();
    forged["body"]["operation"]["state"] = "succeeded".into();
    forged["body"]["snapshot_id"] = snapshot.into();
    let canonical = serde_json::to_vec(&forged["body"]).unwrap();
    forged["body_sha256"] = sha256_hex(&canonical).into();
    let output = checker(&forged);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("unclaimed_snapshot"));
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn limitations(document: &serde_json::Value) -> Vec<String> {
    document["body"]["limitations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|line| line.as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn a_succeeded_capture_receipt_carries_its_manifest_and_no_independent_copy() {
    // W356: snapshot ID, label, enrolled retention days and manifest.
    let snapshot = "ab".repeat(32);
    let mut row = capture(CaptureState::Succeeded, Some(&snapshot), true);
    row.files = Some(3);
    row.bytes = Some(9);
    row.consistency = Some(rustiron_journal::CaptureConsistency::Matched);
    row.manifest = Some(rustiron_journal::CaptureManifest {
        sha256: "cd".repeat(32),
        entries: 4,
        regular_bytes: 9,
        truncated: false,
    });
    let document = capture_receipt(&row).unwrap();
    let body = &document["body"];
    assert_eq!(body["snapshot_id"], snapshot.as_str());
    assert_eq!(body["consistency"]["label"], "matched");
    assert_eq!(
        body["manifest"],
        serde_json::json!({"sha256": "cd".repeat(32), "entries": 4, "regular_bytes": 9, "truncated": false})
    );
    assert_eq!(body["retention"]["days"], 30);
    assert_eq!(body["retention"]["status"], "not_recorded");
    assert!(
        !limitations(&document)
            .iter()
            .any(|line| line.contains("operator recovery"))
    );
    assert!(checker(&document).status.success());

    // Recovery records no counts and no manifest, and says so.
    let recovered = capture(CaptureState::Succeeded, Some(&snapshot), true);
    let document = capture_receipt(&recovered).unwrap();
    assert_eq!(document["body"]["manifest"]["recorded"], false);
    assert_eq!(document["body"]["retention"]["status"], "not_recorded");
    assert!(
        limitations(&document)
            .iter()
            .any(|line| line.contains("operator recovery"))
    );
    assert!(checker(&document).status.success());

    // No capture receipt claims an independent copy (D-026).
    for row in [row, recovered, capture(CaptureState::Failed, None, true)] {
        let document = capture_receipt(&row).unwrap();
        assert_ne!(status(&document, "independent_copy_confirmed"), "pass");
        assert!(!document.to_string().contains("\"independent_copy\":true"));
    }
    let failed = capture_receipt(&capture(CaptureState::Failed, None, true)).unwrap();
    assert!(failed["body"]["manifest"].is_null());
}
