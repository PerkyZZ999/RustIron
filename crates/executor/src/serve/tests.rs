//! W881 (item 120): the unit tests of `serve`.

use rustiron_contracts::{
    Id, Timestamp,
    approval::{Hostname, Sha256Digest, SiteId},
    execution::OutcomeState,
};
use rustiron_journal::{
    Capture, CaptureIntent, CaptureState, Provision, ProvisionIntent, ProvisionState,
};

use super::row_reply;
use crate::ExecutorError;

/// W544-F1: a restore's reply and status: open (also after a failed
/// step, with its error) is `intent`, done is `succeeded`, and reverted
/// to the safety capture is `failed_compensated`.
#[test]
fn a_restore_replies_with_its_recorded_outcome() {
    use rustiron_journal::{RestoreState, SiteRestore};
    let id = |text: &str| Id::try_from(text.to_owned()).unwrap();
    let mut row = SiteRestore {
        operation_id: id("op_r"),
        site_id: SiteId::try_from("blog1".to_owned()).unwrap(),
        scope: rustiron_contracts::approval::RestoreScope::Database,
        capture_operation_id: id("cap_old"),
        snapshot_id: rustiron_contracts::approval::SnapshotId::try_from("b".repeat(64)).unwrap(),
        manifest_sha256: Sha256Digest::try_from("1".repeat(64)).unwrap(),
        safety_capture_operation_id: id("cap_safe"),
        attempts: Vec::new(),
        state: RestoreState::Intent,
    };
    let failed = row_reply(&row, false, Some(ExecutorError::StepFailed));
    assert_eq!(failed.state, Some(OutcomeState::Intent));
    assert_eq!(
        failed.error.as_deref(),
        Some(ExecutorError::StepFailed.code())
    );
    row.state = RestoreState::Done;
    assert_eq!(
        row_reply(&row, true, None).state,
        Some(OutcomeState::Succeeded)
    );
    row.state = RestoreState::Reverted;
    assert_eq!(
        row_reply(&row, false, None).state,
        Some(OutcomeState::FailedCompensated)
    );
}

fn capture(state: CaptureState) -> Capture {
    let id = |text: &str| Id::try_from(text.to_owned()).unwrap();
    let digest = |c: char| Sha256Digest::try_from(c.to_string().repeat(64)).unwrap();
    let time = |t: u64| Timestamp::try_from(t).unwrap();
    Capture {
        backup_policy_digest: None,
        intent: CaptureIntent {
            operation_id: id("cap_1"),
            idempotency_key: id("cap_key_1"),
            grant_id: id("cap_grant_1"),
            nonce: id("cap_nonce_1"),
            plan_digest: digest('a'),
            grant_digest: digest('b'),
            host_id: id("host_fixture"),
            host_epoch: id("epoch_fixture"),
            site_id: SiteId::try_from("blog9".to_owned()).unwrap(),
            expires_at: time(2000),
        },
        started_at: time(1000),
        state,
        snapshot_id: None,
        finished_at: None,
        method: Some(rustiron_journal::CaptureMethod::SiteFilesDbV1),
        retention_days: None,
        files: None,
        bytes: None,
        manifest: None,
        consistency: None,
        unclaimed_snapshot_id: None,
        retention_evidence: None,
        refusal: None,
    }
}

#[test]
fn an_uncertain_capture_left_running_replies_intent_with_its_error() {
    let reply = row_reply(
        &capture(CaptureState::Running),
        false,
        Some(ExecutorError::StepFailed),
    );
    assert_eq!(reply.state, Some(OutcomeState::Intent));
    assert_eq!(
        reply.error.as_deref(),
        Some(ExecutorError::StepFailed.code())
    );
}

/// W381 (D-032): a failed capture replies its recorded state, `failed`,
/// never `untouched`: W321 recovery records `failed` after a write that
/// left store objects (W376 cut 3), and the W366 settlement records it
/// with an unclaimed snapshot in the store.
#[test]
fn a_recorded_failure_replies_failed_and_never_untouched() {
    let failed = row_reply(
        &capture(CaptureState::Failed),
        false,
        Some(ExecutorError::StepFailed),
    );
    assert_eq!(failed.state, Some(OutcomeState::Failed));
    assert_eq!(failed.unclaimed_snapshot_id, None);
    assert_eq!(failed.exit_code(), 5);
    let snapshot = "c".repeat(64);
    let settled = row_reply(
        &Capture {
            unclaimed_snapshot_id: Some(snapshot.clone()),
            ..capture(CaptureState::Failed)
        },
        true,
        None,
    );
    assert_eq!(settled.state, Some(OutcomeState::Failed));
    assert_eq!(settled.unclaimed_snapshot_id, Some(snapshot));
    assert_eq!(
        serde_json::to_value(&settled).unwrap()["unclaimed_snapshot_id"],
        "c".repeat(64)
    );
    let done = row_reply(&capture(CaptureState::Succeeded), true, None);
    assert_eq!(done.state, Some(OutcomeState::Succeeded));
    assert_eq!(done.unclaimed_snapshot_id, None);
    let running = row_reply(&capture(CaptureState::Running), false, None);
    assert_eq!(running.state, Some(OutcomeState::Intent));
    assert!(
        serde_json::to_value(&running)
            .unwrap()
            .get("unclaimed_snapshot_id")
            .is_none()
    );
}

#[test]
fn a_quarantined_provision_is_not_an_uncertain_activation() {
    let id = |text: &str| Id::try_from(text.to_owned()).unwrap();
    let digest = |c: char| Sha256Digest::try_from(c.to_string().repeat(64)).unwrap();
    let time = |t: u64| Timestamp::try_from(t).unwrap();
    let provision = Provision {
        intent: ProvisionIntent {
            operation_id: id("prov_1"),
            idempotency_key: id("prov_key_1"),
            grant_id: id("prov_grant_1"),
            nonce: id("prov_nonce_1"),
            plan_digest: digest('c'),
            grant_digest: digest('d'),
            host_id: id("host_fixture"),
            host_epoch: id("epoch_fixture"),
            site_id: SiteId::try_from("blog9".to_owned()).unwrap(),
            hostname: Hostname::try_from("blog9.example.test".to_owned()).unwrap(),
            expires_at: time(2000),
        },
        state: ProvisionState::Quarantined,
        steps: Vec::new(),
    };
    let reply = row_reply(&provision, false, Some(ExecutorError::StepFailed));
    assert_eq!(reply.state, Some(OutcomeState::Quarantined));
    assert_ne!(reply.state, Some(OutcomeState::NeedsAttention));
    assert_eq!(
        serde_json::to_value(&reply).unwrap()["state"],
        "quarantined"
    );
}

#[test]
fn app_release_reply_maps_intent_done_and_rolled_back() {
    let id = |text: &str| Id::try_from(text.to_owned()).unwrap();
    let digest = |c: char| Sha256Digest::try_from(c.to_string().repeat(64)).unwrap();
    let mut row = rustiron_journal::AppRelease {
        operation_id: id("op_w646_app"),
        site_id: SiteId::try_from("emdash1".to_owned()).unwrap(),
        release_id: "rel-1".to_owned(),
        runtime: rustiron_contracts::approval::AppRuntime::Node22V1,
        artifact_sha256: digest('c'),
        manifest_sha256: digest('d'),
        file_count: 10,
        total_bytes: 1024,
        migration_entrypoint: None,
        capture_operation_id: None,
        health_path: "/health".to_owned(),
        steps: Vec::new(),
        state: rustiron_journal::AppReleaseState::Intent,
    };
    assert_eq!(
        row_reply(&row, false, None).state,
        Some(OutcomeState::Intent)
    );
    row.state = rustiron_journal::AppReleaseState::Done;
    assert_eq!(
        row_reply(&row, false, None).state,
        Some(OutcomeState::Succeeded)
    );
    row.state = rustiron_journal::AppReleaseState::RolledBack;
    assert_eq!(
        row_reply(&row, false, None).state,
        Some(OutcomeState::FailedCompensated)
    );
}
