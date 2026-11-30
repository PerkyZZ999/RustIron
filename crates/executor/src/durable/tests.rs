//! W846 (item 79): the unit tests of the durable admission core.

#[test]
fn a_helper_refusal_fails_the_reconcile_visibly() {
    use super::reconcile_step;
    use crate::ExecutorError as E;
    for refused in [E::PeerDenied, E::BindingDenied, E::ReplayDenied] {
        assert_eq!(reconcile_step(Err(refused)), Err(refused));
    }
    assert_eq!(reconcile_step(Err(E::StepFailed)), Ok(false));
    assert_eq!(reconcile_step(Err(E::Unavailable)), Ok(false));
    assert_eq!(reconcile_step(Ok(())), Ok(true));
}

use super::ols_reconcile::split_registered;
use rustiron_contracts::approval::SiteId;

fn site(name: &str) -> SiteId {
    SiteId::try_from(name.to_owned()).unwrap()
}

fn observed_capture(
    state: &str,
    snapshot: Option<&str>,
    finished: bool,
    method: bool,
) -> rustiron_journal::ObservedCapture {
    rustiron_journal::ObservedCapture {
        operation_id: "op_cap".to_owned(),
        site_id: "blog13".to_owned(),
        state: state.to_owned(),
        snapshot_id: snapshot.map(str::to_owned),
        started_at: 1,
        finished_at: finished.then_some(2),
        method: method.then(|| "site_files_db_v1".to_owned()),
        retention_days: None,
        files: None,
        bytes: None,
        manifest_sha256: None,
        manifest_entries: None,
        manifest_regular_bytes: None,
        manifest_truncated: None,
        consistency: None,
        unclaimed_snapshot_id: None,
        retention: None,
        refusal: None,
    }
}

/// W379: as its receipt states it, a settled capture with an unclaimed
/// snapshot reads artifacts `unknown`, never `pass`; the matched label
/// is named in the consistency scope of a succeeded capture.
#[test]
fn capture_observation_fields_match_the_receipt_for_labels_and_unclaimed_snapshots() {
    let snapshot = "ab".repeat(32);
    let mut settled = observed_capture("failed", None, true, true);
    settled.unclaimed_snapshot_id = Some(snapshot.clone());
    let fields = super::capture_observation_fields(&settled);
    assert_eq!(fields["artifacts_complete"]["status"], "unknown");
    assert!(
        fields["artifacts_complete"]["scope"]
            .as_str()
            .unwrap()
            .contains("outcome was uncertain")
    );
    assert_eq!(fields["repository_integrity_checked"]["status"], "not_run");
    let mut matched = observed_capture("succeeded", Some(&snapshot), true, true);
    matched.consistency = Some(("matched".to_owned(), None));
    let fields = super::capture_observation_fields(&matched);
    assert!(
        fields["application_consistency_assessed"]["scope"]
            .as_str()
            .unwrap()
            .ends_with("database marker label: matched")
    );
    let unlabelled = super::capture_observation_fields(&observed_capture(
        "succeeded",
        Some(&snapshot),
        true,
        true,
    ));
    assert!(
        unlabelled["application_consistency_assessed"]["scope"]
            .as_str()
            .unwrap()
            .ends_with("database marker label: unmatched")
    );
}

#[test]
fn capture_observation_fields_follow_the_receipt_and_omit_an_unfinished_row() {
    let snapshot = "ab".repeat(32);
    let fields = super::capture_observation_fields(&observed_capture(
        "succeeded",
        Some(&snapshot),
        true,
        true,
    ));
    assert_eq!(fields["repository_integrity_checked"]["status"], "pass");
    assert_eq!(fields["repository_integrity_checked"]["observed_at"], 2);
    assert!(
        fields["repository_integrity_checked"]["evidence_refs"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(fields["artifacts_complete"]["status"], "unknown");
    assert_eq!(fields["independent_copy_confirmed"]["status"], "unknown");
    assert_eq!(fields["decryption_tested"]["status"], "not_run");
    assert!(
        fields["application_consistency_assessed"]["scope"]
            .as_str()
            .unwrap()
            .contains("no shared freeze point")
    );
    assert!(fields.get("grant_id").is_none());
    assert!(
        super::capture_observation_fields(&observed_capture("running", None, false, true))
            .is_null()
    );
    let uppercase = "AB".repeat(32);
    assert!(
        super::capture_observation_fields(&observed_capture(
            "succeeded",
            Some(&uppercase),
            true,
            true
        ))
        .is_null()
    );
    let failed = super::capture_observation_fields(&observed_capture("failed", None, true, true));
    assert_eq!(failed["repository_integrity_checked"]["status"], "not_run");
    let legacy = super::capture_observation_fields(&observed_capture(
        "succeeded",
        Some(&snapshot),
        true,
        false,
    ));
    assert!(
        legacy["application_consistency_assessed"]["scope"]
            .as_str()
            .unwrap()
            .contains("not recorded")
    );
}

#[test]
fn a_failed_step_position_names_the_fixed_step() {
    assert_eq!(super::provision_step_name(0), Some("account"));
    assert_eq!(super::provision_step_name(5), Some("recipe"));
    assert_eq!(super::provision_step_name(7), Some("verify"));
    assert_eq!(super::provision_step_name(8), None);
}

#[test]
fn observation_states_the_whole_vm_revert_limit() {
    assert!(super::WHOLE_VM_REVERT_LIMIT.contains("admission mark"));
    assert!(super::WHOLE_VM_REVERT_LIMIT.contains("host epoch"));
    assert!(super::WHOLE_VM_REVERT_LIMIT.contains("3600"));
}

#[test]
fn last_known_good_probes_managed_and_ejected_sites() {
    let succeeded = vec![site("blog5"), site("blog9"), site("blog10")];
    let ejected = vec![site("blog9")];
    let (active, ejected) = split_registered(&succeeded, &ejected);
    assert_eq!(
        active.iter().map(|site| site.as_str()).collect::<Vec<_>>(),
        ["blog5", "blog10"]
    );
    assert_eq!(
        ejected.iter().map(|site| site.as_str()).collect::<Vec<_>>(),
        ["blog9"]
    );
}
