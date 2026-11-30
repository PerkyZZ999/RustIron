//! Site provision admission.

use super::*;

#[test]
fn a_crash_after_the_step_intent_does_not_record_the_account_as_done() {
    let lab = Lab::new("site-crash");
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    enroll_provisioning(&lab);
    let parts = site_request(&lab, "key", "site_nonce_crash");
    executor.inject_fault(Fault::AfterProvisionStepBegin);
    assert_eq!(
        executor.provision(&site_admission(&lab, &parts)).err(),
        Some(ExecutorError::Unavailable)
    );
    let running = executor
        .provision_status(&id("site_op_1"))
        .unwrap()
        .unwrap();
    assert_eq!(running.state, ProvisionState::Running);
    assert_eq!(running.steps.len(), 1);
    assert_eq!(running.steps[0].state, StepState::Intent);
    drop(executor);
    let mut executor = Executor::open(anchor(&lab)).unwrap();
    let quarantined = executor.quarantine_provision(&id("site_op_1")).unwrap();
    assert_eq!(quarantined.state, ProvisionState::Quarantined);
    assert_eq!(quarantined.steps[0].state, StepState::Intent);
}

/// W190: a new, valid request for a site id or hostname an earlier provision
/// already consumed is a changed precondition, not a replay; an exact repeat
/// of the earlier request still returns its status.
#[test]
fn provision_of_a_consumed_site_is_a_changed_precondition_not_a_replay() {
    let lab = Lab::new("site-consumed");
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    enroll_provisioning(&lab);
    let first = site_request(&lab, "key", "site_nonce_first");
    executor.inject_fault(Fault::AfterProvisionStepBegin);
    assert!(executor.provision(&site_admission(&lab, &first)).is_err());
    drop(executor);
    let mut executor = Executor::open(anchor(&lab)).unwrap();
    executor.quarantine_provision(&id("site_op_1")).unwrap();
    let second = site_request(&lab, "key", "site_nonce_second");
    let mut request = site_admission(&lab, &second);
    request.operation_id = id("site_op_2");
    request.idempotency_key = id("site_key_2");
    assert_eq!(
        executor.provision(&request).err(),
        Some(ExecutorError::PreconditionChanged)
    );
    assert_eq!(executor.provision_status(&id("site_op_2")).unwrap(), None);
    assert!(matches!(
        executor.provision(&site_admission(&lab, &first)),
        Ok(rustiron_journal::Admitted::Existing(_))
    ));
    let mut other_op = site_admission(&lab, &first);
    other_op.operation_id = id("site_op_3");
    other_op.idempotency_key = id("site_key_3");
    assert_eq!(
        executor.provision(&other_op).err(),
        Some(ExecutorError::ReplayDenied),
        "the same grant under a new operation is still a replay"
    );
}

#[test]
fn site_provision_requires_enrollment_peer_binding_and_signature() {
    let lab = Lab::new("site-admit");
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    let parts = site_request(&lab, "key", "site_nonce_1");
    assert_eq!(
        executor.provision(&site_admission(&lab, &parts)).err(),
        Some(ExecutorError::Unavailable),
        "no provisioning enrollment"
    );
    enroll_provisioning(&lab);
    let mut other_peer = site_admission(&lab, &parts);
    other_peer.peer_uid = 4243;
    assert_eq!(
        executor.provision(&other_peer).err(),
        Some(ExecutorError::PeerDenied)
    );
    let wrong_key = site_request(&lab, "other", "site_nonce_1");
    assert_eq!(
        executor.provision(&site_admission(&lab, &wrong_key)).err(),
        Some(ExecutorError::SignatureDenied)
    );
    lab.write_policy(json!({"provisioning": {
        "wordpress_713_sha256": "f".repeat(64),
        "uid_min": 3001, "uid_max": 3099, "category_min": 201, "category_max": 299,
    }}));
    assert_eq!(
        executor.provision(&site_admission(&lab, &parts)).err(),
        Some(ExecutorError::BindingDenied),
        "recipe digest must match enrollment"
    );
    lab.write_policy(json!({"provisioning": {
        "wordpress_713_sha256": "e".repeat(64),
        "uid_min": 10, "uid_max": 20, "category_min": 201, "category_max": 299,
    }}));
    assert_eq!(
        executor.provision(&site_admission(&lab, &parts)).err(),
        Some(ExecutorError::Unavailable),
        "system id ranges are refused"
    );
    // W335: enrolled quota limits outside the fixed bounds, or with an
    // unknown member, refuse the enrollment before any intent.
    for quota in [
        json!({"block_hard_kib": 1, "inode_hard": 500_000}),
        json!({"block_hard_kib": 5_242_880, "inode_hard": 1}),
        json!({"block_hard_kib": 5_242_880, "inode_hard": 500_000, "soft": 1}),
    ] {
        lab.write_policy(json!({"provisioning": {
            "wordpress_713_sha256": "e".repeat(64),
            "uid_min": 3001, "uid_max": 3099, "category_min": 201, "category_max": 299,
            "quota": quota,
        }}));
        assert_eq!(
            executor.provision(&site_admission(&lab, &parts)).err(),
            Some(ExecutorError::Unavailable),
            "quota {quota} is refused"
        );
    }
    assert_eq!(executor.provision_status(&id("site_op_1")).unwrap(), None);
}

/// W341: a v2 plan's signed limits bind only under an enrolled quota that
/// is at least as large; every refusal comes before any intent.
#[test]
fn v2_site_limits_bind_only_within_the_enrolled_quota() {
    let lab = Lab::new("site-v2-quota");
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    let parts = site_request_from(&lab, &site_v2_plan(), "key", "site_nonce_v2");
    let provisioning = |quota: Option<Value>| {
        let mut enrolled = json!({
            "wordpress_713_sha256": "e".repeat(64),
            "uid_min": 3001, "uid_max": 3099, "category_min": 201, "category_max": 299,
        });
        if let Some(quota) = quota {
            enrolled["quota"] = quota;
        }
        lab.write_policy(json!({ "provisioning": enrolled }));
    };
    for (quota, why) in [
        (None, "no enrolled quota"),
        (
            Some(json!({"block_hard_kib": 5_242_879, "inode_hard": 500_000})),
            "block limit above the cap",
        ),
        (
            Some(json!({"block_hard_kib": 5_242_880, "inode_hard": 499_999})),
            "inode limit above the cap",
        ),
    ] {
        provisioning(quota);
        assert_eq!(
            executor.provision(&site_admission(&lab, &parts)).err(),
            Some(ExecutorError::BindingDenied),
            "{why}"
        );
        assert_eq!(executor.provision_status(&id("site_op_1")).unwrap(), None);
    }
    provisioning(Some(
        json!({"block_hard_kib": 5_242_880, "inode_hard": 500_000}),
    ));
    executor.inject_fault(Fault::AfterProvisionStepBegin);
    assert_eq!(
        executor.provision(&site_admission(&lab, &parts)).err(),
        Some(ExecutorError::Unavailable),
        "admitted; the fault stops after the first intent"
    );
    let running = executor
        .provision_status(&id("site_op_1"))
        .unwrap()
        .unwrap();
    assert_eq!(running.state, ProvisionState::Running);
    assert_eq!(running.steps[0].step, ProvisionStep::Account);
}

#[test]
fn unprivileged_provision_fails_at_the_first_step_and_is_quarantined() {
    if rustix::process::getuid().is_root() {
        return;
    }
    let lab = Lab::new("site-quarantine");
    enroll_provisioning(&lab);
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    let parts = site_request(&lab, "key", "site_nonce_2");
    assert_eq!(
        executor.provision(&site_admission(&lab, &parts)).err(),
        Some(ExecutorError::StepFailed)
    );
    let stored = executor
        .provision_status(&id("site_op_1"))
        .unwrap()
        .unwrap();
    assert_eq!(stored.state, rustiron_journal::ProvisionState::Quarantined);
    assert_eq!(stored.steps.len(), 1, "nothing after the failed step ran");
    assert_eq!(stored.steps[0].state, rustiron_journal::StepState::Failed);
    let rustiron_journal::Admitted::Existing(again) =
        executor.provision(&site_admission(&lab, &parts)).unwrap()
    else {
        panic!("an exact repeat must be status only");
    };
    assert_eq!(again.state, rustiron_journal::ProvisionState::Quarantined);
    assert_eq!(again.steps.len(), 1);
}
