//! Signature, policy, registry, and time checks at admission.

use super::*;

#[test]
fn admits_signed_bound_plan_with_live_predecessor_and_cleans_scratch() {
    let lab = Lab::new("ok");
    let intent = lab.admit().unwrap();
    assert_eq!(intent.predecessor_generation.as_str(), "gen_old");
    assert_eq!(intent.predecessor_digest.as_str(), hex(OLD_CONTENT));
    assert_eq!(intent.target_generation.as_str(), "gen_new");
    assert_eq!(intent.nonce.as_str(), "nonce_fixture");
    let canonical = FixtureGrant::decode(&lab.grant).unwrap();
    assert_eq!(intent.grant_digest.as_str(), hex(canonical.as_bytes()));
    assert_eq!(fs::read_dir(&lab.anchor.scratch_dir).unwrap().count(), 0);
}

#[test]
fn peer_identity_comes_from_enrollment_not_request() {
    let lab = Lab::new("peer");
    let mut request = lab.request();
    request.peer_uid = 4243;
    assert_eq!(admit(&lab.anchor, &request), Err(ExecutorError::PeerDenied));
}

#[test]
fn signature_failures_deny() {
    let mut lab = Lab::new("sig");
    lab.resign("other");
    assert_eq!(lab.admit(), Err(ExecutorError::SignatureDenied));
    lab.resign("key");
    let signed = lab.grant.clone();
    lab.grant_value["nonce"] = json!("nonce_changed");
    lab.grant = serde_json::to_vec(&lab.grant_value).unwrap();
    assert_eq!(lab.admit(), Err(ExecutorError::SignatureDenied));
    lab.grant = signed;
    let public = fs::read(lab.root.join("keys/key.pub")).unwrap();
    private_file(&lab.anchor.policy_dir.join("revocations"), &public);
    assert_eq!(lab.admit(), Err(ExecutorError::SignatureDenied));
    assert_eq!(fs::read_dir(&lab.anchor.scratch_dir).unwrap().count(), 0);
}

/// W705 (mutation campaign): a signature at the 16 KiB limit reaches the
/// verifier; one byte more is refused as malformed before it.
#[test]
fn a_signature_over_the_byte_limit_is_refused_before_the_verifier() {
    const MAX_SIGNATURE_BYTES: usize = 16 * 1024;
    let mut lab = Lab::new("sig-size");
    lab.signature = vec![b'A'; MAX_SIGNATURE_BYTES];
    assert_eq!(lab.admit(), Err(ExecutorError::SignatureDenied));
    lab.signature = vec![b'A'; MAX_SIGNATURE_BYTES + 1];
    assert_eq!(lab.admit(), Err(ExecutorError::InvalidRequest));
}

#[test]
fn time_must_be_known_and_inside_grant_window() {
    let lab = Lab::new("time");
    for now in [None, Some(1099), Some(1900)] {
        let mut request = lab.request();
        request.now = now.map(|value| Timestamp::try_from(value).unwrap());
        assert_eq!(admit(&lab.anchor, &request), Err(ExecutorError::TimeDenied));
    }
}

#[test]
fn enrolled_policy_binding_mismatch_denies() {
    let lab = Lab::new("binding");
    lab.write_policy(json!({"host_epoch": "epoch_2"}));
    assert_eq!(lab.admit(), Err(ExecutorError::BindingDenied));
}

#[test]
fn verifier_hash_must_match_enrollment() {
    let lab = Lab::new("verifier");
    lab.write_policy(json!({"verifier_sha256": "0".repeat(64)}));
    assert_eq!(lab.admit(), Err(ExecutorError::Unavailable));
}

#[test]
fn live_registry_must_match_reported_predecessor() {
    let lab = Lab::new("live");
    fs::remove_file(lab.current()).unwrap();
    symlink("generations/gen_new", lab.current()).unwrap();
    assert_eq!(lab.admit(), Err(ExecutorError::PreconditionChanged));
    fs::remove_file(lab.current()).unwrap();
    symlink("generations/gen_old", lab.current()).unwrap();
    let content = lab
        .anchor
        .registry_dir
        .join("fixture_1/generations/gen_old/content");
    fs::write(&content, b"drifted\n").unwrap();
    assert_eq!(lab.admit(), Err(ExecutorError::PreconditionChanged));
}

#[test]
fn registry_links_and_shapes_are_refused() {
    let lab = Lab::new("links");
    for target in [
        "/etc/passwd",
        "generations/../../x",
        "generations/gen_old/content",
        "gen_old",
    ] {
        fs::remove_file(lab.current()).unwrap();
        symlink(target, lab.current()).unwrap();
        assert_eq!(
            lab.admit(),
            Err(ExecutorError::RegistryUnavailable),
            "{target}"
        );
    }
    fs::remove_file(lab.current()).unwrap();
    symlink("generations/gen_old", lab.current()).unwrap();
    let generations = lab.anchor.registry_dir.join("fixture_1/generations");
    fs::rename(generations.join("gen_old"), generations.join("real_old")).unwrap();
    symlink("real_old", generations.join("gen_old")).unwrap();
    assert_eq!(lab.admit(), Err(ExecutorError::AccessDenied));
    fs::remove_file(generations.join("gen_old")).unwrap();
    fs::rename(generations.join("real_old"), generations.join("gen_old")).unwrap();
    let content = generations.join("gen_old/content");
    fs::hard_link(&content, lab.root.join("extra-link")).unwrap();
    assert_eq!(lab.admit(), Err(ExecutorError::AccessDenied));
    fs::remove_file(lab.root.join("extra-link")).unwrap();
    fs::set_permissions(&content, fs::Permissions::from_mode(0o666)).unwrap();
    assert_eq!(lab.admit(), Err(ExecutorError::AccessDenied));
}

#[test]
fn trusted_policy_location_must_be_private_and_unlinked() {
    let mut lab = Lab::new("policy");
    let policy = lab.anchor.policy_dir.join("policy.json");
    fs::set_permissions(&policy, fs::Permissions::from_mode(0o640)).unwrap();
    assert_eq!(lab.admit(), Err(ExecutorError::AccessDenied));
    fs::set_permissions(&policy, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&lab.anchor.policy_dir, fs::Permissions::from_mode(0o750)).unwrap();
    assert_eq!(lab.admit(), Err(ExecutorError::AccessDenied));
    fs::set_permissions(&lab.anchor.policy_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let alias = lab.root.join("policy-alias");
    symlink(&lab.anchor.policy_dir, &alias).unwrap();
    lab.anchor.policy_dir = alias;
    assert_eq!(lab.admit(), Err(ExecutorError::AccessDenied));
    lab.anchor.policy_dir = PathBuf::from("relative/policy");
    assert_eq!(lab.admit(), Err(ExecutorError::AccessDenied));
}

#[test]
fn ancestors_writable_by_others_are_refused() {
    let lab = Lab::new("ancestry");
    fs::set_permissions(&lab.root, fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(lab.admit(), Err(ExecutorError::AccessDenied));
    fs::set_permissions(&lab.root, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(lab.admit().is_ok());
}

#[test]
fn generation_identity_matters_even_with_identical_content() {
    let lab = Lab::new("identity");
    let generations = lab.anchor.registry_dir.join("fixture_1/generations");
    fs::write(generations.join("gen_new/content"), OLD_CONTENT).unwrap();
    fs::remove_file(lab.current()).unwrap();
    symlink("generations/gen_new", lab.current()).unwrap();
    assert_eq!(lab.admit(), Err(ExecutorError::PreconditionChanged));
}

#[test]
fn allowlist_must_name_only_the_enrolled_issuer() {
    let lab = Lab::new("principal");
    let path = lab.anchor.policy_dir.join("allowed_signers");
    let line = fs::read_to_string(&path).unwrap();
    private_file(
        &path,
        line.replacen("operator_1", "operator_2", 1).as_bytes(),
    );
    assert_eq!(lab.admit(), Err(ExecutorError::Unavailable));
    private_file(&path, format!("{line}{line}").as_bytes());
    assert_eq!(lab.admit(), Err(ExecutorError::Unavailable));
}

#[test]
fn submit_consumes_nonce_once_and_repeats_are_status_only() {
    let lab = Lab::new("durable");
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    let Admitted::New(operation) = executor.submit(&lab.request()).unwrap() else {
        panic!("first submission must be new");
    };
    assert_eq!(operation.state, RecordedState::Intent);
    assert!(matches!(
        executor.submit(&lab.request()).unwrap(),
        Admitted::Existing(_)
    ));
    let mut reused = lab.request();
    reused.operation_id = id("operation_2");
    reused.idempotency_key = id("retry_2");
    assert_eq!(executor.submit(&reused), Err(ExecutorError::ReplayDenied));
    drop(executor);
    let executor = Executor::open(anchor(&lab)).unwrap();
    let stored = executor.status(&id("operation_1")).unwrap().unwrap();
    assert_eq!(stored.state, RecordedState::Intent);
    assert_eq!(stored.intent.nonce.as_str(), "nonce_fixture");
}
