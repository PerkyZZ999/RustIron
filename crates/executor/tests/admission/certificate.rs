//! Certificate issue admission.

use super::*;

#[test]
fn a_reviewable_alias_certificate_records_no_issuance() {
    let lab = Lab::new("cert-alias-review");
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    enroll_certificates(&lab);
    let parts = certificate_request_with(&lab, "key", "cert_alias_nonce", |plan| {
        plan["schema_version"] = json!(3);
        plan["alias_hostname"] = json!("alternate.example.test");
        plan["renew_until"] = json!(3600);
    });
    let before = mark_text(&lab);
    assert_eq!(
        executor.certificate(&site_admission(&lab, &parts)).err(),
        Some(ExecutorError::Unavailable)
    );
    assert_eq!(executor.certificate_status(&id("site_op_1")).unwrap(), None);
    assert_eq!(mark_text(&lab), before);
}

#[test]
fn certificate_issue_requires_acme_tls_enrollment_peer_signature_and_a_site() {
    let lab = Lab::new("cert-admit");
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    let parts = certificate_request(&lab, "key", "cert_nonce_1");
    enroll_provisioning(&lab);
    assert_eq!(
        executor.certificate(&site_admission(&lab, &parts)).err(),
        Some(ExecutorError::Unavailable),
        "no ACME or TLS enrollment"
    );
    enroll_certificates(&lab);
    let mut other_peer = site_admission(&lab, &parts);
    other_peer.peer_uid = 4243;
    assert_eq!(
        executor.certificate(&other_peer).err(),
        Some(ExecutorError::PeerDenied)
    );
    let wrong_key = certificate_request(&lab, "other", "cert_nonce_1");
    assert_eq!(
        executor
            .certificate(&site_admission(&lab, &wrong_key))
            .err(),
        Some(ExecutorError::SignatureDenied)
    );
    let journal = lab.anchor.journal_dir.join("fixture-journal.sqlite");
    let before = (fs::read(&journal).unwrap(), mark_text(&lab));
    // W480 (W479-F2): a missing site is a precondition, not a replay.
    assert_eq!(
        executor.certificate(&site_admission(&lab, &parts)).err(),
        Some(ExecutorError::PreconditionChanged),
        "the journal holds no site blog1"
    );
    assert_eq!(executor.certificate_status(&id("site_op_1")).unwrap(), None);
    assert_eq!((fs::read(&journal).unwrap(), mark_text(&lab)), before);
}
