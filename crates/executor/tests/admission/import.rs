//! Site import and import scrub admission.

use super::*;

/// W446: the intake check runs before intent. Without the intake archive
/// (this test host has no intake folder) nothing is recorded: no account,
/// no database, and the nonce stays unused.
#[test]
fn an_import_without_its_intake_archive_records_nothing() {
    let lab = Lab::new("import-intake");
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    enroll_import(&lab);
    let parts = import_request(&lab, "key", "import_nonce_1");
    assert_eq!(
        executor.import(&site_admission(&lab, &parts)).err(),
        Some(ExecutorError::AccessDenied)
    );
    assert_eq!(executor.provision_status(&id("site_op_1")).unwrap(), None);
    assert_eq!(
        executor.provision(&site_admission(&lab, &parts)).err(),
        Some(ExecutorError::InvalidRequest),
        "an import plan is not a site plan"
    );
}

#[test]
fn site_import_requires_enrollment_peer_and_signature() {
    let lab = Lab::new("import-admit");
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    let parts = import_request(&lab, "key", "import_nonce_2");
    enroll_provisioning(&lab);
    assert_eq!(
        executor.import(&site_admission(&lab, &parts)).err(),
        Some(ExecutorError::Unavailable),
        "no migration enrollment"
    );
    enroll_import(&lab);
    let mut other_peer = site_admission(&lab, &parts);
    other_peer.peer_uid = 4243;
    assert_eq!(
        executor.import(&other_peer).err(),
        Some(ExecutorError::PeerDenied)
    );
    let wrong_key = import_request(&lab, "other", "import_nonce_2");
    assert_eq!(
        executor.import(&site_admission(&lab, &wrong_key)).err(),
        Some(ExecutorError::SignatureDenied)
    );
    assert_eq!(executor.provision_status(&id("site_op_1")).unwrap(), None);
}

#[test]
fn a_signed_static_alias_is_refused_with_no_executor_intent() {
    let lab = Lab::new("import-alias-review");
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    enroll_import(&lab);
    let parts = import_request_with(&lab, "key", "import_alias_nonce", |plan| {
        plan["schema_version"] = json!(3);
        plan["recipe_id"] = json!("import_static_v1");
        plan["dump_bytes"] = json!(0);
        plan["alias_hostname"] = json!("alternate.example.test");
    });
    let before = mark_text(&lab);
    assert_eq!(
        executor.import(&site_admission(&lab, &parts)).err(),
        Some(ExecutorError::Unavailable)
    );
    assert_eq!(executor.provision_status(&id("site_op_1")).unwrap(), None);
    assert_eq!(mark_text(&lab), before);
}

/// D-070: a signed renamed import passes every admission check and reaches
/// the intake check before intent, as an unrenamed one does; schema 2
/// naming the same hostname as its source is refused before any of it.
#[test]
fn a_renamed_import_is_admitted_up_to_the_intake_check() {
    let lab = Lab::new("import-rename");
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    enroll_import(&lab);
    let parts = import_request_from(&lab, "key", "import_nonce_3", Some("shop.example.org"));
    assert_eq!(
        executor.import(&site_admission(&lab, &parts)).err(),
        Some(ExecutorError::AccessDenied),
        "the missing intake archive, after the signature"
    );
    let wrong_key = import_request_from(&lab, "other", "import_nonce_3", Some("shop.example.org"));
    assert_eq!(
        executor.import(&site_admission(&lab, &wrong_key)).err(),
        Some(ExecutorError::SignatureDenied)
    );
    let mut same: Value = serde_json::from_slice(&parts.0).unwrap();
    same["source_hostname"] = same["hostname"].clone();
    let same = (
        serde_json::to_vec(&same).unwrap(),
        parts.1.clone(),
        parts.2.clone(),
    );
    assert_eq!(
        executor.import(&site_admission(&lab, &same)).err(),
        Some(ExecutorError::InvalidRequest)
    );
    assert_eq!(executor.provision_status(&id("site_op_1")).unwrap(), None);
}

/// D-074: a signed static import (recipe `import_static_v1`, no dump)
/// passes every admission check and reaches the intake check before intent;
/// a static plan that still names a dump is refused before any of it.
#[test]
fn a_static_import_is_admitted_up_to_the_intake_check() {
    let lab = Lab::new("import-static");
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    enroll_import(&lab);
    let parts = import_request_with(&lab, "key", "import_nonce_4", |plan| {
        plan["recipe_id"] = json!("import_static_v1");
        plan["dump_bytes"] = json!(0);
    });
    assert_eq!(
        executor.import(&site_admission(&lab, &parts)).err(),
        Some(ExecutorError::AccessDenied),
        "the missing intake archive, after the signature"
    );
    let mut plan: Value = serde_json::from_slice(&parts.0).unwrap();
    plan["dump_bytes"] = json!(1);
    let with_dump = (
        serde_json::to_vec(&plan).unwrap(),
        parts.1.clone(),
        parts.2.clone(),
    );
    assert_eq!(
        executor.import(&site_admission(&lab, &with_dump)).err(),
        Some(ExecutorError::InvalidRequest)
    );
    assert_eq!(executor.provision_status(&id("site_op_1")).unwrap(), None);
}

#[test]
fn import_scrub_requires_enrollment_peer_signature_and_a_recorded_import() {
    let lab = Lab::new("scrub-admit");
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    let parts = scrub_request(&lab, "key", "scrub_nonce_1");
    enroll_provisioning(&lab);
    assert_eq!(
        executor.scrub(&site_admission(&lab, &parts)).err(),
        Some(ExecutorError::Unavailable),
        "no migration enrollment"
    );
    enroll_import(&lab);
    let mut other_peer = site_admission(&lab, &parts);
    other_peer.peer_uid = 4243;
    assert_eq!(
        executor.scrub(&other_peer).err(),
        Some(ExecutorError::PeerDenied)
    );
    let wrong_key = scrub_request(&lab, "other", "scrub_nonce_1");
    assert_eq!(
        executor.scrub(&site_admission(&lab, &wrong_key)).err(),
        Some(ExecutorError::SignatureDenied)
    );
    let journal = lab.anchor.journal_dir.join("fixture-journal.sqlite");
    let before = (fs::read(&journal).unwrap(), mark_text(&lab));
    assert!(
        executor.scrub(&site_admission(&lab, &parts)).is_err(),
        "the journal holds no import op_import"
    );
    assert_eq!(executor.scrub_status(&id("site_op_1")).unwrap(), None);
    assert_eq!((fs::read(&journal).unwrap(), mark_text(&lab)), before);
}
