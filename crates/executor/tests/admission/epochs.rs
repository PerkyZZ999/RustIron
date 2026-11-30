//! Re-enrolled epochs (W380, B06) and standing capture.

use super::*;

/// F1 for the fixture verb: a policy re-enrolled to another epoch while the
/// executor keeps the epoch_1 journal open is `JOURNAL_IDENTITY_MISMATCH`
/// before intent, not the journal's `REPLAY_DENIED`. The journal and the
/// mark stay byte-identical. Control: the epoch_1 request is admitted.
#[test]
fn w380_the_fixture_verb_under_a_re_enrolled_epoch_is_an_identity_mismatch() {
    let mut lab = Lab::new("w380-fixture-epoch");
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    let before = w380_state(&lab);
    w380_epoch(&mut lab, "epoch_2", w380_fixture_digest);
    lab.write_policy(json!({}));
    assert_eq!(
        executor.submit(&lab.request()).err(),
        Some(ExecutorError::IdentityMismatch)
    );
    assert_eq!(executor.status(&id("operation_1")).unwrap(), None);
    assert_eq!(w380_state(&lab), before);
    w380_epoch(&mut lab, "epoch_1", w380_fixture_digest);
    lab.write_policy(json!({}));
    assert!(matches!(
        executor.submit(&lab.request()),
        Ok(Admitted::New(_))
    ));
}

/// F1 for `site_provision`: the same refusal before intent, with no
/// provision row and no step.
#[test]
fn w380_a_provision_under_a_re_enrolled_epoch_is_an_identity_mismatch() {
    let mut lab = Lab::new("w380-site-epoch");
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    let before = w380_state(&lab);
    lab.grant_value["host_epoch"] = json!("epoch_2");
    enroll_provisioning(&lab);
    let parts = site_request(&lab, "key", "site_nonce_w380");
    assert_eq!(
        executor.provision(&site_admission(&lab, &parts)).err(),
        Some(ExecutorError::IdentityMismatch)
    );
    assert_eq!(executor.provision_status(&id("site_op_1")).unwrap(), None);
    assert_eq!(w380_state(&lab), before);
    // Control: the epoch_1 request passes the identity check and is
    // admitted. An unprivileged test then fails at the first step.
    lab.grant_value["host_epoch"] = json!("epoch_1");
    enroll_provisioning(&lab);
    let parts = site_request(&lab, "key", "site_nonce_w380");
    let _ = executor.provision(&site_admission(&lab, &parts));
    assert!(
        executor
            .provision_status(&id("site_op_1"))
            .unwrap()
            .is_some()
    );
}

/// F1 for the lab `backup_capture` and `restore_probe`: the same refusal
/// before intent, before the site, destination and credential checks.
/// Control: the epoch_1 request reaches the site check (W187).
#[test]
fn w380_lab_capture_and_probe_under_a_re_enrolled_epoch_are_an_identity_mismatch() {
    if cfg!(rustiron_profile = "product") {
        return; // The product profile refuses the lab backup verbs first.
    }
    let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../contracts/tests/fixtures");
    let verbs: [(&str, W380Digest); 2] = [
        ("capture", w380_capture_digest),
        ("probe", w380_probe_digest),
    ];
    let enroll = |lab: &Lab| {
        lab.write_policy(
            json!({"provisioning": {"wordpress_713_sha256": "d".repeat(64),
            "uid_min": 3001, "uid_max": 3099, "category_min": 201, "category_max": 299},
            "backup": {"destination_id": "lab_pc_store",
            "repository_base": "s3:http://127.0.0.1:9000/synthetic/sites",
            "store_address": "127.0.0.1", "retention_days": 30}}),
        );
    };
    for (verb, digest) in verbs {
        let mut lab = Lab::new(&format!("w380-{verb}-epoch"));
        lab.plan = fs::read(fixtures.join(format!("{verb}-plan.json"))).unwrap();
        lab.grant_value =
            serde_json::from_slice(&fs::read(fixtures.join(format!("{verb}-grant.json"))).unwrap())
                .unwrap();
        enroll(&lab);
        let mut executor = Executor::initialize(anchor(&lab)).unwrap();
        let before = w380_state(&lab);
        let submit = |executor: &mut Executor, lab: &Lab| match verb {
            "capture" => executor.backup_capture(&lab.request()).map(drop),
            _ => executor.restore_probe(&lab.request()).map(drop),
        };
        w380_epoch(&mut lab, "epoch_2", digest);
        enroll(&lab);
        assert_eq!(
            submit(&mut executor, &lab),
            Err(ExecutorError::IdentityMismatch),
            "{verb}"
        );
        assert_eq!(executor.capture_status(&id("operation_1")).unwrap(), None);
        assert_eq!(executor.probe_status(&id("operation_1")).unwrap(), None);
        assert_eq!(w380_state(&lab), before, "{verb}");
        assert_eq!(fs::read_dir(&lab.anchor.scratch_dir).unwrap().count(), 0);
        w380_epoch(&mut lab, "epoch_1", digest);
        enroll(&lab);
        assert_eq!(
            submit(&mut executor, &lab),
            Err(ExecutorError::PreconditionChanged),
            "{verb} control"
        );
        assert_eq!(w380_state(&lab), before, "{verb} control");
    }
}

/// W386 (D-035): the standing capture is a product path. A lab build
/// refuses a schema 3 standing plan at the socket and writes nothing.
#[test]
fn w386_a_lab_build_refuses_a_standing_capture_without_writes() {
    let lab = socket_lab("w386-standing");
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    let journal = lab.anchor.journal_dir.join(JOURNAL_FILE);
    let before = (fs::read(&journal).unwrap(), mark_text(&lab));
    let vectors: Vec<Value> = serde_json::from_str(include_str!(
        "../../../contracts/tests/fixtures/standing-capture-vectors.json"
    ))
    .unwrap();
    let vector = &vectors[1];
    let run = &vector["runs"][0];
    let frame = rustiron_contracts::execution::encode_submission(
        &id(run["operation_id"].as_str().unwrap()),
        &id(run["idempotency_key"].as_str().unwrap()),
        vector["plan_canonical"].as_str().unwrap().as_bytes(),
        vector["grant_canonical"].as_str().unwrap().as_bytes(),
        "-----BEGIN SSH SIGNATURE-----\n-----END SSH SIGNATURE-----\n",
    )
    .unwrap();
    let reply = socket_round_trip(&lab, &mut executor, &frame);
    assert_eq!(reply.state, None);
    assert!(reply.error.is_some());
    assert_ne!(
        reply.error.as_deref(),
        Some(ExecutorError::WindowClosed.code())
    );
    assert_eq!((fs::read(&journal).unwrap(), mark_text(&lab)), before);
}
