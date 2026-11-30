//! Power loss at any point (W214, B10) and observation.

use super::*;

/// Child half: submit, execute and compensate one operation against the lab
/// at `$RI_W214_CUT_ROOT`, reading the signed request the parent wrote.
#[test]
#[ignore = "child process of power_loss_at_any_point_never_replays_or_misreports"]
fn w214_power_loss_child() {
    let Ok(root) = std::env::var(CUT_ROOT) else {
        return;
    };
    let root = PathBuf::from(root);
    let read = |name: &str| fs::read(root.join(name)).unwrap();
    let (plan, grant, signature) = (read("req.plan"), read("req.grant"), read("req.sig"));
    let request = AdmissionRequest {
        peer_uid: 4242,
        plan: &plan,
        grant: &grant,
        signature: &signature,
        operation_id: id("operation_1"),
        idempotency_key: id("retry_1"),
        now: time(1200),
    };
    let mut executor = Executor::open(anchor_at(&root)).unwrap();
    executor.submit(&request).unwrap();
    executor.execute(&id("operation_1"), time(1200)).unwrap();
    let _ = executor.compensate(&id("operation_1"), time(1950));
    fs::write(root.join("child.done"), b"").unwrap();
}

#[test]
fn power_loss_at_any_point_never_replays_or_misreports() {
    let mut seen = std::collections::BTreeMap::<String, u32>::new();
    let mut full = std::time::Duration::ZERO;
    for cut in 0..=72u32 {
        let lab = Lab::new("w214cut");
        drop(Executor::initialize(anchor(&lab)).unwrap());
        fs::write(lab.root.join("req.plan"), &lab.plan).unwrap();
        fs::write(lab.root.join("req.grant"), &lab.grant).unwrap();
        fs::write(lab.root.join("req.sig"), &lab.signature).unwrap();
        let kill_after = if cut == 0 {
            None
        } else {
            // Startup dominates the child run; spread the cuts over its last 60%.
            Some(full.mul_f64(0.4 + 0.65 * f64::from(cut) / 72.0))
        };
        let started = std::time::Instant::now();
        let done = run_child(&lab.root, kill_after);
        if cut == 0 {
            assert!(done, "uncut child must finish");
            full = started.elapsed();
        }
        // A verifier fork can hold the lease after SIGKILL until exec closes it.
        wait_for_writer_lease(&lab, cut);
        let mut executor = Executor::open(anchor(&lab))
            .unwrap_or_else(|error| panic!("cut {cut}: reopen refused: {error:?}"));
        let link = current_target(&lab);
        let state = match executor.status(&id("operation_1")).unwrap() {
            None => {
                assert_eq!(
                    link, "generations/gen_old",
                    "cut {cut}: no record but link moved"
                );
                "none".to_owned()
            }
            Some(_) => {
                let operation = executor.reconcile(&id("operation_1")).unwrap();
                let want = match operation.state {
                    RecordedState::Succeeded => "generations/gen_new",
                    RecordedState::Untouched | RecordedState::FailedCompensated => {
                        "generations/gen_old"
                    }
                    other => panic!("cut {cut}: unresolved after reconcile: {other:?} link {link}"),
                };
                assert_eq!(link, want, "cut {cut}: {:?}", operation.state);
                // The consumed grant is never admitted as new again.
                assert!(
                    matches!(executor.submit(&lab.request()), Ok(Admitted::Existing(_))),
                    "cut {cut}: replay admitted"
                );
                format!("{:?}", operation.state)
            }
        };
        *seen.entry(state).or_default() += 1;
    }
    eprintln!("w214 cut outcomes: {seen:?} (full run {full:?})");
}

/// W483-F1 (P06): `observe` says whether the installed verifier still has
/// the enrolled digest; after a replacement, signed requests are refused.
#[test]
fn observe_reports_a_changed_signature_verifier() {
    let lab = Lab::new("verifier-fact");
    let (executor, _) = executed(&lab);
    drop(executor);
    let observation = Executor::observe(&lab.anchor).unwrap();
    assert_eq!(
        observation["host"]["signature_verifier"],
        json!({"matches_enrollment": true})
    );
    lab.write_policy(json!({"verifier_sha256": "0".repeat(64)}));
    let observation = Executor::observe(&lab.anchor).unwrap();
    assert_eq!(
        observation["host"]["signature_verifier"],
        json!({"matches_enrollment": false})
    );
}

/// W396 (D-045): `observe` shows the exact canonical plan and grant bytes of
/// each admission as the journal stored them, with the verified signer facts.
/// The plan bytes hash to the recorded plan digest with the domain framing,
/// and the grant bytes hash to the recorded grant digest. The detached
/// signature and the key material never appear.
#[test]
fn observe_shows_the_exact_signed_bytes_of_an_admission() {
    let lab = Lab::new("signed-bytes");
    let (executor, _) = executed(&lab);
    drop(executor);
    let observation = Executor::observe(&lab.anchor).unwrap();
    let admissions = observation["admissions"].as_array().unwrap();
    assert_eq!(admissions.len(), 1);
    let admission = &admissions[0];
    let plan = FixturePlan::decode(&lab.plan).unwrap();
    let grant = FixtureGrant::decode(&lab.grant).unwrap();
    let grant_sha256 = hex(grant.as_bytes());
    assert_eq!(admission["operation_id"], "operation_1");
    assert_eq!(admission["kind"], "operation");
    assert_eq!(admission["plan_digest"], plan.digest().as_str());
    assert_eq!(admission["grant_digest"], grant_sha256.as_str());
    let signed = &admission["signed"];
    assert_eq!(signed["issuer"], "operator_1");
    assert_eq!(
        signed["signer_policy_epoch"],
        lab.grant_value["signer_policy_epoch"]
    );
    assert_eq!(signed["verification"], "sshsig_verified");
    assert_eq!(signed["namespace"], "rustiron-plan-v1");
    assert_eq!(signed["plan"]["sha256"], hex(plan.as_bytes()).as_str());
    assert_eq!(signed["plan"]["bytes"], plan.as_bytes().len());
    assert_eq!(signed["grant"]["sha256"], grant_sha256.as_str());
    assert_eq!(signed["grant"]["bytes"], grant.as_bytes().len());
    let objects = &observation["signed_objects"];
    let text = |sha: &Value| {
        objects[sha.as_str().unwrap()]
            .as_str()
            .unwrap()
            .as_bytes()
            .to_vec()
    };
    assert_eq!(text(&signed["plan"]["sha256"]), plan.as_bytes());
    assert_eq!(text(&signed["grant"]["sha256"]), grant.as_bytes());
    let serialized = observation.to_string();
    assert!(!serialized.contains("SSH SIGNATURE"));
    let public = fs::read_to_string(lab.root.join("keys").join("key.pub")).unwrap();
    let key = public.split_whitespace().nth(1).unwrap();
    assert!(!serialized.contains(key));
}

/// W332: a refused lab-verb submission that names an existing operation
/// gives a peer outside the enrolled requester no stored status (the W329
/// product rule, applied to every verb).
#[test]
fn a_refused_lab_verb_shows_no_stored_status_to_another_peer() {
    let lab = socket_lab("w332-peer");
    let uid = rustix::process::getuid().as_raw();
    lab.write_policy(json!({"requester_uid": uid}));
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    let mut lab = lab;
    use_current_window(&mut lab);
    let stored = socket_round_trip(&lab, &mut executor, &frame(&lab));
    assert_eq!(stored.state, Some(OutcomeState::Succeeded), "{stored:?}");

    lab.write_policy(json!({"requester_uid": uid.wrapping_add(1)}));
    let verbs: [(&str, &str, &str); 5] = [
        ("eject", W332_EJECT_PLAN, W332_EJECT_GRANT),
        ("ols", W332_OLS_PLAN, W332_OLS_GRANT),
        ("capture", W332_CAPTURE_PLAN, W332_CAPTURE_GRANT),
        ("probe", W332_PROBE_PLAN, W332_PROBE_GRANT),
        ("site", SITE_PLAN, SITE_GRANT),
    ];
    for (verb, plan, grant) in verbs {
        let submission = encode_submission(
            &id("operation_1"),
            &id("retry_w332"),
            plan.trim().as_bytes(),
            grant.trim().as_bytes(),
            std::str::from_utf8(&lab.signature).unwrap(),
        )
        .unwrap();
        let reply = socket_round_trip(&lab, &mut executor, &submission);
        assert!(reply.error.is_some(), "{verb}: {reply:?}");
        assert_eq!(reply.state, None, "{verb}: a wrong peer saw stored status");
    }
}

/// W377 (B06): `capture-reconcile --settle-unclaimed` (W366) is a product
/// path. A lab build refuses it for an existing capture ID, an unknown ID
/// and a fixture operation alike, and writes nothing.
#[test]
fn w377_a_lab_build_refuses_unclaimed_settlement_without_writes() {
    let lab = Lab::new("w377-settle");
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    executor.submit(&lab.request()).unwrap();
    let journal = lab.anchor.journal_dir.join(JOURNAL_FILE);
    let before = (fs::read(&journal).unwrap(), mark_text(&lab));
    for operation in ["operation_1", "op_w377_unknown"] {
        assert_eq!(
            executor.settle_capture_unclaimed(&id(operation)).err(),
            Some(ExecutorError::InvalidRequest),
            "{operation}"
        );
    }
    assert_eq!((fs::read(&journal).unwrap(), mark_text(&lab)), before);
}
