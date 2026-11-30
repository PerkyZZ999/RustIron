//! The submission and status socket.

use super::*;

#[test]
fn socket_submission_from_enrolled_peer_executes_and_replays_as_status() {
    let lab = socket_lab("socket");
    let uid = rustix::process::getuid().as_raw();
    lab.write_policy(json!({"requester_uid": uid}));
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    let mut lab = lab;
    use_current_window(&mut lab);
    let first = socket_round_trip(&lab, &mut executor, &frame(&lab));
    assert_eq!(first.error, None, "{first:?}");
    assert_eq!(first.state, Some(OutcomeState::Succeeded));
    assert!(!first.replay);
    assert_eq!(current_target(&lab), "generations/gen_new");
    let again = socket_round_trip(&lab, &mut executor, &frame(&lab));
    assert_eq!(again.state, Some(OutcomeState::Succeeded), "{again:?}");
    assert!(again.replay);
}

#[test]
fn socket_peer_not_enrolled_is_denied_and_records_nothing() {
    let lab = socket_lab("socket-peer");
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    let reply = socket_round_trip(&lab, &mut executor, &frame(&lab));
    assert_eq!(reply.error.as_deref(), Some("PEER_DENIED"));
    assert_eq!(reply.state, None);
    assert_eq!(executor.status(&id("operation_1")).unwrap(), None);
}

#[test]
fn socket_malformed_submission_is_invalid() {
    let lab = socket_lab("socket-bad");
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    let reply = socket_round_trip(&lab, &mut executor, br#"{"schema_version":1}"#);
    assert_eq!(reply.error.as_deref(), Some("INVALID_REQUEST"));
    assert_eq!(reply.operation_id, None);
}

#[test]
fn socket_status_returns_recorded_intent_without_executing() {
    let lab = socket_lab("status-intent");
    let uid = rustix::process::getuid().as_raw();
    lab.write_policy(json!({"requester_uid": uid}));
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    let mut request = lab.request();
    request.peer_uid = uid;
    executor.submit(&request).unwrap();
    let journal_path = lab.anchor.journal_dir.join("fixture-journal.sqlite");
    let mark_path = lab.anchor.mark_dir.join("admission-mark");
    let journal_before = fs::read(&journal_path).unwrap();
    let mark_before = fs::read(&mark_path).unwrap();
    let query = br#"{"schema_version":1,"request_id":"q1","method":"operation_status","params":{"operation_id":"operation_1"}}"#;
    let response = socket_status_round_trip(&lab, &mut executor, query);
    assert_eq!(response["request_id"], "q1");
    assert_eq!(response["data"]["value"]["operation_id"], "operation_1");
    assert_eq!(response["data"]["value"]["state"], "intent");
    let query = rustiron_contracts::execution::StatusQuery {
        request_id: id("q1"),
        operation_id: id("operation_1"),
    };
    let decoded = rustiron_contracts::execution::decode_status_response(
        &serde_json::to_vec(&response).unwrap(),
        &query,
    )
    .unwrap();
    assert_eq!(decoded.result.unwrap().state, OutcomeState::Intent);
    assert_eq!(current_target(&lab), "generations/gen_old");
    assert_eq!(
        executor.status(&id("operation_1")).unwrap().unwrap().state,
        RecordedState::Intent
    );
    assert_eq!(fs::read(journal_path).unwrap(), journal_before);
    assert_eq!(fs::read(mark_path).unwrap(), mark_before);
}

#[test]
fn socket_status_refuses_unenrolled_peer_without_disclosing_history() {
    let lab = socket_lab("status-peer");
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    let query = br#"{"schema_version":1,"request_id":"q1","method":"operation_status","params":{"operation_id":"operation_1"}}"#;
    let response = socket_status_round_trip(&lab, &mut executor, query);
    assert_eq!(response["status"], "error");
    assert_eq!(response["error"]["code"], "UNAUTHORIZED_PEER");
    assert!(response["data"].is_null());
}

#[test]
fn socket_status_reports_absent_operation_as_not_found() {
    let lab = socket_lab("status-missing");
    lab.write_policy(json!({"requester_uid": rustix::process::getuid().as_raw()}));
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    let query = br#"{"schema_version":1,"request_id":"q1","method":"operation_status","params":{"operation_id":"missing"}}"#;
    let response = socket_status_round_trip(&lab, &mut executor, query);
    assert_eq!(response["error"]["code"], "NOT_FOUND");
    assert_eq!(
        response["error"]["message"],
        "Operation not found in the journal."
    );
    assert!(response["data"].is_null());
}

#[test]
fn socket_status_rejects_unsupported_version_with_correlated_error() {
    let lab = socket_lab("status-version");
    lab.write_policy(json!({"requester_uid": rustix::process::getuid().as_raw()}));
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    let query = br#"{"schema_version":2,"request_id":"q1","method":"operation_status","params":{"operation_id":"missing"}}"#;
    let response = socket_status_round_trip(&lab, &mut executor, query);
    assert_eq!(response["request_id"], "q1");
    assert_eq!(response["error"]["code"], "UNSUPPORTED_VERSION");
    let expected = rustiron_contracts::execution::StatusQuery {
        request_id: id("q1"),
        operation_id: id("missing"),
    };
    let decoded = rustiron_contracts::execution::decode_status_response(
        &serde_json::to_vec(&response).unwrap(),
        &expected,
    )
    .unwrap();
    assert_eq!(
        decoded.result.unwrap_err().code(),
        ErrorCode::UnsupportedVersion
    );
}

#[test]
fn socket_status_rechecks_current_enrollment_and_host_epoch() {
    let lab = socket_lab("status-policy");
    let uid = rustix::process::getuid().as_raw();
    lab.write_policy(json!({"requester_uid": uid}));
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    let query = br#"{"schema_version":1,"request_id":"q1","method":"operation_status","params":{"operation_id":"missing"}}"#;
    lab.write_policy(json!({"requester_uid": 4242}));
    let refused = socket_status_round_trip(&lab, &mut executor, query);
    assert_eq!(refused["error"]["code"], "UNAUTHORIZED_PEER");
    lab.write_policy(json!({"requester_uid": uid, "host_epoch": "other_epoch"}));
    let stale = socket_status_round_trip(&lab, &mut executor, query);
    assert_eq!(stale["error"]["code"], "DEPENDENCY_UNAVAILABLE");
}

#[test]
fn socket_status_refuses_a_missing_admission_mark() {
    let lab = socket_lab("status-mark");
    lab.write_policy(json!({"requester_uid": rustix::process::getuid().as_raw()}));
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    fs::remove_file(lab.anchor.mark_dir.join("admission-mark")).unwrap();
    let query = br#"{"schema_version":1,"request_id":"q1","method":"operation_status","params":{"operation_id":"missing"}}"#;
    let response = socket_status_round_trip(&lab, &mut executor, query);
    assert_eq!(response["error"]["code"], "DEPENDENCY_UNAVAILABLE");
    assert!(response["data"].is_null());
}

#[test]
fn malformed_status_query_never_reads_or_mutates_history() {
    let lab = socket_lab("status-malformed");
    lab.write_policy(json!({"requester_uid": rustix::process::getuid().as_raw()}));
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    let query = br#"{"schema_version":1,"request_id":"q1","method":"operation_status","params":{"operation_id":"one","operation_id":"two"}}"#;
    let reply = socket_round_trip(&lab, &mut executor, query);
    assert_eq!(reply.error.as_deref(), Some("INVALID_REQUEST"));
    assert_eq!(executor.status(&id("one")).unwrap(), None);
}

#[test]
fn socket_status_reports_a_quarantined_provision() {
    if rustix::process::getuid().is_root() {
        return;
    }
    let lab = socket_lab("status-provision");
    enroll_provisioning(&lab);
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    let parts = site_request(&lab, "key", "status_provision_nonce");
    assert_eq!(
        executor.provision(&site_admission(&lab, &parts)).err(),
        Some(ExecutorError::StepFailed)
    );
    lab.write_policy(json!({"requester_uid": rustix::process::getuid().as_raw()}));
    let query = br#"{"schema_version":1,"request_id":"q1","method":"operation_status","params":{"operation_id":"site_op_1"}}"#;
    let response = socket_status_round_trip(&lab, &mut executor, query);
    assert_eq!(response["data"]["value"]["state"], "quarantined");
}

#[test]
fn socket_bind_refuses_existing_entries_and_writable_directories() {
    let lab = socket_lab("socket-bind");
    let path = lab.root.join("run/executor.sock");
    fs::write(&path, b"").unwrap();
    assert!(serve::bind(&path, lab.anchor.owner_uid).is_err());
    fs::remove_file(&path).unwrap();
    fs::set_permissions(lab.root.join("run"), fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(
        serve::bind(&path, lab.anchor.owner_uid).err(),
        Some(ExecutorError::AccessDenied)
    );
}

#[test]
fn retry_key_reuse_with_other_bindings_is_replay_denied() {
    let lab = Lab::new("retry-key");
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    executor.submit(&lab.request()).unwrap();
    let mut changed = lab.request();
    changed.operation_id = id("operation_other");
    assert_eq!(executor.submit(&changed), Err(ExecutorError::ReplayDenied));
}

#[test]
fn submit_rechecks_live_registry_before_recording() {
    let lab = Lab::new("submit-live");
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    fs::remove_file(lab.current()).unwrap();
    symlink("generations/gen_new", lab.current()).unwrap();
    assert_eq!(
        executor.submit(&lab.request()),
        Err(ExecutorError::PreconditionChanged)
    );
    assert_eq!(executor.status(&id("operation_1")).unwrap(), None);
}

/// Run as root on the lab VM with RUSTIRON_SUBMIT_BIN and
/// RUSTIRON_REQUESTER_USER/UID/GID naming an unprivileged requester account.
#[test]
#[ignore = "requires root and a second account; run on the lab VM"]
fn root_executor_serves_distinct_uid_requester_over_socket() {
    assert!(rustix::process::getuid().is_root(), "must run as root");
    let binary = PathBuf::from(std::env::var("RUSTIRON_SUBMIT_BIN").unwrap());
    let user = std::env::var("RUSTIRON_REQUESTER_USER").unwrap();
    let uid: u32 = std::env::var("RUSTIRON_REQUESTER_UID")
        .unwrap()
        .parse()
        .unwrap();
    let mut lab = socket_lab("distinct");
    fs::set_permissions(&lab.root, fs::Permissions::from_mode(0o711)).unwrap();
    lab.write_policy(json!({"requester_uid": uid}));
    use_current_window(&mut lab);
    let run = lab.root.join("run");
    for (name, bytes) in [
        ("plan.json", &lab.plan),
        ("grant.json", &lab.grant),
        ("grant.sig", &lab.signature),
    ] {
        fs::write(run.join(name), bytes).unwrap();
        fs::set_permissions(run.join(name), fs::Permissions::from_mode(0o644)).unwrap();
    }
    fs::copy(&binary, run.join("rustiron-submit")).unwrap();
    fs::set_permissions(
        run.join("rustiron-submit"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    let socket = run.join("executor.sock");
    let listener = serve::bind(&socket, 0).unwrap();
    let gid: u32 = std::env::var("RUSTIRON_REQUESTER_GID")
        .unwrap()
        .parse()
        .unwrap();
    std::os::unix::fs::chown(&socket, None, Some(gid)).unwrap();
    // `nobody` is outside the socket group, so it cannot connect at all.
    let submit_as = |account: &str, operation: &str| {
        Command::new("/usr/sbin/runuser")
            .args(["-u", account, "--"])
            .arg(run.join("rustiron-submit"))
            .arg("--socket")
            .arg(&socket)
            .arg("--plan")
            .arg(run.join("plan.json"))
            .arg("--grant")
            .arg(run.join("grant.json"))
            .arg("--signature")
            .arg(run.join("grant.sig"))
            .args(["--operation-id", operation, "--idempotency-key", operation])
            .env_clear()
            .output()
            .unwrap()
    };
    // `nobody` is outside the socket group, so it cannot connect at all.
    let refused = submit_as("nobody", "operation_nobody");
    assert_eq!(refused.status.code(), Some(7), "{refused:?}");
    assert!(refused.stdout.is_empty());
    let output = std::thread::scope(|scope| {
        let client = scope.spawn(|| submit_as(&user, "operation_1"));
        let (stream, _) = listener.accept().unwrap();
        assert!(serve::handle(&mut executor, stream));
        client.join().unwrap()
    });
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "{stdout}");
    assert!(stdout.contains("succeeded"), "{stdout}");
    assert_eq!(current_target(&lab), "generations/gen_new");
    fs::remove_file(&socket).unwrap();
}
