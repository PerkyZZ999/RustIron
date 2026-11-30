//! Connection limits and concurrent submissions (W184).

use super::*;

#[test]
fn idle_connections_ahead_do_not_delay_a_request() {
    let (lab, executor) = status_lab("idle-ahead");
    let path = spawn_server(
        &lab,
        executor,
        serve::Limits {
            total: 32,
            per_peer: 4,
        },
    );
    let _idle = idle(&path, 3);
    let started = std::time::Instant::now();
    let reply = ask(&path, STATUS_Q);
    let took = started.elapsed();
    assert_eq!(reply["data"]["value"]["state"], "intent", "{reply}");
    assert!(took < std::time::Duration::from_secs(1), "took {took:?}");
}

#[test]
fn per_peer_read_limit_refuses_at_once_and_frees_on_close() {
    let (lab, executor) = status_lab("per-peer");
    let path = spawn_server(
        &lab,
        executor,
        serve::Limits {
            total: 32,
            per_peer: 2,
        },
    );
    let held = idle(&path, 2);
    let started = std::time::Instant::now();
    let refused = ask(&path, STATUS_Q);
    assert_eq!(
        refused["error"], "EXECUTOR_DEPENDENCY_UNAVAILABLE",
        "{refused}"
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
    drop(held);
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert_eq!(ask(&path, STATUS_Q)["data"]["value"]["state"], "intent");
}

#[test]
fn global_read_limit_refuses_at_once_and_frees_on_close() {
    let (lab, executor) = status_lab("global");
    let path = spawn_server(
        &lab,
        executor,
        serve::Limits {
            total: 2,
            per_peer: 8,
        },
    );
    let held = idle(&path, 2);
    let started = std::time::Instant::now();
    let refused = ask(&path, STATUS_Q);
    assert_eq!(
        refused["error"], "EXECUTOR_DEPENDENCY_UNAVAILABLE",
        "{refused}"
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
    drop(held);
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert_eq!(ask(&path, STATUS_Q)["data"]["value"]["state"], "intent");
}

#[test]
fn concurrent_identical_submissions_execute_once() {
    let lab = socket_lab("one-writer");
    let uid = rustix::process::getuid().as_raw();
    lab.write_policy(json!({"requester_uid": uid}));
    let executor = Executor::initialize(anchor(&lab)).unwrap();
    let mut lab = lab;
    use_current_window(&mut lab);
    let submission = frame(&lab);
    let path = spawn_server(
        &lab,
        executor,
        serve::Limits {
            total: 32,
            per_peer: 16,
        },
    );
    let replies: Vec<Value> = (0..8)
        .map(|_| {
            let (path, submission) = (path.clone(), submission.clone());
            std::thread::spawn(move || ask(&path, &submission))
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|client| client.join().unwrap())
        .collect();
    let fresh = replies.iter().filter(|r| r["replay"] == false).count();
    assert_eq!(fresh, 1, "{replies:?}");
    for reply in &replies {
        assert_eq!(reply["state"], "succeeded", "{reply}");
    }
    assert_eq!(current_target(&lab), "generations/gen_new");
}

/// W187: a correctly signed capture for a site this journal never provisioned
/// (or did not provision successfully) is refused as a changed precondition
/// before credentials or any effect are looked at, exactly like a restore
/// probe; nothing is journaled, and it is not reported as a retryable outage.
#[test]
fn capture_of_a_site_without_a_succeeded_provision_is_refused_before_intent() {
    let mut lab = Lab::new("capture-unprovisioned");
    let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../contracts/tests/fixtures");
    lab.plan = fs::read(fixtures.join("capture-plan.json")).unwrap();
    lab.grant_value =
        serde_json::from_slice(&fs::read(fixtures.join("capture-grant.json")).unwrap()).unwrap();
    lab.write_policy(
        json!({"provisioning": {"wordpress_713_sha256": "d".repeat(64),
        "uid_min": 3001, "uid_max": 3099, "category_min": 201, "category_max": 299},
        "backup": {"destination_id": "lab_pc_store",
        "repository_base": "s3:http://127.0.0.1:9000/synthetic/sites",
        "store_address": "127.0.0.1", "retention_days": 30}}),
    );
    lab.grant = serde_json::to_vec(&lab.grant_value).unwrap();
    lab.signature = sign(
        &lab.root.join("keys/key"),
        &lab.root.join("message"),
        rustiron_contracts::CanonicalObject::decode(&lab.grant)
            .unwrap()
            .as_bytes(),
        "rustiron-plan-v1",
    );
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    assert_eq!(
        executor.backup_capture(&lab.request()).map(|_| ()),
        Err(ExecutorError::PreconditionChanged)
    );
    assert_eq!(executor.capture_status(&id("operation_1")).unwrap(), None);
    assert_eq!(fs::read_dir(&lab.anchor.scratch_dir).unwrap().count(), 0);
    // W366: the lab build has no unclaimed settlement; its reconcile
    // already records a found tag. The product build names no capture.
    assert_eq!(
        executor.settle_capture_unclaimed(&id("operation_1")).err(),
        Some(if cfg!(rustiron_profile = "product") {
            ExecutorError::NotAdmitted
        } else {
            ExecutorError::InvalidRequest
        })
    );
}
