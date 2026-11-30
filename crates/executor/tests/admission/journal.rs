//! Nonce, intent, and journal refusals.

use super::*;

#[test]
fn unresolved_intent_blocks_a_fresh_grant() {
    let mut lab = Lab::new("busy");
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    executor.submit(&lab.request()).unwrap();
    lab.grant_value["grant_id"] = json!("grant_second");
    lab.grant_value["nonce"] = json!("nonce_second");
    lab.resign("key");
    let mut fresh = lab.request();
    fresh.operation_id = id("operation_2");
    fresh.idempotency_key = id("retry_2");
    assert_eq!(executor.submit(&fresh), Err(ExecutorError::Busy));
}

#[test]
fn denied_admission_records_nothing() {
    let mut lab = Lab::new("nothing");
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    lab.resign("other");
    assert_eq!(
        executor.submit(&lab.request()),
        Err(ExecutorError::SignatureDenied)
    );
    assert_eq!(executor.status(&id("operation_1")).unwrap(), None);
    lab.resign("key");
    assert!(matches!(
        executor.submit(&lab.request()).unwrap(),
        Admitted::New(_)
    ));
}

#[test]
fn clock_rollback_after_intent_is_refused() {
    let mut lab = Lab::new("clock");
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    let mut later = lab.request();
    later.now = Some(Timestamp::try_from(1500).unwrap());
    executor.submit(&later).unwrap();
    lab.grant_value["grant_id"] = json!("grant_second");
    lab.grant_value["nonce"] = json!("nonce_second");
    lab.resign("key");
    let mut earlier = lab.request();
    earlier.operation_id = id("operation_2");
    earlier.idempotency_key = id("retry_2");
    assert_eq!(executor.submit(&earlier), Err(ExecutorError::ClockRollback));
}

#[test]
fn journal_lifecycle_refusals() {
    let lab = Lab::new("lifecycle");
    assert_eq!(
        Executor::open(anchor(&lab)).err(),
        Some(ExecutorError::Unavailable)
    );
    drop(Executor::initialize(anchor(&lab)).unwrap());
    assert_eq!(
        Executor::initialize(anchor(&lab)).err(),
        Some(ExecutorError::StateExists)
    );
    lab.write_policy(json!({"host_epoch": "epoch_2"}));
    assert_eq!(
        Executor::open(anchor(&lab)).err(),
        Some(ExecutorError::IdentityMismatch)
    );
    lab.write_policy(json!({}));
    let mut other_owner = anchor(&lab);
    other_owner.owner_uid += 1;
    assert_eq!(
        Executor::open(other_owner).err(),
        Some(ExecutorError::AccessDenied)
    );
    let held = Executor::open(anchor(&lab)).unwrap();
    assert_eq!(
        Executor::open(anchor(&lab)).err(),
        Some(ExecutorError::AccessDenied)
    );
    drop(held);
    fs::set_permissions(&lab.anchor.journal_dir, fs::Permissions::from_mode(0o750)).unwrap();
    assert_eq!(
        Executor::open(anchor(&lab)).err(),
        Some(ExecutorError::AccessDenied)
    );
}

#[test]
fn journal_directory_ancestry_is_checked_by_the_executor() {
    let lab = Lab::new("journal-ancestry");
    let exposed = lab.root.join("exposed");
    private_dir(&exposed.join("journal"));
    fs::set_permissions(&exposed, fs::Permissions::from_mode(0o777)).unwrap();
    let mut misplaced = anchor(&lab);
    misplaced.journal_dir = exposed.join("journal");
    assert_eq!(
        Executor::initialize(misplaced).err(),
        Some(ExecutorError::AccessDenied)
    );
}

/// Run as root on the lab VM: `cargo test -p rustiron-executor -- --ignored`.
#[test]
#[ignore = "requires root; run on the lab VM"]
fn root_executor_records_while_ordinary_journal_refuses_root() {
    assert!(rustix::process::getuid().is_root(), "must run as root");
    let lab = Lab::new("root");
    assert_eq!(lab.anchor.owner_uid, 0);
    let ordinary = lab.root.join("ordinary");
    private_dir(&ordinary);
    assert_eq!(
        rustiron_journal::FixtureJournal::initialize(&ordinary, id("host_lab"), id("epoch_1"))
            .err(),
        Some(rustiron_journal::JournalError::AccessDenied)
    );
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    assert!(matches!(
        executor.submit(&lab.request()).unwrap(),
        Admitted::New(_)
    ));
    let operation = executor
        .execute(&id("operation_1"), lab.request().now)
        .unwrap();
    assert_eq!(operation.state, RecordedState::Succeeded);
    drop(executor);
    assert_eq!(
        rustiron_journal::FixtureJournal::open(
            &lab.anchor.journal_dir,
            id("host_lab"),
            id("epoch_1")
        )
        .err(),
        Some(rustiron_journal::JournalError::AccessDenied)
    );
    let mut non_root = anchor(&lab);
    non_root.owner_uid = 2003;
    assert_eq!(
        Executor::open(non_root).err(),
        Some(ExecutorError::AccessDenied)
    );
}
