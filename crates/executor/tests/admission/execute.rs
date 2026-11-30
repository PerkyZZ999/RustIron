//! The fixture switch: execute, reconcile, and drift.

use super::*;

#[test]
fn execute_switches_atomically_and_records_observed_success() {
    let lab = Lab::new("switch");
    let (mut executor, operation) = executed(&lab);
    assert_eq!(operation.state, RecordedState::Succeeded);
    assert_eq!(current_target(&lab), "generations/gen_new");
    let names: Vec<_> = fs::read_dir(lab.anchor.registry_dir.join("fixture_1"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names.len(), 2, "{names:?}");
    assert_eq!(
        executor.execute(&id("operation_1"), lab.request().now),
        Err(ExecutorError::NotAdmitted)
    );
    assert_eq!(current_target(&lab), "generations/gen_new");
}

#[test]
fn restarted_executor_never_executes_and_reconcile_only_observes() {
    let lab = Lab::new("restart");
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    executor.submit(&lab.request()).unwrap();
    drop(executor);
    let mut executor = Executor::open(anchor(&lab)).unwrap();
    assert_eq!(
        executor.execute(&id("operation_1"), lab.request().now),
        Err(ExecutorError::NotAdmitted)
    );
    assert_eq!(current_target(&lab), "generations/gen_old");
    let operation = executor.reconcile(&id("operation_1")).unwrap();
    assert_eq!(operation.state, RecordedState::Untouched);
    assert_eq!(current_target(&lab), "generations/gen_old");
}

#[test]
fn reconcile_after_crash_mid_effect_records_reality() {
    let lab = Lab::new("crash");
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    executor.submit(&lab.request()).unwrap();
    drop(executor);
    // Simulates a crash after the rename: the effect happened, no outcome recorded.
    fs::remove_file(lab.current()).unwrap();
    symlink("generations/gen_new", lab.current()).unwrap();
    let mut executor = Executor::open(anchor(&lab)).unwrap();
    let operation = executor.reconcile(&id("operation_1")).unwrap();
    assert_eq!(operation.state, RecordedState::Succeeded);
}

#[test]
fn drift_after_admission_blocks_without_effect() {
    let lab = Lab::new("drift");
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    executor.submit(&lab.request()).unwrap();
    let old = lab
        .anchor
        .registry_dir
        .join("fixture_1/generations/gen_old/content");
    fs::write(&old, b"drifted\n").unwrap();
    assert_eq!(
        executor.execute(&id("operation_1"), lab.request().now),
        Err(ExecutorError::PreconditionChanged)
    );
    assert_eq!(current_target(&lab), "generations/gen_old");
    let stored = executor.status(&id("operation_1")).unwrap().unwrap();
    assert_eq!(stored.state, RecordedState::NeedsAttention);
}

#[test]
fn target_content_mismatch_refuses_switch_and_records_untouched() {
    let lab = Lab::new("target");
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    executor.submit(&lab.request()).unwrap();
    let new = lab
        .anchor
        .registry_dir
        .join("fixture_1/generations/gen_new/content");
    fs::write(&new, b"tampered\n").unwrap();
    assert_eq!(
        executor.execute(&id("operation_1"), lab.request().now),
        Err(ExecutorError::PreconditionChanged)
    );
    assert_eq!(current_target(&lab), "generations/gen_old");
    let stored = executor.status(&id("operation_1")).unwrap().unwrap();
    assert_eq!(stored.state, RecordedState::Untouched);
}

#[test]
fn expired_or_unknown_time_at_effect_records_without_switching() {
    for now in [None, Some(1900)] {
        let lab = Lab::new(&format!("late-{}", now.is_some()));
        let mut executor = Executor::initialize(anchor(&lab)).unwrap();
        executor.submit(&lab.request()).unwrap();
        let now = now.map(|value| Timestamp::try_from(value).unwrap());
        assert_eq!(
            executor.execute(&id("operation_1"), now),
            Err(ExecutorError::TimeDenied)
        );
        assert_eq!(current_target(&lab), "generations/gen_old");
        let stored = executor.status(&id("operation_1")).unwrap().unwrap();
        assert_eq!(stored.state, RecordedState::Untouched);
    }
}

#[test]
fn repointed_predecessor_with_same_content_blocks_switch() {
    let lab = Lab::new("repoint");
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    executor.submit(&lab.request()).unwrap();
    let alternate = lab
        .anchor
        .registry_dir
        .join("fixture_1/generations/gen_alt");
    fs::create_dir(&alternate).unwrap();
    fs::write(alternate.join("content"), OLD_CONTENT).unwrap();
    fs::remove_file(lab.current()).unwrap();
    symlink("generations/gen_alt", lab.current()).unwrap();
    assert_eq!(
        executor.execute(&id("operation_1"), lab.request().now),
        Err(ExecutorError::PreconditionChanged)
    );
    assert_eq!(current_target(&lab), "generations/gen_alt");
}
