//! Compensation and its deadline.

use super::*;

#[test]
fn crash_before_any_write_reconciles_untouched_and_cannot_compensate() {
    let lab = Lab::new("crash-mark");
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    executor.submit(&lab.request()).unwrap();
    executor.inject_fault(Fault::AfterAttemptMark);
    assert_eq!(
        executor.execute(&id("operation_1"), lab.request().now),
        Err(ExecutorError::Unavailable)
    );
    drop(executor);
    let mut executor = Executor::open(anchor(&lab)).unwrap();
    let stored = executor.status(&id("operation_1")).unwrap().unwrap();
    assert_eq!(stored.state, RecordedState::Intent);
    assert!(stored.effect_attempted);
    let operation = executor.reconcile(&id("operation_1")).unwrap();
    assert_eq!(operation.state, RecordedState::Untouched);
    assert_eq!(
        executor.compensate(&id("operation_1"), time(1950)),
        Err(ExecutorError::CompensationDenied)
    );
    assert_eq!(current_target(&lab), "generations/gen_old");
}

#[test]
fn compensation_restores_predecessor_once() {
    let lab = Lab::new("compensate");
    let mut executor = needs_attention_after_attempt(&lab);
    let operation = executor.compensate(&id("operation_1"), time(1950)).unwrap();
    assert_eq!(operation.state, RecordedState::FailedCompensated);
    assert!(operation.compensation_attempted);
    assert_eq!(current_target(&lab), "generations/gen_old");
    assert_eq!(
        executor.compensate(&id("operation_1"), time(1960)),
        Err(ExecutorError::CompensationDenied)
    );
}

#[test]
fn compensation_respects_signed_deadline_and_needs_known_time() {
    let lab = Lab::new("compensate-late");
    let mut executor = needs_attention_after_attempt(&lab);
    assert_eq!(
        executor.compensate(&id("operation_1"), None),
        Err(ExecutorError::TimeDenied)
    );
    assert_eq!(
        executor.compensate(&id("operation_1"), time(2200)),
        Err(ExecutorError::TimeDenied)
    );
    assert_eq!(
        executor.compensate(&id("operation_1"), time(1100)),
        Err(ExecutorError::ClockRollback)
    );
    assert_eq!(current_target(&lab), "generations/gen_missing");
}

#[test]
fn crash_after_the_compensation_switch_is_not_recorded_as_success() {
    let lab = Lab::new("compensate-switched");
    let mut executor = needs_attention_after_attempt(&lab);
    executor.inject_fault(Fault::AfterCompensationSwitch);
    assert_eq!(
        executor.compensate(&id("operation_1"), time(1950)),
        Err(ExecutorError::Unavailable)
    );
    assert_eq!(current_target(&lab), "generations/gen_old");
    drop(executor);
    let mut executor = Executor::open(anchor(&lab)).unwrap();
    assert_eq!(
        executor.status(&id("operation_1")).unwrap().unwrap().state,
        RecordedState::Compensating
    );
    let operation = executor.reconcile(&id("operation_1")).unwrap();
    assert_eq!(operation.state, RecordedState::FailedCompensated);
    assert_ne!(operation.state, RecordedState::Succeeded);
    assert_eq!(
        executor.compensate(&id("operation_1"), time(1960)),
        Err(ExecutorError::CompensationDenied)
    );
}

#[test]
fn crash_during_compensation_never_allows_a_second_attempt() {
    let lab = Lab::new("compensate-crash");
    let mut executor = needs_attention_after_attempt(&lab);
    executor.inject_fault(Fault::AfterCompensationMark);
    assert_eq!(
        executor.compensate(&id("operation_1"), time(1950)),
        Err(ExecutorError::Unavailable)
    );
    drop(executor);
    let mut executor = Executor::open(anchor(&lab)).unwrap();
    assert_eq!(
        executor.status(&id("operation_1")).unwrap().unwrap().state,
        RecordedState::Compensating
    );
    let operation = executor.reconcile(&id("operation_1")).unwrap();
    assert_eq!(operation.state, RecordedState::NeedsAttention);
    assert_eq!(
        executor.compensate(&id("operation_1"), time(1960)),
        Err(ExecutorError::CompensationDenied)
    );
    assert_eq!(current_target(&lab), "generations/gen_missing");
}

#[test]
fn drift_without_attempted_effect_cannot_compensate() {
    let lab = Lab::new("compensate-drift");
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    executor.submit(&lab.request()).unwrap();
    repoint(&lab, "generations/gen_missing");
    assert_eq!(
        executor.execute(&id("operation_1"), lab.request().now),
        Err(ExecutorError::PreconditionChanged)
    );
    assert_eq!(
        executor.compensate(&id("operation_1"), time(1950)),
        Err(ExecutorError::CompensationDenied)
    );
    assert_eq!(current_target(&lab), "generations/gen_missing");
}

#[test]
fn compensating_operation_blocks_new_work() {
    let mut lab = Lab::new("compensate-busy");
    let mut executor = needs_attention_after_attempt(&lab);
    executor.inject_fault(Fault::AfterCompensationMark);
    let _ = executor.compensate(&id("operation_1"), time(1850));
    lab.grant_value["grant_id"] = json!("grant_second");
    lab.grant_value["nonce"] = json!("nonce_second");
    lab.resign("key");
    repoint(&lab, "generations/gen_old");
    let mut fresh = lab.request();
    fresh.operation_id = id("operation_2");
    fresh.idempotency_key = id("retry_2");
    fresh.now = time(1860);
    assert_eq!(executor.submit(&fresh), Err(ExecutorError::Busy));
}

#[test]
fn consumed_grant_is_replay_denied_even_after_the_effect_moved_state() {
    let lab = Lab::new("consumed");
    let (mut executor, _) = executed(&lab);
    let mut reused = lab.request();
    reused.operation_id = id("operation_2");
    reused.idempotency_key = id("retry_2");
    assert_eq!(executor.submit(&reused), Err(ExecutorError::ReplayDenied));
}
