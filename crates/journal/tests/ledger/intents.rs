//! Intents, retries, replay, and refused stores.

use super::*;

#[test]
fn new_intent_and_exact_retry_are_distinct() {
    let state = State::new();
    let mut ledger = state.init();
    let intent = intent(1);
    assert!(matches!(
        ledger.record_intent(&intent, time(1000)).unwrap(),
        Admitted::New(_)
    ));
    assert!(matches!(
        ledger.record_intent(&intent, time(1000)).unwrap(),
        Admitted::Existing(_)
    ));
    assert_eq!(
        ledger.status(&intent.operation_id).unwrap().unwrap().state,
        RecordedState::Intent
    );
}

#[test]
fn restart_keeps_uncertain_intent_and_expired_exact_replay_is_status_only() {
    let state = State::new();
    let mut ledger = state.init();
    let first = intent(1);
    ledger.record_intent(&first, time(1000)).unwrap();
    drop(ledger);
    let mut ledger = state.open().unwrap();
    assert!(matches!(
        ledger.record_intent(&first, time(20000)).unwrap(),
        Admitted::Existing(_)
    ));
    assert_eq!(
        ledger.status(&first.operation_id).unwrap().unwrap().state,
        RecordedState::Intent
    );
    assert_eq!(
        ledger.record_intent(&intent(2), time(1001)).unwrap_err(),
        JournalError::Busy
    );
}

#[test]
fn same_key_with_different_digest_is_conflict() {
    let state = State::new();
    let mut ledger = state.init();
    let first = intent(1);
    ledger.record_intent(&first, time(1000)).unwrap();
    let mut changed = first;
    changed.plan_digest = digest('e');
    assert_eq!(
        ledger.record_intent(&changed, time(1001)).unwrap_err(),
        JournalError::Conflict
    );
}

#[test]
fn same_key_with_different_signed_grant_bytes_is_conflict() {
    let state = State::new();
    let mut ledger = state.init();
    let first = intent(1);
    ledger.record_intent(&first, time(1000)).unwrap();
    let mut changed = first;
    changed.grant_digest = digest('e');
    assert_eq!(
        ledger.record_intent(&changed, time(1001)).unwrap_err(),
        JournalError::Conflict
    );
}

#[test]
fn reused_nonce_cannot_create_another_operation() {
    let state = State::new();
    let mut ledger = state.init();
    let first = intent(1);
    ledger.record_intent(&first, time(1000)).unwrap();
    ledger
        .record_observation(
            &first.operation_id,
            Some(&first.target_generation),
            Some(&first.target_digest),
        )
        .unwrap();
    let mut second = intent(2);
    second.nonce = first.nonce;
    assert_eq!(
        ledger.record_intent(&second, time(1001)).unwrap_err(),
        JournalError::Conflict
    );
}

#[test]
fn reused_grant_id_cannot_create_another_operation() {
    let state = State::new();
    let mut ledger = state.init();
    let first = intent(1);
    ledger.record_intent(&first, time(1000)).unwrap();
    ledger
        .record_observation(
            &first.operation_id,
            Some(&first.target_generation),
            Some(&first.target_digest),
        )
        .unwrap();
    let mut second = intent(2);
    second.grant_id = first.grant_id;
    assert_eq!(
        ledger.record_intent(&second, time(1001)).unwrap_err(),
        JournalError::Conflict
    );
}

#[test]
fn correct_generation_with_wrong_bytes_is_not_success() {
    let state = State::new();
    let mut ledger = state.init();
    let first = intent(1);
    ledger.record_intent(&first, time(1000)).unwrap();
    assert_eq!(
        ledger
            .record_observation(
                &first.operation_id,
                Some(&first.target_generation),
                Some(&digest('e'))
            )
            .unwrap()
            .state,
        RecordedState::NeedsAttention
    );
    assert_eq!(
        ledger.record_intent(&intent(2), time(1001)).unwrap_err(),
        JournalError::Busy
    );
}

#[test]
fn missing_observation_blocks_new_work() {
    let state = State::new();
    let mut ledger = state.init();
    let first = intent(1);
    ledger.record_intent(&first, time(1000)).unwrap();
    assert_eq!(
        ledger
            .record_observation(&first.operation_id, None, None)
            .unwrap()
            .state,
        RecordedState::NeedsAttention
    );
    drop(ledger);
    let mut ledger = state.open().unwrap();
    assert_eq!(
        ledger.record_intent(&intent(2), time(1001)).unwrap_err(),
        JournalError::Busy
    );
}

#[test]
fn complete_target_report_can_be_recorded_but_not_overwritten() {
    let state = State::new();
    let mut ledger = state.init();
    let first = intent(1);
    ledger.record_intent(&first, time(1000)).unwrap();
    assert_eq!(
        ledger
            .record_observation(
                &first.operation_id,
                Some(&first.target_generation),
                Some(&first.target_digest)
            )
            .unwrap()
            .state,
        RecordedState::Succeeded
    );
    assert_eq!(
        ledger
            .record_observation(&first.operation_id, None, None)
            .unwrap_err(),
        JournalError::Conflict
    );
    assert!(matches!(
        ledger.record_intent(&intent(2), time(1001)).unwrap(),
        Admitted::New(_)
    ));
}

#[test]
fn proven_predecessor_is_untouched_and_does_not_reuse_old_grant() {
    let state = State::new();
    let mut ledger = state.init();
    let first = intent(1);
    ledger.record_intent(&first, time(1000)).unwrap();
    assert_eq!(
        ledger
            .record_observation(
                &first.operation_id,
                Some(&first.predecessor_generation),
                Some(&first.predecessor_digest)
            )
            .unwrap()
            .state,
        RecordedState::Untouched
    );
    assert!(matches!(
        ledger.record_intent(&first, time(20000)).unwrap(),
        Admitted::Existing(_)
    ));
}

#[test]
fn clock_rollback_blocks_new_admission() {
    let state = State::new();
    let mut ledger = state.init();
    let first = intent(1);
    ledger.record_intent(&first, time(1000)).unwrap();
    ledger
        .record_observation(
            &first.operation_id,
            Some(&first.target_generation),
            Some(&first.target_digest),
        )
        .unwrap();
    assert_eq!(
        ledger.record_intent(&intent(2), time(999)).unwrap_err(),
        JournalError::ClockRollback
    );
    assert_eq!(ledger.status(&id("operation_2")).unwrap(), None);
}

#[test]
fn exact_expiry_does_not_record_new_intent() {
    let state = State::new();
    let mut ledger = state.init();
    assert_eq!(
        ledger.record_intent(&intent(1), time(10000)).unwrap_err(),
        JournalError::Expired
    );
    assert_eq!(ledger.status(&id("operation_1")).unwrap(), None);
}

#[test]
fn different_host_epoch_is_denied_before_recording() {
    let state = State::new();
    let mut ledger = state.init();
    let mut first = intent(1);
    first.host_epoch = id("other_epoch");
    assert_eq!(
        ledger.record_intent(&first, time(1000)).unwrap_err(),
        JournalError::Conflict
    );
    assert_eq!(ledger.status(&id("operation_1")).unwrap(), None);
}

#[test]
fn wrong_expected_host_identity_cannot_open_ledger() {
    let state = State::new();
    drop(state.init());
    assert_eq!(
        FixtureJournal::open(&state.0, id("other"), id("epoch_fixture"))
            .err()
            .unwrap(),
        JournalError::Conflict
    );
}

#[test]
fn newer_schema_is_refused_without_rewriting_database() {
    let state = State::new();
    drop(state.init());
    state.sql("PRAGMA user_version=47");
    let path = state.0.join("fixture-journal.sqlite");
    let before = fs::read(&path).unwrap();
    assert_eq!(state.open().err().unwrap(), JournalError::Unavailable);
    assert_eq!(fs::read(path).unwrap(), before);
}

#[test]
fn corrupt_ledger_is_not_recreated_or_echoed() {
    let state = State::new();
    drop(state.init());
    let path = state.0.join("fixture-journal.sqlite");
    fs::write(&path, "INPUT_CANARY").unwrap();
    let error = state.open().err().unwrap();
    assert_eq!(error, JournalError::Unavailable);
    assert!(!error.to_string().contains("INPUT_CANARY"));
    assert_eq!(fs::read(path).unwrap(), b"INPUT_CANARY");
}

#[test]
fn deleted_ledger_is_not_recreated() {
    let state = State::new();
    drop(state.init());
    let path = state.0.join("fixture-journal.sqlite");
    fs::remove_file(&path).unwrap();
    assert_eq!(state.open().err().unwrap(), JournalError::Unavailable);
    assert!(!path.exists());
}

#[test]
fn foreign_application_is_refused() {
    let state = State::new();
    drop(state.init());
    state.sql("PRAGMA application_id=0");
    assert_eq!(state.open().err().unwrap(), JournalError::Unavailable);
}

#[test]
fn changed_schema_is_refused() {
    let state = State::new();
    drop(state.init());
    state.sql("CREATE TABLE extension_bag (payload TEXT)");
    assert_eq!(state.open().err().unwrap(), JournalError::Unavailable);
}

#[test]
fn invalid_stored_state_is_not_invented_as_success() {
    let state = State::new();
    let mut ledger = state.init();
    ledger.record_intent(&intent(1), time(1000)).unwrap();
    drop(ledger);
    state.sql("PRAGMA ignore_check_constraints=ON; UPDATE operations SET state='complete'");
    assert_eq!(state.open().err().unwrap(), JournalError::Unavailable);
}

#[test]
fn symlink_database_is_not_followed() {
    let state = State::new();
    drop(state.init());
    let path = state.0.join("fixture-journal.sqlite");
    fs::rename(&path, state.0.join("real.sqlite")).unwrap();
    std::os::unix::fs::symlink(state.0.join("real.sqlite"), &path).unwrap();
    assert_eq!(state.open().err().unwrap(), JournalError::AccessDenied);
}

#[test]
fn hardlinked_database_is_refused() {
    let state = State::new();
    drop(state.init());
    fs::hard_link(
        state.0.join("fixture-journal.sqlite"),
        state.0.join("alias"),
    )
    .unwrap();
    assert_eq!(state.open().err().unwrap(), JournalError::AccessDenied);
}

#[test]
fn public_database_mode_is_refused() {
    let state = State::new();
    drop(state.init());
    fs::set_permissions(
        state.0.join("fixture-journal.sqlite"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    assert_eq!(state.open().err().unwrap(), JournalError::AccessDenied);
}

#[test]
fn transaction_abort_after_insert_rolls_back_nonce_and_intent() {
    let state = State::new();
    let mut ledger = state.init();
    state.sql("CREATE TRIGGER abort_clock BEFORE UPDATE ON metadata BEGIN SELECT RAISE(ABORT,'INPUT_CANARY'); END");
    let first = intent(1);
    let error = ledger.record_intent(&first, time(1000)).unwrap_err();
    assert_eq!(error, JournalError::Unavailable);
    assert!(!error.to_string().contains("INPUT_CANARY"));
    assert_eq!(ledger.status(&first.operation_id).unwrap(), None);
    state.sql("DROP TRIGGER abort_clock");
    assert!(matches!(
        ledger.record_intent(&first, time(999)).unwrap(),
        Admitted::New(_)
    ));
}
