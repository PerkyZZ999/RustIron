//! Transactions, compensation, and resource history.

use super::*;

#[test]
fn fixture_history_capacity_never_prunes_consumed_nonces() {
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
    state.sql("WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM seq WHERE n<999) INSERT INTO operations SELECT 'history_op_'||n,'history_key_'||n,'history_grant_'||n,'history_nonce_'||n,plan_digest,grant_digest,host_id,host_epoch,resource_id,predecessor_generation,predecessor_digest,target_generation,target_digest,expires_at,compensation_valid_until,'succeeded',effect_attempted,compensation_attempts FROM seq CROSS JOIN operations WHERE operation_id='operation_1'");
    assert_eq!(
        ledger.record_intent(&intent(2), time(1001)).unwrap_err(),
        JournalError::Capacity
    );
    assert!(matches!(
        ledger.record_intent(&first, time(20000)).unwrap(),
        Admitted::Existing(_)
    ));
}

#[test]
fn invalid_clock_metadata_is_unavailable_not_empty_history() {
    let state = State::new();
    drop(state.init());
    state.sql("UPDATE metadata SET last_time=9007199254740992");
    assert_eq!(state.open().err().unwrap(), JournalError::Unavailable);
}

#[test]
fn invalid_stored_identifier_is_not_a_resource_path() {
    let state = State::new();
    let mut ledger = state.init();
    ledger.record_intent(&intent(1), time(1000)).unwrap();
    drop(ledger);
    state.sql("UPDATE operations SET resource_id='../INPUT_CANARY'");
    assert_eq!(state.open().err().unwrap(), JournalError::Unavailable);
}

#[test]
fn failed_observation_write_cannot_record_success() {
    let state = State::new();
    let mut ledger = state.init();
    let first = intent(1);
    ledger.record_intent(&first, time(1000)).unwrap();
    state.sql("CREATE TRIGGER abort_observation AFTER UPDATE ON operations BEGIN SELECT RAISE(ABORT,'INPUT_CANARY'); END");
    assert_eq!(
        ledger
            .record_observation(
                &first.operation_id,
                Some(&first.target_generation),
                Some(&first.target_digest)
            )
            .unwrap_err(),
        JournalError::Unavailable
    );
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
fn effect_attempt_mark_is_single_and_only_from_intent() {
    let state = State::new();
    let mut ledger = state.init();
    let first = intent(1);
    ledger.record_intent(&first, time(1000)).unwrap();
    let marked = ledger.mark_effect_attempted(&first.operation_id).unwrap();
    assert!(marked.effect_attempted && !marked.compensation_attempted);
    assert_eq!(
        ledger
            .mark_effect_attempted(&first.operation_id)
            .unwrap_err(),
        JournalError::Conflict
    );
    drop(ledger);
    let ledger = state.open().unwrap();
    assert!(
        ledger
            .status(&first.operation_id)
            .unwrap()
            .unwrap()
            .effect_attempted
    );
}

#[test]
fn compensation_needs_attempted_needs_attention_and_runs_once() {
    let state = State::new();
    let mut ledger = state.init();
    let first = intent(1);
    ledger.record_intent(&first, time(1000)).unwrap();
    ledger
        .record_observation(&first.operation_id, None, None)
        .unwrap();
    assert_eq!(
        ledger
            .begin_compensation(&first.operation_id, time(1001))
            .unwrap_err(),
        JournalError::Conflict,
        "no attempted effect"
    );
    let state2 = State::new();
    let mut ledger = state2.init();
    ledger.record_intent(&first, time(1000)).unwrap();
    ledger.mark_effect_attempted(&first.operation_id).unwrap();
    ledger
        .record_observation(&first.operation_id, None, None)
        .unwrap();
    assert_eq!(
        ledger
            .begin_compensation(&first.operation_id, time(999))
            .unwrap_err(),
        JournalError::ClockRollback
    );
    assert_eq!(
        ledger
            .begin_compensation(&first.operation_id, first.compensation_valid_until)
            .unwrap_err(),
        JournalError::Expired
    );
    let compensating = ledger
        .begin_compensation(&first.operation_id, time(1001))
        .unwrap();
    assert_eq!(compensating.state, RecordedState::Compensating);
    assert_eq!(
        ledger.record_intent(&intent(2), time(1002)).unwrap_err(),
        JournalError::Busy
    );
    let restored = ledger
        .record_observation(
            &first.operation_id,
            Some(&first.predecessor_generation),
            Some(&first.predecessor_digest),
        )
        .unwrap();
    assert_eq!(restored.state, RecordedState::FailedCompensated);
    assert_eq!(
        ledger
            .record_observation(
                &first.operation_id,
                Some(&first.target_generation),
                Some(&first.target_digest),
            )
            .unwrap_err(),
        JournalError::Conflict
    );
    assert_eq!(
        ledger
            .begin_compensation(&first.operation_id, time(1003))
            .unwrap_err(),
        JournalError::Conflict
    );
}

#[test]
fn inconsistent_compensation_flags_are_refused_on_open() {
    let state = State::new();
    let mut ledger = state.init();
    ledger.record_intent(&intent(1), time(1000)).unwrap();
    drop(ledger);
    state.sql("UPDATE operations SET compensation_attempts=1");
    assert_eq!(state.open().err().unwrap(), JournalError::Unavailable);
    state.sql("UPDATE operations SET compensation_attempts=0, state='compensating'");
    assert_eq!(state.open().err().unwrap(), JournalError::Unavailable);
}

#[test]
fn older_journal_versions_are_refused_not_migrated() {
    for version in [1, 2] {
        let state = State::new();
        drop(state.init());
        state.sql(&format!("PRAGMA user_version={version}"));
        assert_eq!(state.open().err().unwrap(), JournalError::Unavailable);
    }
}

#[test]
fn expected_generation_follows_the_latest_finished_operation_per_resource() {
    let state = State::new();
    let mut ledger = state.init();
    let resource = id("resource_fixture");
    assert_eq!(ledger.expected_generation(&resource, None).unwrap(), None);
    let first = intent(1);
    ledger.record_intent(&first, time(1000)).unwrap();
    assert_eq!(
        ledger.expected_generation(&resource, None).unwrap(),
        None,
        "an unresolved operation establishes nothing"
    );
    ledger
        .record_observation(
            &first.operation_id,
            Some(&first.target_generation),
            Some(&first.target_digest),
        )
        .unwrap();
    assert_eq!(
        ledger.expected_generation(&resource, None).unwrap(),
        Some((id("new_generation"), digest('d')))
    );
    let second = step(2, ("new_generation", 'd'), ("third_generation", 'f'));
    ledger.record_intent(&second, time(1001)).unwrap();
    ledger
        .record_observation(
            &second.operation_id,
            Some(&second.predecessor_generation),
            Some(&second.predecessor_digest),
        )
        .unwrap();
    assert_eq!(
        ledger.expected_generation(&resource, None).unwrap(),
        Some((id("new_generation"), digest('d'))),
        "an untouched operation keeps the generation it found established"
    );
    drop(ledger);
    let ledger = state.open().unwrap();
    assert_eq!(
        ledger.expected_generation(&resource, None).unwrap(),
        Some((id("new_generation"), digest('d')))
    );
    assert_eq!(
        ledger.expected_generation(&id("other"), None).unwrap(),
        None
    );
}

#[test]
fn resource_history_before_an_operation_excludes_it_and_later_ones() {
    use rustiron_journal::ResourceHistory as H;
    let state = State::new();
    let mut ledger = state.init();
    let resource = id("resource_fixture");
    let baseline = (id("old_generation"), digest('c'));
    let baseline = Some(&baseline);
    assert_eq!(
        ledger.resource_history(&resource, None, baseline).unwrap(),
        H::Empty
    );
    let first = intent(1);
    ledger.record_intent(&first, time(1000)).unwrap();
    assert_eq!(
        ledger.resource_history(&resource, None, baseline).unwrap(),
        H::Unresolved,
        "an unresolved operation is not an empty history"
    );
    assert_eq!(
        ledger
            .resource_history(&resource, Some(&first.operation_id), baseline)
            .unwrap(),
        H::Empty,
        "nothing came before the first operation"
    );
    ledger
        .record_observation(
            &first.operation_id,
            Some(&first.predecessor_generation),
            Some(&first.predecessor_digest),
        )
        .unwrap();
    let second = intent(2);
    ledger.record_intent(&second, time(1001)).unwrap();
    assert_eq!(
        ledger
            .resource_history(&resource, Some(&second.operation_id), baseline)
            .unwrap(),
        H::Established(id("old_generation"), digest('c')),
        "an untouched first operation re-establishes the baseline"
    );
    // W357: after the new intent, the latest-only query sees the unresolved
    // operation itself, so a check made after intent must use the history
    // before that operation instead.
    assert_eq!(
        ledger.expected_generation(&resource, baseline).unwrap(),
        None
    );
    assert_eq!(
        ledger.resource_history(&resource, Some(&id("operation_9")), baseline),
        Err(JournalError::Conflict),
        "an unknown operation is never an empty history"
    );
    assert_eq!(
        ledger.resource_history(&id("other"), Some(&second.operation_id), baseline),
        Err(JournalError::Conflict),
        "the operation must belong to the resource"
    );
    drop(ledger);
    // The helper rereads the same history for the operation it serves.
    let records = |operation: &rustiron_contracts::Id| {
        FixtureJournal::records_as_process_owner(
            &state.0,
            &id("host_fixture"),
            &id("epoch_fixture"),
            operation,
            baseline,
        )
        .unwrap()
        .ols_history
    };
    assert_eq!(records(&first.operation_id), Some(H::Empty));
    assert_eq!(
        records(&second.operation_id),
        Some(H::Established(id("old_generation"), digest('c')))
    );
    assert_eq!(
        records(&id("operation_9")),
        None,
        "no operation, no history"
    );
}

/// W360 (B06/B08): a refusal, reconcile or compensation records its
/// predecessor, but only a verified activation establishes a generation.
/// W359 found a drift refusal after intent (`op_w359d1`) that made the
/// planted predecessor the established generation; the next activation
/// over the same drift then passed.
#[test]
fn only_a_verified_activation_establishes_a_generation() {
    let resource = id("resource_fixture");
    let established = || Some((id("gen_e"), digest('e')));
    for end in [End::Refused, End::Reconciled, End::Compensated] {
        let state = State::new();
        let mut ledger = state.init();
        finish(
            &mut ledger,
            &step(1, ("gen_0", '0'), ("gen_e", 'e')),
            1000,
            End::Succeeded,
        );
        assert_eq!(
            ledger.expected_generation(&resource, None).unwrap(),
            established()
        );
        // The predecessor the journal established: the history is unchanged.
        finish(
            &mut ledger,
            &step(2, ("gen_e", 'e'), ("gen_t", '1')),
            1001,
            end,
        );
        assert_eq!(
            ledger.expected_generation(&resource, None).unwrap(),
            established(),
            "{end:?} over the established generation"
        );
        // A predecessor the journal never established (a planted
        // generation): it stays unexplained.
        finish(
            &mut ledger,
            &step(3, ("gen_x", '2'), ("gen_t", '1')),
            1002,
            end,
        );
        assert_eq!(
            ledger.expected_generation(&resource, None).unwrap(),
            established(),
            "{end:?} over an unexplained generation must not explain it"
        );
        // Not even when it is the baseline: a host that served a real
        // generation is not back at the start.
        let baseline = (id("gen_0"), digest('0'));
        finish(
            &mut ledger,
            &step(4, ("gen_0", '0'), ("gen_t", '1')),
            1003,
            end,
        );
        assert_eq!(
            ledger
                .expected_generation(&resource, Some(&baseline))
                .unwrap(),
            established(),
            "{end:?} over the baseline after a real generation"
        );
        drop(ledger);
        let ledger = state.open().unwrap();
        assert_eq!(
            ledger
                .expected_generation(&resource, Some(&baseline))
                .unwrap(),
            established()
        );
        // The history before each operation, as the recheck after intent
        // and the helper read it.
        for operation in ["operation_2", "operation_3", "operation_4"] {
            assert_eq!(
                ledger
                    .resource_history(&resource, Some(&id(operation)), Some(&baseline))
                    .unwrap(),
                rustiron_journal::ResourceHistory::Established(id("gen_e"), digest('e')),
                "{end:?} before {operation}"
            );
        }
        // A later verified activation establishes its target as before.
        drop(ledger);
        let mut ledger = state.open().unwrap();
        finish(
            &mut ledger,
            &step(5, ("gen_e", 'e'), ("gen_t", '1')),
            1004,
            End::Succeeded,
        );
        assert_eq!(
            ledger.expected_generation(&resource, None).unwrap(),
            Some((id("gen_t"), digest('1')))
        );
    }
}

/// W360: before any verified activation, only the baseline (the empty OLS
/// bootstrap generation) can be re-established, so a failed bootstrap still
/// leaves the host at its start. Any other predecessor leaves the history
/// empty: the journal has established nothing.
#[test]
fn an_empty_history_re_establishes_only_the_baseline() {
    use rustiron_journal::ResourceHistory as H;
    let resource = id("resource_fixture");
    let baseline = (id("gen_0"), digest('0'));
    for end in [End::Refused, End::Reconciled, End::Compensated] {
        let state = State::new();
        let mut ledger = state.init();
        finish(
            &mut ledger,
            &step(1, ("gen_x", '2'), ("gen_t", '1')),
            1000,
            end,
        );
        assert_eq!(
            ledger
                .resource_history(&resource, None, Some(&baseline))
                .unwrap(),
            H::Empty,
            "{end:?} over a generation the journal never established"
        );
        finish(
            &mut ledger,
            &step(2, ("gen_0", '0'), ("gen_t", '1')),
            1001,
            end,
        );
        assert_eq!(
            ledger
                .resource_history(&resource, None, Some(&baseline))
                .unwrap(),
            H::Established(id("gen_0"), digest('0')),
            "{end:?} over the baseline"
        );
        assert_eq!(
            ledger.resource_history(&resource, None, None).unwrap(),
            H::Empty,
            "{end:?} with no baseline"
        );
        // Once the baseline is re-established, another predecessor still
        // does not replace it.
        finish(
            &mut ledger,
            &step(3, ("gen_x", '2'), ("gen_t", '1')),
            1002,
            end,
        );
        assert_eq!(
            ledger
                .expected_generation(&resource, Some(&baseline))
                .unwrap(),
            Some(baseline.clone()),
            "{end:?}"
        );
    }
}

/// W360: an unresolved operation is still the end of the history, and the
/// history before it skips nothing that came before.
#[test]
fn an_unresolved_operation_still_blocks_the_history() {
    use rustiron_journal::ResourceHistory as H;
    let state = State::new();
    let mut ledger = state.init();
    let resource = id("resource_fixture");
    finish(
        &mut ledger,
        &step(1, ("gen_0", '0'), ("gen_e", 'e')),
        1000,
        End::Succeeded,
    );
    finish(
        &mut ledger,
        &step(2, ("gen_x", '2'), ("gen_t", '1')),
        1001,
        End::Refused,
    );
    let third = step(3, ("gen_e", 'e'), ("gen_t", '1'));
    ledger.record_intent(&third, time(1002)).unwrap();
    assert_eq!(
        ledger.resource_history(&resource, None, None).unwrap(),
        H::Unresolved
    );
    assert_eq!(
        ledger
            .resource_history(&resource, Some(&third.operation_id), None)
            .unwrap(),
        H::Established(id("gen_e"), digest('e'))
    );
}

/// W381 (D-032): the boot guard reads the one unresolved operation of the
/// OLS resource. A settled row or a row of another resource is not pending.
/// A journal with two unresolved rows, which the schema index forbids, is
/// never resolved by choosing one.
#[test]
fn the_unresolved_operation_of_one_resource_is_read_without_choosing() {
    let state = State::new();
    let mut ledger = state.init();
    let resource = id("resource_fixture");
    assert_eq!(ledger.unresolved_operation(&resource).unwrap(), None);
    let first = intent(1);
    ledger.record_intent(&first, time(1000)).unwrap();
    let pending = ledger.unresolved_operation(&resource).unwrap().unwrap();
    assert_eq!(pending.intent, first);
    assert_eq!(pending.state, RecordedState::Intent);
    assert!(!pending.effect_attempted);
    assert_eq!(
        ledger.unresolved_operation(&id("other_resource")).unwrap(),
        None
    );
    ledger.mark_effect_attempted(&first.operation_id).unwrap();
    ledger
        .record_observation(&first.operation_id, None, None)
        .unwrap();
    let attention = ledger.unresolved_operation(&resource).unwrap().unwrap();
    assert_eq!(attention.state, RecordedState::NeedsAttention);
    assert!(attention.effect_attempted);
    ledger
        .begin_compensation(&first.operation_id, time(1001))
        .unwrap();
    assert_eq!(
        ledger
            .unresolved_operation(&resource)
            .unwrap()
            .unwrap()
            .state,
        RecordedState::Compensating
    );
    ledger
        .record_observation(
            &first.operation_id,
            Some(&first.predecessor_generation),
            Some(&first.predecessor_digest),
        )
        .unwrap();
    assert_eq!(ledger.unresolved_operation(&resource).unwrap(), None);
    drop(ledger);
    // A forged journal: the index dropped and two unresolved rows.
    state.sql(
        "DROP INDEX one_unresolved; \
         WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM seq WHERE n<2) \
         INSERT INTO operations SELECT 'forged_op_'||n,'forged_key_'||n,'forged_grant_'||n,\
         'forged_nonce_'||n,plan_digest,grant_digest,host_id,host_epoch,resource_id,\
         predecessor_generation,predecessor_digest,target_generation,target_digest,expires_at,\
         compensation_valid_until,'intent',1,0 FROM seq CROSS JOIN operations \
         WHERE operation_id='operation_1'",
    );
    match state.open() {
        Ok(ledger) => assert_eq!(
            ledger.unresolved_operation(&resource).unwrap_err(),
            JournalError::Conflict
        ),
        Err(error) => assert_eq!(error, JournalError::Unavailable),
    }
}

/// W705 (mutation campaign): a compensation window that ends before expiry
/// is refused on its own, and a window that ends exactly at expiry is valid.
#[test]
fn a_compensation_window_ending_before_expiry_alone_is_refused() {
    let state = State::new();
    let mut ledger = state.init();
    let mut early = intent(1);
    early.compensation_valid_until = time(9999);
    assert_eq!(
        ledger.record_intent(&early, time(1000)).unwrap_err(),
        JournalError::Conflict
    );
    let mut equal = intent(2);
    equal.compensation_valid_until = equal.expires_at;
    assert!(matches!(
        ledger.record_intent(&equal, time(1000)).unwrap(),
        Admitted::New(_)
    ));
}

/// W705 (mutation campaign): time equal to the last admission is not a
/// clock rollback; only earlier time is.
#[test]
fn an_admission_at_the_last_admission_time_is_accepted() {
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
    assert!(matches!(
        ledger.record_intent(&intent(2), time(1000)).unwrap(),
        Admitted::New(_)
    ));
}

/// W705 (mutation campaign): a status lookup under a new retry key whose
/// nonce is already consumed is a conflict, not "no earlier intent".
#[test]
fn a_lookup_under_a_new_key_with_a_consumed_nonce_is_a_conflict() {
    let state = State::new();
    let mut ledger = state.init();
    let first = intent(1);
    ledger.record_intent(&first, time(1000)).unwrap();
    let mut second = intent(2);
    second.nonce = first.nonce.clone();
    assert_eq!(
        ledger.existing(&second).unwrap_err(),
        JournalError::Conflict
    );
    assert_eq!(ledger.existing(&intent(3)).unwrap(), None);
    assert!(ledger.existing(&first).unwrap().is_some());
    let mut changed = first.clone();
    changed.target_digest = digest('e');
    assert_eq!(
        ledger.existing(&changed).unwrap_err(),
        JournalError::Conflict
    );
}
