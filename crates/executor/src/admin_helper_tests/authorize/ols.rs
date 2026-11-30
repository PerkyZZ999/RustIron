//! OLS, ejection, and bootstrap steps.

use super::*;

#[test]
fn ols_steps_follow_the_journal_state() {
    use AdminStep as S;
    use RecordedState as R;
    let cases: [(R, bool, &[S]); 8] = [
        (R::Intent, false, &[S::OlsPreflight]),
        (
            R::Intent,
            true,
            &[
                S::OlsConfigTest,
                S::OlsReload,
                S::OlsVerify,
                S::PageCacheInstall,
                S::PageCacheRemove,
            ],
        ),
        // W370: the page-cache removal also runs after the one
        // compensating restore, never in a reconcile.
        (
            R::Compensating,
            true,
            &[S::OlsReload, S::OlsVerify, S::PageCacheRemove],
        ),
        (R::Succeeded, true, &[]),
        (R::Untouched, false, &[]),
        (R::NeedsAttention, true, &[S::OlsReload, S::OlsVerify]),
        (R::NeedsAttention, false, &[]),
        (R::FailedCompensated, true, &[]),
    ];
    for (state, attempted, wanted) in cases {
        let operation = ols(state, attempted);
        for step in AdminStep::ALL {
            let decided = authorize(EXECUTOR, EXECUTOR, &ask(step), Record::Ols(&operation));
            if wanted.contains(&step) {
                let action = decided.unwrap();
                assert_eq!(action.root, PathBuf::from(crate::ols::INCLUDE_DIR));
                assert_eq!(action.account, "ols_lab_listener");
            } else {
                assert_eq!(
                    decided.err(),
                    Some(ExecutorError::BindingDenied),
                    "{state:?} {attempted} {step:?}"
                );
            }
        }
    }
}

/// W387 (D-037): the eject steps of an ejection follow its journal
/// state: the stop only after the effect mark of the running ejection,
/// the restore in the states of the predecessor reload (an attempted
/// ejection, its one compensation). An activation may ask for neither.
#[test]
fn eject_steps_follow_the_journal_state_of_an_ejection_only() {
    use AdminStep as S;
    use RecordedState as R;
    let site = rustiron_contracts::approval::SiteId::try_from("blog9".to_owned()).unwrap();
    let cases: [(R, bool, &[S]); 8] = [
        (R::Intent, false, &[]),
        (R::Intent, true, &[S::EjectPhpStop, S::EjectPhpRestore]),
        (R::Compensating, true, &[S::EjectPhpRestore]),
        (R::Succeeded, true, &[]),
        (R::Untouched, false, &[]),
        (R::NeedsAttention, true, &[S::EjectPhpRestore]),
        (R::NeedsAttention, false, &[]),
        (R::FailedCompensated, true, &[]),
    ];
    for (state, attempted, wanted) in cases {
        let operation = ols(state, attempted);
        for step in [S::EjectPhpStop, S::EjectPhpRestore] {
            let decided = authorize(
                EXECUTOR,
                EXECUTOR,
                &ask(step),
                Record::Ejection(&operation, &site),
            );
            assert_eq!(
                decided.is_ok(),
                wanted.contains(&step),
                "{state:?} {attempted} {step:?}"
            );
            assert_eq!(
                authorize(EXECUTOR, EXECUTOR, &ask(step), Record::Ols(&operation)).err(),
                Some(ExecutorError::BindingDenied),
                "an activation: {state:?} {attempted} {step:?}"
            );
        }
        // The OLS steps of an ejection are those of an activation.
        for step in AdminStep::ALL {
            if matches!(step, S::EjectPhpStop | S::EjectPhpRestore) {
                continue;
            }
            assert_eq!(
                authorize(
                    EXECUTOR,
                    EXECUTOR,
                    &ask(step),
                    Record::Ejection(&operation, &site)
                )
                .is_ok(),
                authorize(EXECUTOR, EXECUTOR, &ask(step), Record::Ols(&operation)).is_ok(),
                "{state:?} {attempted} {step:?}"
            );
        }
    }
    let bootstrap = bootstrap_ols(R::Compensating, true);
    assert!(
        authorize(
            EXECUTOR,
            EXECUTOR,
            &ask(S::EjectPhpRestore),
            Record::Ejection(&bootstrap, &site)
        )
        .is_err(),
        "never for a bootstrap predecessor"
    );
}

#[test]
fn bootstrap_ols_steps_start_and_stop_and_never_reload() {
    use AdminStep as S;
    use RecordedState as R;
    // W382 (D-033): the read-only confirmation in every unresolved
    // state, for `reconcile`; never after a settlement.
    let cases: [(R, bool, &[S]); 8] = [
        (R::Intent, false, &[S::OlsPreflight, S::OlsBootstrapConfirm]),
        (
            R::Intent,
            true,
            &[
                S::OlsConfigTest,
                S::OlsVerify,
                S::OlsStart,
                S::OlsBootstrapConfirm,
            ],
        ),
        (R::Compensating, true, &[S::OlsStop, S::OlsBootstrapConfirm]),
        (R::Succeeded, true, &[]),
        (R::Untouched, false, &[]),
        (R::NeedsAttention, true, &[S::OlsBootstrapConfirm]),
        (R::NeedsAttention, false, &[S::OlsBootstrapConfirm]),
        (R::FailedCompensated, true, &[]),
    ];
    for (state, attempted, wanted) in cases {
        let operation = bootstrap_ols(state, attempted);
        for step in AdminStep::ALL {
            let decided = authorize(EXECUTOR, EXECUTOR, &ask(step), Record::Ols(&operation));
            if wanted.contains(&step) {
                assert!(decided.is_ok(), "{state:?} {attempted} {step:?}");
            } else {
                assert_eq!(
                    decided.err(),
                    Some(ExecutorError::BindingDenied),
                    "{state:?} {attempted} {step:?}"
                );
            }
        }
    }
}

#[test]
fn only_a_bootstrap_operation_may_start_or_stop() {
    use RecordedState as R;
    for (state, attempted) in [
        (R::Intent, false),
        (R::Intent, true),
        (R::Compensating, true),
        (R::NeedsAttention, true),
    ] {
        let running = ols(state, attempted);
        for step in [
            AdminStep::OlsStart,
            AdminStep::OlsStop,
            AdminStep::OlsBootstrapConfirm,
        ] {
            assert!(
                !ols_step_current(&running, step),
                "{state:?} {attempted} {step:?}"
            );
        }
    }
    // A predecessor with the bootstrap id but another digest is not one.
    let mut forged = bootstrap_ols(R::Intent, true);
    forged.intent.predecessor_digest = digest();
    assert!(!ols_step_current(&forged, AdminStep::OlsStart));
    // W382: nor may it ask for the bootstrap confirmation.
    assert!(!ols_step_current(&forged, AdminStep::OlsBootstrapConfirm));
    assert!(ols_step_current(&forged, AdminStep::OlsReload));
}

#[test]
fn ols_steps_refuse_a_wrong_peer_another_operation_and_other_records() {
    let operation = ols(RecordedState::Intent, false);
    assert_eq!(
        authorize(
            1000,
            EXECUTOR,
            &ask(AdminStep::OlsPreflight),
            Record::Ols(&operation)
        )
        .err(),
        Some(ExecutorError::PeerDenied)
    );
    let other = AdminRequest {
        operation_id: id("op_b"),
        step: AdminStep::OlsPreflight,
    };
    assert_eq!(
        authorize(EXECUTOR, EXECUTOR, &other, Record::Ols(&operation)).err(),
        Some(ExecutorError::BindingDenied)
    );
    let running = capture(CaptureState::Running);
    for step in [
        AdminStep::OlsPreflight,
        AdminStep::OlsReload,
        AdminStep::OlsVerify,
        AdminStep::OlsStart,
        AdminStep::OlsStop,
    ] {
        assert_eq!(
            authorize(EXECUTOR, EXECUTOR, &ask(step), Record::Capture(&running)).err(),
            Some(ExecutorError::BindingDenied)
        );
    }
}

#[test]
fn an_ols_step_runs_once_per_journal_state() {
    let mut helper = Helper::new(TrustAnchor::lab(), None);
    let attempted = ols(RecordedState::Intent, true);
    assert_eq!(helper.ols_once(&attempted, AdminStep::OlsReload), Ok(()));
    assert_eq!(
        helper.ols_once(&attempted, AdminStep::OlsReload),
        Err(ExecutorError::ReplayDenied)
    );
    assert_eq!(helper.ols_once(&attempted, AdminStep::OlsVerify), Ok(()));
    // The one compensation gets its own reload and verify, once.
    let compensating = ols(RecordedState::Compensating, true);
    assert_eq!(helper.ols_once(&compensating, AdminStep::OlsReload), Ok(()));
    assert_eq!(
        helper.ols_once(&compensating, AdminStep::OlsReload),
        Err(ExecutorError::ReplayDenied)
    );
    // W355: the bootstrap start and its compensation's stop, once each.
    let mut helper = Helper::new(TrustAnchor::lab(), None);
    let started = bootstrap_ols(RecordedState::Intent, true);
    assert_eq!(helper.ols_once(&started, AdminStep::OlsStart), Ok(()));
    assert_eq!(
        helper.ols_once(&started, AdminStep::OlsStart),
        Err(ExecutorError::ReplayDenied)
    );
    let stopping = bootstrap_ols(RecordedState::Compensating, true);
    assert_eq!(helper.ols_once(&stopping, AdminStep::OlsStop), Ok(()));
    assert_eq!(
        helper.ols_once(&stopping, AdminStep::OlsStop),
        Err(ExecutorError::ReplayDenied)
    );
    // W382 (D-033): the bootstrap confirmation changes nothing, so a
    // second `reconcile` in the same journal state may ask again (for
    // example after the operator stopped OLS).
    for state in [
        RecordedState::Intent,
        RecordedState::NeedsAttention,
        RecordedState::Compensating,
    ] {
        let row = bootstrap_ols(state, true);
        for _ in 0..3 {
            assert_eq!(
                helper.ols_once(&row, AdminStep::OlsBootstrapConfirm),
                Ok(())
            );
        }
    }
}

#[test]
fn a_capture_or_probe_runs_once_per_helper() {
    let mut helper = Helper::new(TrustAnchor::lab(), None);
    let later = helper.started + 1;
    assert_eq!(helper.once(&id("op_a"), later), Ok(()));
    assert_eq!(helper.once(&id("op_b"), later), Ok(()));
    assert_eq!(
        helper.once(&id("op_a"), later),
        Err(ExecutorError::ReplayDenied)
    );
}

#[test]
fn a_restarted_helper_refuses_operations_journaled_before_it_started() {
    // W176: a new helper process re-ran a capture still `running`.
    let mut helper = Helper::new(TrustAnchor::lab(), None);
    let started = helper.started;
    for journaled_at in [started - 3600, started] {
        assert_eq!(
            helper.once(&id("op_old"), journaled_at),
            Err(ExecutorError::ReplayDenied)
        );
    }
    assert_eq!(helper.once(&id("op_new"), started + 1), Ok(()));
}
