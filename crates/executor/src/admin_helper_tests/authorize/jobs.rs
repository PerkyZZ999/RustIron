//! Capture and probe jobs.

use super::*;

#[test]
fn probe_runs_only_while_running_and_derives_the_probe_root() {
    let running = probe(ProbeState::Running);
    assert_eq!(
        authorize(
            EXECUTOR,
            EXECUTOR,
            &ask(AdminStep::ProbeRun),
            Record::Probe(&running)
        )
        .map(|a| a.root),
        Ok(PathBuf::from("/srv/restore-probes/rp_00aa11"))
    );
    assert!(
        authorize(
            EXECUTOR,
            EXECUTOR,
            &ask(AdminStep::CaptureRun),
            Record::Probe(&running)
        )
        .is_err()
    );
    // Cleanup of a dirty probe is the operator's `cleanup_probe`, never
    // a helper request.
    for state in [
        ProbeState::CleanupIncomplete,
        ProbeState::Passed,
        ProbeState::Failed,
    ] {
        assert!(
            authorize(
                EXECUTOR,
                EXECUTOR,
                &ask(AdminStep::ProbeRun),
                Record::Probe(&probe(state))
            )
            .is_err(),
            "{state:?}"
        );
    }
}

#[test]
fn capture_runs_only_while_running() {
    let running = capture(CaptureState::Running);
    assert!(
        authorize(
            EXECUTOR,
            EXECUTOR,
            &ask(AdminStep::CaptureRun),
            Record::Capture(&running)
        )
        .is_ok()
    );
    assert!(
        authorize(
            EXECUTOR,
            EXECUTOR,
            &ask(AdminStep::ProbeRun),
            Record::Capture(&running)
        )
        .is_err()
    );
    let done = capture(CaptureState::Succeeded);
    assert!(
        authorize(
            EXECUTOR,
            EXECUTOR,
            &ask(AdminStep::CaptureRun),
            Record::Capture(&done)
        )
        .is_err()
    );
}
