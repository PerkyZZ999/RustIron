//! Import scrubs and the released hostname.

use super::*;

#[test]
fn a_failed_import_step_allows_one_automatic_scrub() {
    let state = State::new();
    let mut ledger = state.init();
    let one = site(1);
    let op = &one.operation_id;
    ledger.record_import(&one, &facts(), time(1000)).unwrap();
    assert_eq!(
        ledger.begin_failed_step_scrub(op).err(),
        Some(JournalError::Conflict),
        "before any failure"
    );
    fail_at(&mut ledger, &one, ImportStep::Database);
    let import = ledger.begin_failed_step_scrub(op).unwrap();
    assert_eq!(import.scrubs.len(), 1);
    assert_eq!(import.scrubs[0].operation_id, *op);
    assert_eq!(import.scrubs[0].origin, ScrubOrigin::FailedStep);
    assert_eq!(import.scrubs[0].state, StepState::Intent);
    assert_eq!(
        ledger.begin_failed_step_scrub(op).err(),
        Some(JournalError::Conflict),
        "twice"
    );
    let import = ledger.finish_import_scrub(op, false).unwrap();
    assert_eq!(import.scrubs[0].state, StepState::Failed, "never done");
    assert_eq!(
        ledger.finish_import_scrub(op, true).err(),
        Some(JournalError::Conflict),
        "a settled scrub is not finished again"
    );
    assert_eq!(
        ledger.begin_failed_step_scrub(op).err(),
        Some(JournalError::Conflict),
        "a failed automatic scrub is not retried automatically"
    );
    drop(ledger);
    let ledger = state.open().unwrap();
    let import = ledger.import_status(op).unwrap().unwrap();
    assert_eq!(import.scrubs[0].state, StepState::Failed);
    assert_eq!(
        ledger.provision_status(op).unwrap().unwrap().state,
        ProvisionState::Quarantined
    );
}

#[test]
fn a_succeeded_or_running_import_has_no_automatic_scrub() {
    let state = State::new();
    let mut ledger = state.init();
    let one = site(1);
    let op = &one.operation_id;
    ledger.record_import(&one, &facts(), time(1000)).unwrap();
    reach_recipe(&mut ledger, &one);
    ledger.begin_import_step(op, ImportStep::Intake).unwrap();
    assert_eq!(
        ledger.begin_failed_step_scrub(op).err(),
        Some(JournalError::Conflict),
        "an open step"
    );
    // A plain quarantine without a failed import step is not a failed step.
    let two = site(2);
    ledger.quarantine_provision(op).unwrap();
    ledger.record_import(&two, &facts(), time(1001)).unwrap();
    assert_eq!(
        ledger.begin_failed_step_scrub(&two.operation_id).err(),
        Some(JournalError::Conflict)
    );
    assert_eq!(
        ledger.finish_import_scrub(&id("missing"), true).err(),
        Some(JournalError::Conflict)
    );
}

#[test]
fn the_scrub_rows_are_closed_by_the_schema() {
    let state = State::new();
    let mut ledger = state.init();
    let one = site(1);
    ledger.record_import(&one, &facts(), time(1000)).unwrap();
    drop(ledger);
    let c = state.connection();
    for sql in [
        // An automatic scrub under another operation.
        "INSERT INTO import_scrubs(operation_id, import_operation_id, origin, state) VALUES('other','import_op_1','failed_step','intent')",
        // A signed scrub without its admission facts.
        "INSERT INTO import_scrubs(operation_id, import_operation_id, origin, state) VALUES('other','import_op_1','signed','intent')",
        // An unknown import.
        "INSERT INTO import_scrubs(operation_id, import_operation_id, origin, state) VALUES('import_op_9','import_op_9','failed_step','intent')",
    ] {
        assert!(c.execute(sql, []).is_err(), "{sql}");
    }
}

#[test]
fn a_signed_scrub_of_an_ended_import_is_admitted_once_and_replays() {
    let state = State::new();
    let mut ledger = state.init();
    let one = site(1);
    ledger.record_import(&one, &facts(), time(1000)).unwrap();
    fail_at(&mut ledger, &one, ImportStep::Files);
    ledger.begin_failed_step_scrub(&one.operation_id).unwrap();
    ledger
        .finish_import_scrub(&one.operation_id, false)
        .unwrap();
    let before = ledger.admission_count().unwrap();
    let scrub = scrub_of(&one, 1);
    let Admitted::New(recorded) = ledger.record_scrub(&scrub, time(1100)).unwrap() else {
        panic!("not new");
    };
    assert_eq!(
        (recorded.origin, recorded.state),
        (ScrubOrigin::Signed, StepState::Intent)
    );
    assert_eq!(ledger.admission_count().unwrap(), before + 1);
    assert!(matches!(
        ledger.record_scrub(&scrub, time(1101)).unwrap(),
        Admitted::Existing(_)
    ));
    let mut other = scrub.clone();
    other.plan_digest = digest('9');
    assert_eq!(
        ledger.record_scrub(&other, time(1102)).err(),
        Some(JournalError::Conflict),
        "the same key with another plan"
    );
    assert_eq!(
        ledger.record_scrub(&scrub_of(&one, 2), time(1103)).err(),
        Some(JournalError::Busy),
        "an open scrub blocks another"
    );
    let import = ledger
        .finish_import_scrub(&scrub.operation_id, true)
        .unwrap();
    assert_eq!(
        import
            .scrubs
            .iter()
            .map(|row| (row.origin, row.state))
            .collect::<Vec<_>>(),
        [
            (ScrubOrigin::FailedStep, StepState::Failed),
            (ScrubOrigin::Signed, StepState::Done)
        ]
    );
    // A later signed scrub of the same import may run again.
    assert!(matches!(
        ledger.record_scrub(&scrub_of(&one, 3), time(1104)).unwrap(),
        Admitted::New(_)
    ));
    let (stored, import_op) = ledger
        .signed_scrub_status(&scrub.operation_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        (stored.state, import_op),
        (StepState::Done, one.operation_id.clone())
    );
    assert_eq!(ledger.signed_scrub_status(&one.operation_id).unwrap(), None);
    drop(ledger);
    assert!(state.open().is_ok());
}

#[test]
fn a_signed_scrub_needs_the_signed_import_in_an_ended_state() {
    let state = State::new();
    let mut ledger = state.init();
    let one = site(1);
    ledger.record_import(&one, &facts(), time(1000)).unwrap();
    assert_eq!(
        ledger.record_scrub(&scrub_of(&one, 1), time(1001)).err(),
        Some(JournalError::Busy),
        "a running import is unresolved"
    );
    fail_at(&mut ledger, &one, ImportStep::Observe);
    let mut wrong = scrub_of(&one, 2);
    wrong.site_id = SiteId::try_from("blog9".to_owned()).unwrap();
    assert_eq!(
        ledger.record_scrub(&wrong, time(1002)).err(),
        Some(JournalError::Conflict)
    );
    let mut wrong = scrub_of(&one, 3);
    wrong.archive_sha256 = digest('0');
    assert_eq!(
        ledger.record_scrub(&wrong, time(1003)).err(),
        Some(JournalError::Conflict)
    );
    let mut wrong = scrub_of(&one, 4);
    wrong.import_operation_id = id("import_op_9");
    assert_eq!(
        ledger.record_scrub(&wrong, time(1004)).err(),
        Some(JournalError::Conflict)
    );
    let mut wrong = scrub_of(&one, 5);
    wrong.host_epoch = id("epoch_other");
    assert_eq!(
        ledger.record_scrub(&wrong, time(1005)).err(),
        Some(JournalError::Conflict)
    );
    let mut reused = scrub_of(&one, 6);
    reused.nonce = one.nonce.clone();
    assert_eq!(
        ledger.record_scrub(&reused, time(1006)).err(),
        Some(JournalError::Conflict),
        "the import's nonce"
    );
    let mut late = scrub_of(&one, 7);
    late.expires_at = time(1007);
    assert_eq!(
        ledger.record_scrub(&late, time(1007)).err(),
        Some(JournalError::Expired)
    );
    // A plain provision is not an import.
    let two = site(2);
    ledger.record_provision(&two, time(1008)).unwrap();
    ledger.quarantine_provision(&two.operation_id).unwrap();
    let mut plain = scrub_of(&two, 8);
    plain.archive_sha256 = facts().archive_sha256;
    assert_eq!(
        ledger.record_scrub(&plain, time(1009)).err(),
        Some(JournalError::Conflict)
    );
}

/// D-067 (W478): a successful scrub of a quarantined import releases its
/// hostname, so the same site can be imported again under a new site ID; the
/// old site ID stays taken. A failed scrub keeps the hostname.
#[test]
fn a_scrubbed_failed_import_releases_its_hostname() {
    let state = State::new();
    let mut ledger = state.init();
    let one = site(1);
    ledger.record_import(&one, &facts(), time(1000)).unwrap();
    fail_at(&mut ledger, &one, ImportStep::Database);
    ledger.begin_failed_step_scrub(&one.operation_id).unwrap();
    ledger.finish_import_scrub(&one.operation_id, true).unwrap();
    let released = ledger.provision_status(&one.operation_id).unwrap().unwrap();
    assert_eq!(released.state, ProvisionState::Quarantined);
    assert!(
        released.intent.hostname.as_str().starts_with("released-")
            && released.intent.hostname.as_str().ends_with(".invalid"),
        "{}",
        released.intent.hostname.as_str()
    );
    let mut again = site(2);
    again.hostname = one.hostname.clone();
    ledger.record_import(&again, &facts(), time(1100)).unwrap();
    let mut same_id = site(3);
    same_id.site_id = one.site_id.clone();
    assert!(
        ledger
            .record_import(&same_id, &facts(), time(1200))
            .is_err(),
        "the site ID stays taken"
    );

    let state = State::new();
    let mut ledger = state.init();
    ledger.record_import(&one, &facts(), time(1000)).unwrap();
    fail_at(&mut ledger, &one, ImportStep::Database);
    ledger.begin_failed_step_scrub(&one.operation_id).unwrap();
    ledger
        .finish_import_scrub(&one.operation_id, false)
        .unwrap();
    assert_eq!(
        ledger
            .provision_status(&one.operation_id)
            .unwrap()
            .unwrap()
            .intent
            .hostname,
        one.hostname,
        "a failed scrub keeps the hostname"
    );
    let mut again = site(2);
    again.hostname = one.hostname.clone();
    assert!(ledger.record_import(&again, &facts(), time(1100)).is_err());
}

/// D-067: an import scrubbed before D-067 (its row still holds the hostname)
/// gives the hostname up when a new import asks for it.
#[test]
fn an_earlier_scrubbed_import_gives_its_hostname_to_a_new_import() {
    let state = State::new();
    let mut ledger = state.init();
    let one = site(1);
    ledger.record_import(&one, &facts(), time(1000)).unwrap();
    fail_at(&mut ledger, &one, ImportStep::Database);
    ledger.begin_failed_step_scrub(&one.operation_id).unwrap();
    ledger.finish_import_scrub(&one.operation_id, true).unwrap();
    drop(ledger);
    // As a pre-D-067 journal would hold it.
    state.sql(&format!(
        "UPDATE provisions SET hostname='{}' WHERE operation_id='{}'",
        one.hostname.as_str(),
        one.operation_id.as_str()
    ));
    let mut ledger = state.open().unwrap();
    let mut again = site(2);
    again.hostname = one.hostname.clone();
    ledger.record_import(&again, &facts(), time(1100)).unwrap();
    assert!(
        ledger
            .provision_status(&one.operation_id)
            .unwrap()
            .unwrap()
            .intent
            .hostname
            .as_str()
            .starts_with("released-")
    );
}
