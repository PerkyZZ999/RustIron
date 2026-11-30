//! Opening, initializing, and leasing the ledger.

use super::*;

#[test]
fn explicit_init_reads_back_required_settings() {
    let state = State::new();
    let ledger = state.init();
    let settings = ledger.settings().unwrap();
    assert_eq!(settings.journal_mode, "delete");
    assert_eq!(settings.synchronous, 3);
    assert!(settings.foreign_keys);
    assert!(!settings.trusted_schema);
}

#[test]
fn missing_history_is_not_initialized_on_open() {
    let state = State::new();
    assert_eq!(state.open().err().unwrap(), JournalError::Unavailable);
    assert_eq!(fs::read_dir(&state.0).unwrap().count(), 0);
}

#[test]
fn init_refuses_any_existing_artifact() {
    let state = State::new();
    fs::write(state.0.join("unrecognized"), "INPUT_CANARY").unwrap();
    assert_eq!(
        FixtureJournal::initialize(&state.0, id("host_fixture"), id("epoch_fixture"))
            .err()
            .unwrap(),
        JournalError::Conflict
    );
    assert_eq!(
        fs::read(state.0.join("unrecognized")).unwrap(),
        b"INPUT_CANARY"
    );
}

#[test]
fn second_writer_cannot_open_same_lease() {
    let state = State::new();
    let _ledger = state.init();
    assert_eq!(state.open().err().unwrap(), JournalError::AccessDenied);
}

#[test]
fn an_exclusive_reader_and_a_writer_cannot_overlap() {
    let state = State::new();
    let ledger = state.init();
    let host = id("host_fixture");
    let epoch = id("epoch_fixture");
    let database = state.0.join("fixture-journal.sqlite");
    let before = fs::read(&database).unwrap();
    assert_eq!(
        FixtureJournal::with_exclusive_read_as_process_owner(&state.0, &host, &epoch, |_| {
            panic!("read ran while the writer held the lease")
        })
        .unwrap_err(),
        JournalError::AccessDenied
    );

    drop(ledger);
    FixtureJournal::with_exclusive_read_as_process_owner(&state.0, &host, &epoch, |locked| {
        assert_eq!(locked.admission_count().unwrap(), 0);
        assert_eq!(state.open().err(), Some(JournalError::AccessDenied));
    })
    .unwrap();

    assert_eq!(fs::read(database).unwrap(), before);
    assert!(state.open().is_ok());
}
