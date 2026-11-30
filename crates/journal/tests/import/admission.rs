//! Import admission, steps, and migrations.

use super::*;

#[test]
fn a_fresh_journal_has_the_exact_import_tables() {
    let state = State::new();
    drop(state.init());
    let c = state.connection();
    let version: i64 = c
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(version, 46);
    for (name, sql) in DDL_V22 {
        let actual: String = c
            .query_row(
                "SELECT sql FROM sqlite_master WHERE name=?1",
                [name],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(actual, sql, "{name}");
    }
}

#[test]
fn an_import_is_recorded_with_its_facts_and_replays_as_status() {
    let state = State::new();
    let mut ledger = state.init();
    let one = site(1);
    assert!(matches!(
        ledger.record_import(&one, &facts(), time(1000)).unwrap(),
        Admitted::New(provision) if provision.state == ProvisionState::Running
    ));
    let import = ledger.import_status(&one.operation_id).unwrap().unwrap();
    assert_eq!(import.facts, facts());
    assert!(import.steps.is_empty());
    assert!(import.scrubs.is_empty());
    assert!(matches!(
        ledger.record_import(&one, &facts(), time(1001)).unwrap(),
        Admitted::Existing(_)
    ));
    let mut other = facts();
    other.dump_bytes += 1;
    assert_eq!(
        ledger.record_import(&one, &other, time(1002)).err(),
        Some(JournalError::Conflict),
        "the same key with other facts"
    );
    assert_eq!(
        ledger.record_provision(&one, time(1003)).err(),
        Some(JournalError::Conflict),
        "the same key as a plain provision"
    );
    drop(ledger);
    let ledger = state.open().unwrap();
    assert_eq!(
        ledger
            .import_status(&one.operation_id)
            .unwrap()
            .unwrap()
            .facts,
        facts()
    );
    assert_eq!(ledger.import_status(&id("missing")).unwrap(), None);
}

#[test]
fn an_import_shares_the_site_and_hostname_reservation() {
    let state = State::new();
    let mut ledger = state.init();
    let one = site(1);
    ledger.record_import(&one, &facts(), time(1000)).unwrap();
    ledger.quarantine_provision(&one.operation_id).unwrap();
    let mut again = site(2);
    again.hostname = one.hostname.clone();
    assert_eq!(
        ledger.record_provision(&again, time(1001)).err(),
        Some(JournalError::Consumed)
    );
    let mut again = site(3);
    again.site_id = one.site_id.clone();
    assert_eq!(
        ledger.record_import(&again, &facts(), time(1002)).err(),
        Some(JournalError::Consumed)
    );
}

#[test]
fn import_steps_run_in_order_inside_the_recipe_step() {
    let state = State::new();
    let mut ledger = state.init();
    let one = site(1);
    ledger.record_import(&one, &facts(), time(1000)).unwrap();
    let op = &one.operation_id;
    assert_eq!(
        ledger.begin_import_step(op, ImportStep::Intake).err(),
        Some(JournalError::Conflict),
        "before the Recipe step"
    );
    reach_recipe(&mut ledger, &one);
    assert_eq!(
        ledger.begin_import_step(op, ImportStep::Extract).err(),
        Some(JournalError::Conflict),
        "out of order"
    );
    for step in ImportStep::ALL {
        let import = ledger.begin_import_step(op, step).unwrap();
        assert_eq!(import.steps.last().unwrap().state, StepState::Intent);
        assert_eq!(
            ledger.begin_import_step(op, step).err(),
            Some(JournalError::Conflict),
            "{step:?} twice"
        );
        if step != ImportStep::Config {
            assert_eq!(
                ledger.finish_step(op, ProvisionStep::Recipe, true).err(),
                Some(JournalError::Conflict),
                "Recipe done before every import step"
            );
        }
        ledger.finish_import_step(op, step, true).unwrap();
    }
    let import = ledger.import_status(op).unwrap().unwrap();
    assert_eq!(import.steps.len(), 6);
    assert!(
        import
            .steps
            .iter()
            .all(|record| record.state == StepState::Done)
    );
    ledger.finish_step(op, ProvisionStep::Recipe, true).unwrap();
    for step in [ProvisionStep::PhpUnits, ProvisionStep::Verify] {
        ledger.begin_step(op, step, "resource").unwrap();
        ledger.finish_step(op, step, true).unwrap();
    }
    assert_eq!(
        ledger.provision_status(op).unwrap().unwrap().state,
        ProvisionState::Succeeded
    );
    assert_eq!(
        ledger.begin_import_step(op, ImportStep::Intake).err(),
        Some(JournalError::Conflict),
        "after success"
    );
}

#[test]
fn a_failed_import_step_quarantines_the_import() {
    let state = State::new();
    let mut ledger = state.init();
    let one = site(1);
    ledger.record_import(&one, &facts(), time(1000)).unwrap();
    reach_recipe(&mut ledger, &one);
    let op = &one.operation_id;
    ledger.begin_import_step(op, ImportStep::Intake).unwrap();
    assert_eq!(
        ledger
            .finish_import_step(op, ImportStep::Extract, true)
            .err(),
        Some(JournalError::Conflict),
        "finishing a step that is not the open one"
    );
    let import = ledger
        .finish_import_step(op, ImportStep::Intake, false)
        .unwrap();
    assert_eq!(import.steps[0].state, StepState::Failed);
    let provision = ledger.provision_status(op).unwrap().unwrap();
    assert_eq!(provision.state, ProvisionState::Quarantined);
    assert_eq!(
        provision.steps.last().unwrap().state,
        StepState::Failed,
        "the Recipe step"
    );
    assert_eq!(
        ledger.begin_import_step(op, ImportStep::Extract).err(),
        Some(JournalError::Conflict)
    );
}

#[test]
fn a_plain_provision_has_no_import_steps() {
    let state = State::new();
    let mut ledger = state.init();
    let one = site(1);
    ledger.record_provision(&one, time(1000)).unwrap();
    reach_recipe(&mut ledger, &one);
    assert_eq!(ledger.import_status(&one.operation_id).unwrap(), None);
    assert_eq!(
        ledger
            .begin_import_step(&one.operation_id, ImportStep::Intake)
            .err(),
        Some(JournalError::Conflict)
    );
    ledger
        .finish_step(&one.operation_id, ProvisionStep::Recipe, true)
        .unwrap();
}

#[test]
fn a_v20_journal_migrates_to_v21_and_keeps_its_provisions() {
    let state = State::new();
    let mut ledger = state.init();
    let one = site(1);
    ledger.record_provision(&one, time(1000)).unwrap();
    drop(ledger);
    state.sql(TO_V20);
    assert_eq!(state.open().err(), Some(JournalError::Unavailable));
    let mut ledger = state.migrate().unwrap();
    assert!(
        ledger
            .provision_status(&one.operation_id)
            .unwrap()
            .is_some()
    );
    ledger.quarantine_provision(&one.operation_id).unwrap();
    assert!(matches!(
        ledger
            .record_import(&site(2), &facts(), time(1001))
            .unwrap(),
        Admitted::New(_)
    ));
    drop(ledger);
    assert!(state.open().is_ok());
}

#[test]
fn a_v21_journal_migrates_to_v22_and_keeps_its_imports() {
    let state = State::new();
    let mut ledger = state.init();
    let one = site(1);
    ledger.record_import(&one, &facts(), time(1000)).unwrap();
    drop(ledger);
    state.sql(&legacy_import_schema(21));
    assert_eq!(state.open().err(), Some(JournalError::Unavailable));
    let ledger = state.migrate().unwrap();
    let import = ledger.import_status(&one.operation_id).unwrap().unwrap();
    assert_eq!(import.facts, facts());
    assert!(import.scrubs.is_empty());
    drop(ledger);
    assert!(state.open().is_ok());
}

/// D-070: a renamed import keeps its source hostname across a reopen; an
/// import under the same name has none, and its source is its own hostname.
#[test]
fn a_renamed_import_keeps_its_source_hostname() {
    let state = State::new();
    let mut ledger = state.init();
    let (one, two) = (site(1), site(2));
    let _ = &two;
    ledger
        .record_import(&one, &renamed_facts(), time(1000))
        .unwrap();
    drop(ledger);
    let ledger = state.open().unwrap();
    let import = ledger.import_status(&one.operation_id).unwrap().unwrap();
    assert_eq!(import.facts, renamed_facts());
    assert_eq!(
        import.facts.source_or(&one.hostname).as_str(),
        "blog.example.org"
    );
    // A repeat with other facts is not this import.
    assert_ne!(import.facts, facts());
    drop(ledger);
    let state2 = State::new();
    let mut ledger = state2.init();
    ledger.record_import(&two, &facts(), time(1000)).unwrap();
    let import = ledger.import_status(&two.operation_id).unwrap().unwrap();
    assert_eq!(import.facts.source_hostname, None);
    assert_eq!(import.facts.source_or(&two.hostname), &two.hostname);
    let rows: i64 = state2
        .connection()
        .query_row("SELECT count(*) FROM import_sources", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 0);
}

/// D-070: the v25 table is exact, and a v24 journal migrates in place with
/// its imports read as unrenamed.
#[test]
fn a_v24_journal_migrates_to_v25_and_keeps_its_imports() {
    let state = State::new();
    let mut ledger = state.init();
    let one = site(1);
    ledger.record_import(&one, &facts(), time(1000)).unwrap();
    drop(ledger);
    let sql: String = state
        .connection()
        .query_row(
            "SELECT sql FROM sqlite_master WHERE name='import_sources'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        sql,
        "CREATE TABLE import_sources (operation_id TEXT PRIMARY KEY REFERENCES imports(operation_id), source_hostname TEXT NOT NULL CHECK(length(source_hostname) BETWEEN 1 AND 253 AND source_hostname NOT GLOB '*[^a-z0-9.-]*')) STRICT"
    );
    state.sql(&legacy_import_schema(24));
    assert_eq!(state.open().err(), Some(JournalError::Unavailable));
    let ledger = state.migrate().unwrap();
    let import = ledger.import_status(&one.operation_id).unwrap().unwrap();
    assert_eq!(import.facts, facts());
    drop(ledger);
    assert!(state.open().is_ok());
    // A migrated journal records a renamed import.
    let empty = State::new();
    drop(empty.init());
    empty.sql(&legacy_import_schema(24));
    let mut ledger = empty.migrate().unwrap();
    ledger
        .record_import(&one, &renamed_facts(), time(1100))
        .unwrap();
    drop(ledger);
    let ledger = empty.open().unwrap();
    assert_eq!(
        ledger
            .import_status(&one.operation_id)
            .unwrap()
            .unwrap()
            .facts,
        renamed_facts()
    );
}
