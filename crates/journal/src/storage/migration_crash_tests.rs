use std::{
    os::unix::{fs::DirBuilderExt, process::ExitStatusExt},
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use rustiron_contracts::{Id, Timestamp, approval::Sha256Digest};

use crate::{Admitted, FixtureJournal, Intent, RecordedState};

/// The v24 to v16 steps of the downgrades below: the import (v21) and
/// later tables and the re-adoption tables dropped and `provisions` rebuilt with the v16 state check.
fn to_v16() -> String {
    format!(
        "PRAGMA foreign_keys=OFF; DROP TABLE admission_times; DROP TABLE caddy_generations; DROP TABLE app_fullstack_specs; DROP TABLE credential_rotations; DROP TABLE app_lifecycles; DROP TABLE app_release_steps; DROP TABLE app_releases; DROP TABLE apps; DROP TABLE static_ejections; DROP TABLE proxy_routes; DROP TABLE dns_change_sets; DROP TABLE dns_changes; DROP TABLE dns_imports; DROP TABLE restore_steps; DROP TABLE restore_attempts; DROP TABLE site_restores; DROP TABLE clone_scrub_grants; DROP TABLE quota_changes; DROP TABLE deletions; DROP TABLE update_rollbacks; DROP TABLE update_steps; DROP TABLE update_components; DROP TABLE updates; DROP TABLE retirements; DROP TABLE clone_scrubs; DROP TABLE clone_steps; DROP TABLE clones; DROP TABLE certificate_aliases; DROP TABLE import_aliases; DROP TABLE import_sources; DROP TABLE certificate_renewals; DROP TABLE certificate_grants; DROP TABLE certificates; DROP TABLE import_scrubs; DROP TABLE import_steps; DROP TABLE imports; DROP TABLE admission_signatures; DROP TABLE signed_objects; DROP TABLE page_cache_recipes; DROP TABLE capture_object_retention; DROP TABLE capture_lock_checks; DROP TABLE capture_refusals; DROP TABLE allocation_floors; DROP TABLE ols_adoptions; DROP TABLE provision_adoptions; DROP TABLE readoptions; \
             CREATE TEMP TABLE p AS SELECT * FROM provisions; DROP TABLE provisions; {}; INSERT INTO provisions SELECT * FROM temp.p; DROP TABLE temp.p; {};",
        super::LEGACY_PROVISIONS,
        super::schema_sql("one_running_provision").unwrap()
    )
}

fn id(value: &str) -> Id {
    Id::try_from(value.to_owned()).unwrap()
}

fn intent() -> Intent {
    let digest =
        |character: char| Sha256Digest::try_from(character.to_string().repeat(64)).unwrap();
    Intent {
        operation_id: id("operation_1"),
        idempotency_key: id("retry_1"),
        grant_id: id("grant_1"),
        nonce: id("nonce_1"),
        plan_digest: digest('a'),
        grant_digest: digest('b'),
        host_id: id("host_fixture"),
        host_epoch: id("epoch_fixture"),
        resource_id: id("resource_fixture"),
        predecessor_generation: id("old_generation"),
        predecessor_digest: digest('c'),
        target_generation: id("new_generation"),
        target_digest: digest('d'),
        expires_at: Timestamp::try_from(10000).unwrap(),
        compensation_valid_until: Timestamp::try_from(10300).unwrap(),
    }
}

fn migrate(directory: &Path) -> Result<FixtureJournal, crate::JournalError> {
    FixtureJournal::migrate(directory, id("host_fixture"), id("epoch_fixture"))
}

#[test]
fn killed_migration_preserves_admission_before_and_after_commit() {
    if let Some(directory) = std::env::var_os("RUSTIRON_TEST_MIGRATION_DIRECTORY") {
        let _result = migrate(Path::new(&directory));
        panic!("child did not reach its checkpoint");
    }

    for phase in ["before_commit", "after_commit"] {
        let directory =
            std::env::temp_dir().join(format!("rustiron-migration-{}-{phase}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        let mut journal =
            FixtureJournal::initialize(&directory, id("host_fixture"), id("epoch_fixture"))
                .unwrap();
        let admitted = intent();
        journal
            .record_intent(&admitted, Timestamp::try_from(1000).unwrap())
            .unwrap();
        drop(journal);
        let connection =
            rusqlite::Connection::open(directory.join("fixture-journal.sqlite")).unwrap();
        connection
                .execute_batch(&format!("{} DROP TABLE page_cache_optouts; DROP TABLE page_cache_optins; DROP TABLE capture_unclaimed; DROP TABLE capture_backup_policy; DROP TABLE probe_backup_policy; DROP TABLE capture_freeze; DROP TABLE capture_consistency; DROP TABLE capture_manifest; DROP TABLE capture_extent; DROP TABLE capture_retention; DROP TABLE capture_methods; PRAGMA user_version=6;", to_v16()))
                .unwrap();
        drop(connection);

        let marker = directory.join("migration-checkpoint");
        let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "storage::migration_crash_tests::killed_migration_preserves_admission_before_and_after_commit"])
                .env("RUSTIRON_TEST_MIGRATION_DIRECTORY", &directory)
                .env("RUSTIRON_TEST_MIGRATION_CHECKPOINT", phase)
                .env("RUSTIRON_TEST_MIGRATION_MARKER", &marker)
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(15);
        while !marker.exists() && Instant::now() < deadline && child.try_wait().unwrap().is_none() {
            std::thread::sleep(Duration::from_millis(10));
        }
        let reached = marker.exists();
        if child.try_wait().unwrap().is_none() {
            child.kill().unwrap();
        }
        let status = child.wait().unwrap();
        assert!(reached, "child missed {phase} checkpoint: {status}");
        assert_eq!(status.signal(), Some(9), "child was not killed at {phase}");

        let mut reopened = if phase == "before_commit" {
            assert!(
                FixtureJournal::open(&directory, id("host_fixture"), id("epoch_fixture")).is_err()
            );
            migrate(&directory).unwrap()
        } else {
            FixtureJournal::open(&directory, id("host_fixture"), id("epoch_fixture")).unwrap()
        };
        let Admitted::Existing(existing) = reopened
            .record_intent(&admitted, Timestamp::try_from(1001).unwrap())
            .unwrap()
        else {
            panic!("admitted operation became new after {phase}");
        };
        assert_eq!(existing.state, RecordedState::Intent);
        assert_eq!(reopened.admission_count().unwrap(), 1);
        drop(reopened);
        std::fs::remove_dir_all(directory).unwrap();
    }
}

/// W214 (B10): a writer killed mid-transaction leaves a hot rollback
/// journal; the next writer open must let SQLite roll it back (the
/// sidecar passes the same owner/mode/link checks) and then validate,
/// instead of refusing the journal until manual repair.
#[test]
fn a_hot_rollback_journal_from_a_killed_writer_is_rolled_back_on_open() {
    if let Some(directory) = std::env::var_os("RUSTIRON_TEST_HOT_DIRECTORY") {
        let directory = Path::new(&directory);
        let c = rusqlite::Connection::open(directory.join("fixture-journal.sqlite")).unwrap();
        c.execute_batch(
            "PRAGMA journal_mode=DELETE; PRAGMA cache_size=1; BEGIN IMMEDIATE; \
                 CREATE TABLE junk(b BLOB); INSERT INTO junk VALUES(zeroblob(300000)); \
                 UPDATE metadata SET host_id='hostile';",
        )
        .unwrap();
        std::fs::write(directory.join("hot-marker"), b"").unwrap();
        loop {
            std::thread::park();
        }
    }
    let directory =
        std::env::temp_dir().join(format!("rustiron-hot-journal-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .unwrap();
    let mut journal =
        FixtureJournal::initialize(&directory, id("host_fixture"), id("epoch_fixture")).unwrap();
    let admitted = intent();
    journal
        .record_intent(&admitted, Timestamp::try_from(1000).unwrap())
        .unwrap();
    drop(journal);
    let marker = directory.join("hot-marker");
    let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "storage::migration_crash_tests::a_hot_rollback_journal_from_a_killed_writer_is_rolled_back_on_open"])
            .env("RUSTIRON_TEST_HOT_DIRECTORY", &directory)
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    while !marker.exists() && Instant::now() < deadline && child.try_wait().unwrap().is_none() {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(marker.exists(), "child never held the transaction");
    child.kill().unwrap();
    assert_eq!(child.wait().unwrap().signal(), Some(9));
    std::fs::remove_file(&marker).unwrap();
    assert!(
        directory.join("fixture-journal.sqlite-journal").exists(),
        "no hot journal"
    );
    let mut reopened = FixtureJournal::open(&directory, id("host_fixture"), id("epoch_fixture"))
        .expect("hot journal must be rolled back, not refused");
    assert!(!directory.join("fixture-journal.sqlite-journal").exists());
    let Admitted::Existing(existing) = reopened
        .record_intent(&admitted, Timestamp::try_from(1001).unwrap())
        .unwrap()
    else {
        panic!("admitted operation became new after the cut");
    };
    assert_eq!(existing.state, RecordedState::Intent);
    assert_eq!(reopened.admission_count().unwrap(), 1);
    drop(reopened);
    std::fs::remove_dir_all(directory).unwrap();
}

fn write_v6(directory: &Path) {
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(directory)
        .unwrap();
    let mut journal =
        FixtureJournal::initialize(directory, id("host_fixture"), id("epoch_fixture")).unwrap();
    journal
        .record_intent(&intent(), Timestamp::try_from(1000).unwrap())
        .unwrap();
    drop(journal);
    let connection = rusqlite::Connection::open(directory.join("fixture-journal.sqlite")).unwrap();
    connection
            .execute_batch(
                &format!("{} DROP TABLE page_cache_optouts; DROP TABLE page_cache_optins; DROP TABLE capture_unclaimed; DROP TABLE capture_backup_policy; DROP TABLE probe_backup_policy; DROP TABLE capture_freeze; DROP TABLE capture_consistency; DROP TABLE capture_manifest; DROP TABLE capture_extent; DROP TABLE capture_retention; DROP TABLE capture_methods; PRAGMA user_version=6;", to_v16()),
            )
            .unwrap();
}

/// A normal run migrates the disposable v6 journal and keeps the admitted
/// operation. `RUSTIRON_V6_DIRECTORY` only writes that v6 journal and
/// returns, so a later injected write failure can use the same bytes.
#[test]
fn a_v6_journal_migrates_without_losing_the_admitted_operation() {
    if let Some(path) = std::env::var_os("RUSTIRON_V6_DIRECTORY") {
        write_v6(Path::new(&path));
        return;
    }
    let directory =
        std::env::temp_dir().join(format!("rustiron-v6-migrate-{}", std::process::id()));
    write_v6(&directory);
    let mut journal = migrate(&directory).unwrap();
    let Admitted::Existing(existing) = journal
        .record_intent(&intent(), Timestamp::try_from(1001).unwrap())
        .unwrap()
    else {
        panic!("admitted operation was not kept");
    };
    assert_eq!(existing.state, RecordedState::Intent);
    assert_eq!(journal.admission_count().unwrap(), 1);
    drop(journal);
    std::fs::remove_dir_all(directory).unwrap();
}
