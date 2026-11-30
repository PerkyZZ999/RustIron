//! The admission high-water mark (review F-01).

use super::*;

#[test]
fn a_restored_older_journal_is_refused_before_any_replay() {
    let lab = Lab::new("rollback");
    drop(Executor::initialize(anchor(&lab)).unwrap());
    let journal = lab.anchor.journal_dir.join(JOURNAL_FILE);
    let before = fs::read(&journal).unwrap();
    let mut executor = Executor::open(anchor(&lab)).unwrap();
    executor.submit(&lab.request()).unwrap();
    let operation = executor
        .execute(&id("operation_1"), lab.request().now)
        .unwrap();
    assert_eq!(operation.state, RecordedState::Succeeded);
    drop(executor);
    assert!(mark_text(&lab).ends_with("\n1\n"), "{}", mark_text(&lab));
    private_file(&journal, &before);
    assert_eq!(
        Executor::open(anchor(&lab)).err(),
        Some(ExecutorError::JournalRollback)
    );
    assert_eq!(
        Executor::seal_admission_mark(anchor(&lab)).err(),
        Some(ExecutorError::StateExists),
        "an existing mark is never lowered"
    );
    assert_eq!(
        Executor::initialize(anchor(&lab)).err(),
        Some(ExecutorError::JournalRollback),
        "a fresh journal in the same epoch would forget consumed grants"
    );
}

#[test]
fn a_crash_between_the_journal_commit_and_the_mark_update_is_accepted() {
    let lab = Lab::new("mark-gap");
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    let zero = mark_text(&lab);
    assert!(matches!(
        executor.submit(&lab.request()).unwrap(),
        Admitted::New(_)
    ));
    drop(executor);
    // The journal committed the admission; the mark still says 0.
    private_file(&lab.anchor.mark_dir.join("admission-mark"), zero.as_bytes());
    let executor = Executor::open(anchor(&lab)).unwrap();
    assert!(mark_text(&lab).ends_with("\n1\n"), "the mark caught up");
    assert_eq!(
        executor.status(&id("operation_1")).unwrap().unwrap().state,
        RecordedState::Intent
    );
}

#[test]
fn a_missing_mark_is_refused_until_sealed_once() {
    let lab = Lab::new("mark-missing");
    let mut executor = Executor::initialize(anchor(&lab)).unwrap();
    executor.submit(&lab.request()).unwrap();
    drop(executor);
    fs::remove_file(lab.anchor.mark_dir.join("admission-mark")).unwrap();
    assert_eq!(
        Executor::open(anchor(&lab)).err(),
        Some(ExecutorError::JournalRollback)
    );
    assert_eq!(Executor::seal_admission_mark(anchor(&lab)), Ok(1));
    assert_eq!(
        Executor::seal_admission_mark(anchor(&lab)).err(),
        Some(ExecutorError::StateExists)
    );
    Executor::open(anchor(&lab)).unwrap();
    let mut exposed = fs::metadata(lab.anchor.mark_dir.join("admission-mark"))
        .unwrap()
        .permissions();
    assert_eq!(exposed.mode() & 0o777, 0o600);
    exposed.set_mode(0o644);
    fs::set_permissions(lab.anchor.mark_dir.join("admission-mark"), exposed).unwrap();
    assert_eq!(
        Executor::open(anchor(&lab)).err(),
        Some(ExecutorError::AccessDenied)
    );
}

#[test]
fn epoch_rotation_clears_the_fence_and_old_grants_stay_refused() {
    let lab = Lab::new("mark-rotation");
    drop(Executor::initialize(anchor(&lab)).unwrap());
    let journal = lab.anchor.journal_dir.join(JOURNAL_FILE);
    let before = fs::read(&journal).unwrap();
    let mut executor = Executor::open(anchor(&lab)).unwrap();
    executor.submit(&lab.request()).unwrap();
    drop(executor);
    private_file(&journal, &before);
    assert_eq!(
        Executor::open(anchor(&lab)).err(),
        Some(ExecutorError::JournalRollback)
    );
    // Rotation: archive the journal directory's contents, re-enroll, initialize.
    let archive = lab.root.join("archive");
    private_dir(&archive);
    for entry in fs::read_dir(&lab.anchor.journal_dir).unwrap() {
        let entry = entry.unwrap();
        fs::rename(entry.path(), archive.join(entry.file_name())).unwrap();
    }
    lab.write_policy(json!({"host_epoch": "epoch_2"}));
    let mut rotated = Executor::initialize(anchor(&lab)).unwrap();
    assert!(mark_text(&lab).contains("\nepoch_2\n0\n"));
    assert_eq!(
        rotated.submit(&lab.request()).err(),
        Some(ExecutorError::BindingDenied),
        "a grant for the old epoch is refused"
    );
}
