//! Real SQLite/process-lease fixture tests; no grant authority or host effects.
use crate::support;
use rustiron_journal::{Admitted, FixtureJournal, JournalError, RecordedState};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};
use support::*;

#[path = "ledger/history.rs"]
mod history;
#[path = "ledger/intents.rs"]
mod intents;
#[path = "ledger/open.rs"]
mod open;
static NEXT: AtomicUsize = AtomicUsize::new(0);
struct State(PathBuf);
impl State {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "ri-journal-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
    fn init(&self) -> FixtureJournal {
        FixtureJournal::initialize(&self.0, id("host_fixture"), id("epoch_fixture")).unwrap()
    }
    fn open(&self) -> Result<FixtureJournal, JournalError> {
        FixtureJournal::open(&self.0, id("host_fixture"), id("epoch_fixture"))
    }
    fn sql(&self, sql: &str) {
        rusqlite::Connection::open(self.0.join("fixture-journal.sqlite"))
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    }
}
impl Drop for State {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

/// `intent(number)` moving the resource from `from` to `to`.
fn step(number: u32, from: (&str, char), to: (&str, char)) -> rustiron_journal::Intent {
    let mut intent = intent(number);
    intent.predecessor_generation = id(from.0);
    intent.predecessor_digest = digest(from.1);
    intent.target_generation = id(to.0);
    intent.target_digest = digest(to.1);
    intent
}

/// How a recorded operation ends, in the order the executor records it.
#[derive(Clone, Copy, Debug)]
enum End {
    /// Verified activation: the complete target observed.
    Succeeded,
    /// No effect: a refusal after intent records the plan predecessor.
    Refused,
    /// Reconcile of an interrupted operation found the predecessor.
    Reconciled,
    /// The single compensation restored the predecessor.
    Compensated,
}

fn finish(ledger: &mut FixtureJournal, intent: &rustiron_journal::Intent, at: u64, end: End) {
    let operation = &intent.operation_id;
    let predecessor = (
        Some(&intent.predecessor_generation),
        Some(&intent.predecessor_digest),
    );
    ledger.record_intent(intent, time(at)).unwrap();
    let state = match end {
        End::Succeeded => {
            ledger.mark_effect_attempted(operation).unwrap();
            ledger
                .record_observation(
                    operation,
                    Some(&intent.target_generation),
                    Some(&intent.target_digest),
                )
                .unwrap()
                .state
        }
        End::Refused => {
            ledger
                .record_observation(operation, predecessor.0, predecessor.1)
                .unwrap()
                .state
        }
        End::Reconciled => {
            ledger.mark_effect_attempted(operation).unwrap();
            ledger
                .record_observation(operation, predecessor.0, predecessor.1)
                .unwrap()
                .state
        }
        End::Compensated => {
            ledger.mark_effect_attempted(operation).unwrap();
            ledger.record_observation(operation, None, None).unwrap();
            ledger.begin_compensation(operation, time(at)).unwrap();
            ledger
                .record_observation(operation, predecessor.0, predecessor.1)
                .unwrap()
                .state
        }
    };
    let expected = match end {
        End::Succeeded => RecordedState::Succeeded,
        End::Refused | End::Reconciled => RecordedState::Untouched,
        End::Compensated => RecordedState::FailedCompensated,
    };
    assert_eq!(state, expected, "{end:?}");
}
