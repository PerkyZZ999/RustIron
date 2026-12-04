//! W442 (journal v21, D-053): a site import is a provision whose Recipe step
//! holds the import steps. W457 (v22, D-057): the scrub of an import's
//! leftover secrets. Real SQLite; no host effects.
use crate::support;
use rustiron_contracts::{
    approval::{Hostname, SiteId},
    migration::PhpVersion,
};
use rustiron_journal::{
    Admitted, CertificateIntent, FixtureJournal, ImportFacts, ImportStep, JournalError,
    ProvisionIntent, ProvisionState, ProvisionStep, ScrubIntent, ScrubOrigin, StepState,
};
use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};
use support::*;

#[path = "import/admission.rs"]
mod admission;
#[path = "import/scrub.rs"]
mod scrub;
#[path = "import/static_sites.rs"]
mod static_sites;

/// The exact v21 and v22 tables.
const DDL_V22: [(&str, &str); 4] = [
    (
        "imports",
        "CREATE TABLE imports (operation_id TEXT PRIMARY KEY REFERENCES provisions(operation_id), archive_sha256 TEXT NOT NULL CHECK(length(archive_sha256)=64 AND archive_sha256 NOT GLOB '*[^0-9a-f]*'), manifest_sha256 TEXT NOT NULL CHECK(length(manifest_sha256)=64 AND manifest_sha256 NOT GLOB '*[^0-9a-f]*'), file_entries INTEGER NOT NULL CHECK(file_entries BETWEEN 1 AND 200000), file_bytes INTEGER NOT NULL CHECK(file_bytes>=0), dump_bytes INTEGER NOT NULL CHECK(dump_bytes BETWEEN 0 AND 2147483648), target_php TEXT NOT NULL CHECK(length(target_php) BETWEEN 3 AND 4 AND target_php GLOB '[5-9].[0-9]*' AND substr(target_php,3) NOT GLOB '*[^0-9]*')) STRICT",
    ),
    (
        "import_steps",
        "CREATE TABLE import_steps (operation_id TEXT NOT NULL REFERENCES imports(operation_id), position INTEGER NOT NULL CHECK(position BETWEEN 0 AND 5), state TEXT NOT NULL CHECK(state IN ('intent','done','failed')), PRIMARY KEY(operation_id, position)) STRICT",
    ),
    (
        "import_scrubs",
        "CREATE TABLE import_scrubs (operation_id TEXT PRIMARY KEY, import_operation_id TEXT NOT NULL REFERENCES imports(operation_id), origin TEXT NOT NULL CHECK(origin IN ('failed_step','signed')), idempotency_key TEXT UNIQUE, grant_id TEXT UNIQUE, nonce TEXT UNIQUE, plan_digest TEXT CHECK(plan_digest IS NULL OR (length(plan_digest)=64 AND plan_digest NOT GLOB '*[^0-9a-f]*')), grant_digest TEXT CHECK(grant_digest IS NULL OR (length(grant_digest)=64 AND grant_digest NOT GLOB '*[^0-9a-f]*')), expires_at INTEGER CHECK(expires_at IS NULL OR expires_at>=0), state TEXT NOT NULL CHECK(state IN ('intent','done','failed')), CHECK((origin='failed_step' AND operation_id=import_operation_id AND idempotency_key IS NULL AND grant_id IS NULL AND nonce IS NULL AND plan_digest IS NULL AND grant_digest IS NULL AND expires_at IS NULL) OR (origin='signed' AND operation_id<>import_operation_id AND idempotency_key IS NOT NULL AND grant_id IS NOT NULL AND nonce IS NOT NULL AND plan_digest IS NOT NULL AND grant_digest IS NOT NULL AND expires_at IS NOT NULL))) STRICT",
    ),
    (
        "one_open_scrub",
        "CREATE UNIQUE INDEX one_open_scrub ON import_scrubs(import_operation_id) WHERE state='intent'",
    ),
];

static NEXT: AtomicUsize = AtomicUsize::new(0);
struct State(PathBuf);
impl State {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "ri-import-{}-{}",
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
    fn migrate(&self) -> Result<FixtureJournal, JournalError> {
        FixtureJournal::migrate(&self.0, id("host_fixture"), id("epoch_fixture"))
    }
    fn connection(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.0.join("fixture-journal.sqlite")).unwrap()
    }
    fn sql(&self, sql: &str) {
        self.connection().execute_batch(sql).unwrap();
    }
}
impl Drop for State {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn site(n: u32) -> ProvisionIntent {
    ProvisionIntent {
        operation_id: id(&format!("import_op_{n}")),
        idempotency_key: id(&format!("import_key_{n}")),
        grant_id: id(&format!("import_grant_{n}")),
        nonce: id(&format!("import_nonce_{n}")),
        plan_digest: digest('a'),
        grant_digest: digest('b'),
        host_id: id("host_fixture"),
        host_epoch: id("epoch_fixture"),
        site_id: SiteId::try_from(format!("blog{n}")).unwrap(),
        hostname: Hostname::try_from(format!("blog{n}.example.test")).unwrap(),
        expires_at: time(10000),
    }
}

fn facts() -> ImportFacts {
    ImportFacts {
        archive_sha256: digest('c'),
        manifest_sha256: digest('d'),
        file_entries: 4200,
        file_bytes: 90_000_000,
        dump_bytes: 12_000_000,
        target_php: PhpVersion::try_from("8.2".to_owned()).unwrap(),
        source_hostname: None,
        alias_hostname: None,
    }
}

/// D-070: the facts of an import that serves the site under another name.
fn renamed_facts() -> ImportFacts {
    ImportFacts {
        source_hostname: Some(Hostname::try_from("blog.example.org".to_owned()).unwrap()),
        ..facts()
    }
}

/// Runs the provision steps before Recipe, then begins Recipe.
fn reach_recipe(ledger: &mut FixtureJournal, intent: &ProvisionIntent) {
    for step in &ProvisionStep::ALL[..5] {
        ledger
            .begin_step(&intent.operation_id, *step, "resource")
            .unwrap();
        ledger
            .finish_step(&intent.operation_id, *step, true)
            .unwrap();
    }
    ledger
        .begin_step(&intent.operation_id, ProvisionStep::Recipe, "import_v1")
        .unwrap();
}

/// Fails the import at `failing`, after the steps before it are done.
fn fail_at(ledger: &mut FixtureJournal, intent: &ProvisionIntent, failing: ImportStep) {
    reach_recipe(ledger, intent);
    let op = &intent.operation_id;
    for step in ImportStep::ALL {
        ledger.begin_import_step(op, step).unwrap();
        let done = step != failing;
        ledger.finish_import_step(op, step, done).unwrap();
        if !done {
            return;
        }
    }
}

fn scrub_of(import: &ProvisionIntent, n: u32) -> ScrubIntent {
    ScrubIntent {
        operation_id: id(&format!("scrub_op_{n}")),
        idempotency_key: id(&format!("scrub_key_{n}")),
        grant_id: id(&format!("scrub_grant_{n}")),
        nonce: id(&format!("scrub_nonce_{n}")),
        plan_digest: digest('e'),
        grant_digest: digest('f'),
        host_id: id("host_fixture"),
        host_epoch: id("epoch_fixture"),
        import_operation_id: import.operation_id.clone(),
        site_id: import.site_id.clone(),
        archive_sha256: facts().archive_sha256,
        expires_at: time(10000),
    }
}

/// D-074: the facts of a static site: no database dump.
fn static_facts() -> ImportFacts {
    ImportFacts {
        dump_bytes: 0,
        ..facts()
    }
}

fn finish_import(ledger: &mut FixtureJournal, provision: &ProvisionIntent) {
    reach_recipe(ledger, provision);
    let operation = &provision.operation_id;
    for step in ImportStep::ALL {
        ledger.begin_import_step(operation, step).unwrap();
        ledger.finish_import_step(operation, step, true).unwrap();
    }
    ledger
        .finish_step(operation, ProvisionStep::Recipe, true)
        .unwrap();
    for step in [ProvisionStep::PhpUnits, ProvisionStep::Verify] {
        ledger.begin_step(operation, step, "resource").unwrap();
        ledger.finish_step(operation, step, true).unwrap();
    }
}
