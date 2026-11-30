//! Lab-only root fixture executor. Paths and owner are compiled constants.
//!
//! `rustiron-s02-executor initialize` creates an empty journal once;
//! `migrate` upgrades a valid v3 journal to v4 in place (service stopped);
//! `rustiron-s02-executor serve` binds a fresh socket and serves sequentially.
//! Admin recovery, with the service stopped (the journal writer lock refuses a
//! second process): `status OP`, `reconcile OP` (observe and record only) and
//! `compensate OP` (the single signed restore; `compensate OP --admin-helper`
//! runs its OLS steps through the helper, W370), `provision SITE` (the
//! recorded provision and the resource each step reported, for review) and
//! `quarantine-provision OP` (stop a provision a crash left running; no step
//! outcome is inferred and nothing is undone, W173),
//! `retire-quota SITE` (W335: after the site account is removed, clear the
//! quota its provision journaled for its uid, and read the result back),
//! `quota-readiness` (W335 enrollment check: the sites filesystem has user
//! quota on and enforced; read-only, prints a refusal code otherwise),
//! `ols-status` (the live OLS generation and every drift check, read-only)
//! `export SITE` (one site's ownership manifest, read-only, no secrets),
//! `update-status OP` and `update-reconcile OP --admin-helper` (W518,
//! D-084: an open update's rollback runs again through the admin helper),
//! `update-inventory SITE --admin-helper` (W530, D-087: a site's installed
//! core, plugins, and themes, read only through the admin helper),
//! `quota-status OP` and `quota-reconcile OP --admin-helper` (W535, D-088:
//! an open quota change's limits are set again through the admin helper),
//! `restore-status OP` and `restore-reconcile OP signed|safety
//! --admin-helper` (W543, D-089: an open restore's next attempt restores the
//! signed capture again or the safety capture through the admin helper),
//! `dns-import-status OP` and `dns-import-reconcile OP --admin-helper` (W563,
//! D-091: an open zone import's step runs again through the admin helper),
//! `dns-change-status OP` and `dns-change-reconcile OP --admin-helper` (W565,
//! D-091: an open record change is applied again or settled),
//! `delete-status OP` and `delete-reconcile OP --admin-helper` (W522,
//! D-085: an open deletion's removal runs again through the admin helper),
//! `capture-status OP` and `capture-reconcile OP` (a capture left running:
//! find its tagged snapshot and record the outcome; the product build
//! records only an empty result), `capture-reconcile OP --settle-unclaimed`
//! (W366, product build: the same fresh checks, then a capture with one
//! tagged snapshot is recorded `failed` and the snapshot kept unclaimed;
//! never `succeeded`), `probe-status OP` and
//! `probe-cleanup OP` (remove an interrupted probe's journaled sandbox), and
//! `receipt-export OP` (a portable, self-attested RecoveryReceipt v1 for a
//! finished restore probe, or derived from a finished capture row).
//! `observe` alone runs beside the serving executor: a read-only, non-secret
//! JSON snapshot of the journal and policy for the console.
//! `readopt-status OP` prints a re-adoption (W372): form, state, facts,
//! refusal, previous epoch and evidence digest; `reconcile OP` of a
//! `verifying` re-adoption repeats its read-only observation.
//! `ols-boot-guard` (W381, D-032; the boot unit runs it before `lshttpd`,
//! the admin helper and the executor) points `current` back at the
//! journaled predecessor of an OLS activation whose effect mark is recorded
//! and not settled, or removes it for a bootstrap activation. It records
//! nothing in the journal and never moves the admission mark.
//! `seal-admission-mark` (service stopped) writes the admission high-water
//! mark for a journal that has none for its host/epoch; every open and
//! admission refuses a journal behind that mark (`JOURNAL_ROLLBACK`).
#![warn(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "W672: production code returns errors; tests may unwrap (clippy.toml)"
)]

use std::{path::PathBuf, process::ExitCode};

use std::time::{SystemTime, UNIX_EPOCH};

use rustiron_contracts::{Id, Timestamp, approval::SiteId};
use rustiron_executor::{
    Executor, ExecutorError, TrustAnchor, receipt::capture_receipt, receipt::recovery_receipt,
    serve,
};
use rustiron_journal::{
    Capture, CaptureState, Operation, ProbeState, Provision, ProvisionState, ReadoptState,
    Readoption, RecordedState,
};

const SOCKET: &str = rustiron_executor::layout::EXECUTOR_SOCKET;

fn anchor() -> TrustAnchor {
    TrustAnchor::host()
}

/// W868 (item 110): an operation ID from the command line, refused if malformed.
fn operation_id(raw: &str) -> Result<Id, ExecutorError> {
    Id::try_from(raw.to_owned()).map_err(|_| ExecutorError::InvalidRequest)
}

/// W868: the anchor of an operator command that runs through the admin helper
/// (executor service stopped).
fn helper_anchor() -> TrustAnchor {
    let mut lab = anchor();
    lab.admin_socket = Some(PathBuf::from(rustiron_executor::admin_helper::LAB_SOCKET));
    lab
}

/// W868: `<verb>-status OPERATION`: the stored row's report, or `NOT_ADMITTED`.
fn print_status<R, D: std::fmt::Display>(
    operation: &str,
    read: impl FnOnce(&Executor, &Id) -> Result<Option<R>, ExecutorError>,
    report: impl FnOnce(&R) -> D,
) -> Result<(), ExecutorError> {
    let operation = operation_id(operation)?;
    let row = read(&Executor::open(anchor())?, &operation)?.ok_or(ExecutorError::NotAdmitted)?;
    println!("{}", report(&row));
    Ok(())
}

/// W868: `<verb>-reconcile OPERATION --admin-helper`: the reconciled row's report.
fn print_reconciled<R, D: std::fmt::Display>(
    operation: &str,
    reconcile: impl FnOnce(&mut Executor, &Id) -> Result<R, ExecutorError>,
    report: impl FnOnce(&R) -> D,
) -> Result<(), ExecutorError> {
    let operation = operation_id(operation)?;
    println!(
        "{}",
        report(&reconcile(
            &mut Executor::open(helper_anchor())?,
            &operation
        )?)
    );
    Ok(())
}

fn run() -> Result<(), ExecutorError> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match arguments.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["initialize"] => Executor::initialize(anchor()).map(drop),
        ["migrate"] => Executor::migrate(anchor()),
        ["seal-admission-mark"] => {
            let count = Executor::seal_admission_mark(anchor())?;
            println!("{}", serde_json::json!({ "admission_mark": count }));
            Ok(())
        }
        ["serve"] => {
            let mut executor = Executor::open(anchor())?;
            let listener = serve::bind(std::path::Path::new(SOCKET), 0)?;
            serve::serve(&mut executor, &listener)
        }
        ["serve", "--admin-helper"] => {
            let lab = helper_anchor();
            let mut executor = Executor::open(lab)?;
            let listener = serve::bind(std::path::Path::new(SOCKET), 0)?;
            serve::serve(&mut executor, &listener)
        }
        ["reconcile", operation, "--admin-helper"] => {
            // Lab (W200): the OLS reload and probes go through the helper,
            // which accepts only a peer in the executor domain.
            let operation = operation_id(operation)?;
            let lab = helper_anchor();
            let mut executor = Executor::open(lab)?;
            if executor.readoption_status(&operation)?.is_some() {
                println!(
                    "{}",
                    readopt_report(&executor.reconcile_readoption(&operation)?)
                );
                return Ok(());
            }
            print_operation(&executor.reconcile(&operation)?);
            Ok(())
        }
        ["readopt-status", operation] => {
            print_status(operation, Executor::readoption_status, readopt_report)
        }
        ["compensate", operation, "--admin-helper"] => {
            // W370: the single signed restore of an OLS operation through the
            // helper (reload, probes, and the page-cache removal of a
            // page-cache change); the executor domain runs none of them.
            let operation = operation_id(operation)?;
            let lab = helper_anchor();
            print_operation(&Executor::open(lab)?.compensate(&operation, now())?);
            Ok(())
        }
        [command @ ("status" | "reconcile" | "compensate"), operation] => {
            let operation = operation_id(operation)?;
            let mut executor = Executor::open(anchor())?;
            if command == "reconcile" && executor.readoption_status(&operation)?.is_some() {
                println!(
                    "{}",
                    readopt_report(&executor.reconcile_readoption(&operation)?)
                );
                return Ok(());
            }
            let result = match command {
                "status" => executor
                    .status(&operation)?
                    .ok_or(ExecutorError::NotAdmitted)?,
                "reconcile" => executor.reconcile(&operation)?,
                _ => executor.compensate(&operation, now())?,
            };
            print_operation(&result);
            Ok(())
        }
        ["observe"] => {
            println!("{}", Executor::observe(&anchor())?);
            Ok(())
        }
        ["ols-boot-guard"] => {
            // W381 (D-032): one JSON line; a failed change exits 2.
            let report = Executor::ols_boot_guard(anchor());
            println!("{}", report.json());
            if report.failed() {
                return Err(ExecutorError::StepFailed);
            }
            Ok(())
        }
        ["ols-status", ref flags @ ..] if flags.is_empty() || flags == ["--admin-helper"] => {
            let mut lab = anchor();
            if !flags.is_empty() {
                // W202: the helper accepts only a peer in the executor domain.
                lab.admin_socket = Some(PathBuf::from(rustiron_executor::admin_helper::LAB_SOCKET));
            }
            let executor = Executor::open(lab)?;
            let (current, (id, digest), drift) = executor.ols_status()?;
            let established_by = executor.ols_established_by()?;
            // W355: with no `current` the generation shown is the bootstrap
            // predecessor a first config_activate plan must name.
            println!(
                "{}",
                serde_json::json!({
                    "current": current.as_ref().map(|(id, _)| id.as_str()),
                    "generation": id.as_str(),
                    "digest": digest.as_str(),
                    "content_addressed": drift.content_addressed,
                    "explained_by_journal": drift.explained,
                    "parent_reviewed": drift.parent_reviewed,
                    "webadmin_closed": drift.webadmin_closed,
                    "adopted_vhosts_pinned": drift.adopted_vhosts_pinned,
                    "page_cache_ols_tested": drift.page_cache_ols_tested,
                    "established_by": established_by,
                    "clean": drift.clean(),
                })
            );
            Ok(())
        }
        [
            command @ ("capture-status" | "capture-reconcile"),
            operation,
            ref flags @ ..,
        ] if flags.is_empty()
            || (command == "capture-reconcile" && flags == ["--settle-unclaimed"]) =>
        {
            let operation = operation_id(operation)?;
            let mut executor = Executor::open(anchor())?;
            let capture = if command == "capture-status" {
                executor
                    .capture_status(&operation)?
                    .ok_or(ExecutorError::NotAdmitted)?
            } else if flags.is_empty() {
                executor.reconcile_capture(&operation)?
            } else {
                // W366: settle a tagged snapshot as unclaimed; never success.
                executor.settle_capture_unclaimed(&operation)?
            };
            println!("{}", capture_report(&capture));
            Ok(())
        }
        // W518-F2 (D-084): an update's status, or the operator's reconcile of
        // an open update through the admin helper (executor service stopped).
        ["update-status", operation] => {
            print_status(operation, Executor::update_status, update_report)
        }
        ["update-reconcile", operation, "--admin-helper"] => {
            print_reconciled(operation, Executor::reconcile_update, update_report)
        }
        // W530 (D-087): a site's installed versions, read only, through the
        // admin helper (executor service stopped).
        ["update-inventory", site, "--admin-helper"] => {
            let site = rustiron_contracts::approval::SiteId::try_from((*site).to_owned())
                .map_err(|_| ExecutorError::InvalidRequest)?;
            let lab = helper_anchor();
            println!("{}", Executor::open(lab)?.update_inventory(&site)?);
            Ok(())
        }
        // W543 (D-089): a restore's status, or the operator's reconcile of
        // an open restore through the admin helper (executor service
        // stopped): the next attempt restores the signed capture again or
        // the safety capture.
        ["restore-status", operation] => {
            print_status(operation, Executor::site_restore_status, restore_report)
        }
        ["restore-reconcile", operation, from, "--admin-helper"] => {
            let operation = operation_id(operation)?;
            let from = match from {
                "signed" => rustiron_journal::RestoreFrom::Signed,
                "safety" => rustiron_journal::RestoreFrom::Safety,
                _ => return Err(ExecutorError::InvalidRequest),
            };
            let lab = helper_anchor();
            let mut executor = Executor::open(lab)?;
            let outcome = executor.reconcile_restore(&operation, from);
            // The stored restore is printed after a failed step too.
            if let Some(restore) = executor.site_restore_status(&operation)? {
                println!("{}", restore_report(&restore));
            }
            outcome.map(drop)
        }
        // W563 (D-091): a zone import's status, or the operator's reconcile
        // of an import left open through the admin helper (executor service
        // stopped). The helper refuses before any effect when the zone is
        // already on the server, so a reconcile then records `failed`.
        ["dns-import-status", operation] => {
            print_status(operation, Executor::dns_import_status, dns_import_report)
        }
        ["dns-import-reconcile", operation, "--admin-helper"] => {
            let operation = operation_id(operation)?;
            let lab = helper_anchor();
            let mut executor = Executor::open(lab)?;
            let outcome = executor.reconcile_dns_import(&operation);
            if let Some(import) = executor.dns_import_status(&operation)? {
                println!("{}", dns_import_report(&import));
            }
            outcome.map(drop)
        }
        // W565 (D-091): a record change's status, or the operator's
        // reconcile of a change left open through the admin helper (executor
        // service stopped): it settles `done` only when every set already is
        // the intended one or the change applies again over the sets read
        // before intent.
        ["dns-change-status", operation] => {
            print_status(operation, Executor::dns_change_status, dns_change_report)
        }
        ["dns-change-reconcile", operation, "--admin-helper"] => {
            let operation = operation_id(operation)?;
            let lab = helper_anchor();
            let mut executor = Executor::open(lab)?;
            let outcome = executor.reconcile_dns_change(&operation);
            if let Some(change) = executor.dns_change_status(&operation)? {
                println!("{}", dns_change_report(&change));
            }
            outcome.map(drop)
        }
        // W535 (D-088): a quota change's status, or the operator's reconcile
        // of an open change through the admin helper (executor service
        // stopped).
        ["quota-status", operation] => print_status(
            operation,
            Executor::quota_change_status,
            quota_change_report,
        ),
        ["quota-reconcile", operation, "--admin-helper"] => print_reconciled(
            operation,
            Executor::reconcile_quota_change,
            quota_change_report,
        ),
        // W609 (D-100): a credential rotation's status, or the operator's
        // reconcile of an unresolved (`intent` / `needs_attention`) rotation
        // through the admin helper (executor service stopped).
        ["credential-rotate-status", operation] => print_status(
            operation,
            Executor::credential_rotation_status,
            credential_rotate_report,
        ),
        [
            "credential-rotate-reconcile",
            operation,
            outcome,
            "--admin-helper",
        ] => {
            let operation = operation_id(operation)?;
            let outcome = match outcome {
                "done" => rustiron_journal::CredentialRotateState::Done,
                "failed_compensated" => rustiron_journal::CredentialRotateState::FailedCompensated,
                "failed" => rustiron_journal::CredentialRotateState::Failed,
                _ => return Err(ExecutorError::InvalidRequest),
            };
            let lab = helper_anchor();
            println!(
                "{}",
                credential_rotate_report(
                    &Executor::open(lab)?.reconcile_credential_rotation(&operation, outcome)?
                )
            );
            Ok(())
        }
        // W522 (D-085): a deletion's status, or the operator's reconcile of
        // an open deletion through the admin helper (executor service
        // stopped).
        ["delete-status", operation] => {
            print_status(operation, Executor::deletion_status, deletion_report)
        }
        ["delete-reconcile", operation, "--admin-helper"] => {
            print_reconciled(operation, Executor::reconcile_deletion, deletion_report)
        }
        [command @ ("probe-status" | "probe-cleanup"), operation] => {
            let operation = operation_id(operation)?;
            let mut executor = Executor::open(anchor())?;
            let probe = if command == "probe-status" {
                executor
                    .probe_status(&operation)?
                    .ok_or(ExecutorError::NotAdmitted)?
            } else {
                executor.cleanup_probe(&operation)?
            };
            let state = match probe.state {
                ProbeState::Running => "running",
                ProbeState::Passed => "passed",
                ProbeState::Failed => "failed",
                ProbeState::CleanupIncomplete => "cleanup_incomplete",
            };
            let receipt: serde_json::Value = probe
                .receipt
                .as_deref()
                .and_then(|text| serde_json::from_str(text).ok())
                .unwrap_or(serde_json::Value::Null);
            println!(
                "{}",
                serde_json::json!({
                    "operation_id": probe.intent.operation_id.as_str(),
                    "site_id": probe.intent.site_id.as_str(),
                    "probe_account": probe.intent.probe_account,
                    "state": state,
                    "receipt": receipt,
                })
            );
            Ok(())
        }
        ["receipt-export", operation] => {
            let operation = operation_id(operation)?;
            let executor = Executor::open(anchor())?;
            if let Some(probe) = executor.probe_status(&operation)? {
                let receipt: serde_json::Value = probe
                    .receipt
                    .as_deref()
                    .and_then(|text| serde_json::from_str(text).ok())
                    .ok_or(ExecutorError::NotAdmitted)?;
                let document = recovery_receipt(&probe, receipt)?;
                println!(
                    "{}",
                    rustiron_executor::receipt_key::sign(&anchor(), document)?
                );
                return Ok(());
            }
            let capture = executor
                .capture_status(&operation)?
                .ok_or(ExecutorError::NotAdmitted)?;
            let document = capture_receipt(&capture)?;
            println!(
                "{}",
                rustiron_executor::receipt_key::sign(&anchor(), document)?
            );
            Ok(())
        }
        ["export", site] => {
            let site =
                SiteId::try_from(site.to_owned()).map_err(|_| ExecutorError::InvalidRequest)?;
            println!("{}", Executor::open(anchor())?.export_site(&site)?);
            Ok(())
        }
        ["provision", site] => {
            let site =
                SiteId::try_from(site.to_owned()).map_err(|_| ExecutorError::InvalidRequest)?;
            let provision = Executor::open(anchor())?
                .provision_for_site(&site)?
                .ok_or(ExecutorError::NotAdmitted)?;
            println!("{}", provision_report(&provision));
            Ok(())
        }
        ["retire-quota", site] => {
            let site =
                SiteId::try_from(site.to_owned()).map_err(|_| ExecutorError::InvalidRequest)?;
            println!("{}", Executor::open(anchor())?.retire_site_quota(&site)?);
            Ok(())
        }
        // W550 (D-091): the `pdns.conf` that the enrolled `dns` section
        // renders, for review. Read only.
        ["dns-config"] => {
            print!("{}", rustiron_executor::dns_config(&anchor())?);
            Ok(())
        }
        ["quota-readiness"] => {
            let (report, ready) = rustiron_executor::quota::host_readiness();
            println!("{report}");
            if ready {
                Ok(())
            } else {
                Err(ExecutorError::QuotaUnavailable)
            }
        }
        // W462: settle an issuance left `intent` by a lost helper reply.
        ["fail-certificate", operation] => {
            let operation = operation_id(operation)?;
            let row = Executor::open(anchor())?.fail_certificate(&operation)?;
            println!(
                "{}",
                serde_json::json!({ "operation_id": row.intent.operation_id.as_str(), "state": "failed" })
            );
            Ok(())
        }
        ["quarantine-provision", operation] => {
            let operation = operation_id(operation)?;
            let provision = Executor::open(anchor())?.quarantine_provision(&operation)?;
            println!("{}", provision_report(&provision));
            Ok(())
        }
        _ => Err(ExecutorError::InvalidRequest),
    }
}

/// W518: one JSON line for `update-status` and `update-reconcile`.
fn update_report(update: &rustiron_journal::SiteUpdate) -> String {
    let step_state = |state: rustiron_journal::StepState| match state {
        rustiron_journal::StepState::Intent => "intent",
        rustiron_journal::StepState::Done => "done",
        rustiron_journal::StepState::Failed => "failed",
    };
    serde_json::json!({
        "operation_id": update.operation_id.as_str(),
        "site_id": update.site_id.as_str(),
        "state": match update.state {
            rustiron_journal::UpdateState::Intent => "intent",
            rustiron_journal::UpdateState::Done => "done",
            rustiron_journal::UpdateState::RolledBack => "rolled_back",
        },
        "steps": update.steps.iter().map(|record| serde_json::json!({
            "step": format!("{:?}", record.step).to_lowercase(),
            "state": step_state(record.state),
        })).collect::<Vec<_>>(),
        "rollback": update.rollback.map(step_state),
    })
    .to_string()
}

/// W543: one JSON line for `restore-status` and `restore-reconcile`.
fn restore_report(restore: &rustiron_journal::SiteRestore) -> String {
    let state = |state| match state {
        rustiron_journal::StepState::Intent => "intent",
        rustiron_journal::StepState::Done => "done",
        rustiron_journal::StepState::Failed => "failed",
    };
    serde_json::json!({
        "operation_id": restore.operation_id.as_str(),
        "site_id": restore.site_id.as_str(),
        "scope": restore.scope.as_str(),
        "capture_operation_id": restore.capture_operation_id.as_str(),
        "safety_capture_operation_id": restore.safety_capture_operation_id.as_str(),
        "attempts": restore.attempts.iter().map(|attempt| serde_json::json!({
            "from": attempt.from.as_str(),
            "state": state(attempt.state),
            "steps": attempt.steps.iter().map(|record| format!(
                "{}:{}", record.step.as_str(), state(record.state)
            )).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "state": match restore.state {
            rustiron_journal::RestoreState::Intent => "intent",
            rustiron_journal::RestoreState::Done => "done",
            rustiron_journal::RestoreState::Reverted => "reverted",
        },
    })
    .to_string()
}

/// W535: one JSON line for `quota-status` and `quota-reconcile`.
/// W563: one JSON line for `dns-import-status` and `dns-import-reconcile`.
fn dns_import_report(import: &rustiron_journal::DnsImport) -> String {
    serde_json::json!({
        "operation_id": import.operation_id.as_str(),
        "zone": import.zone.as_str(),
        "zone_sha256": import.zone_sha256.as_str(),
        "record_sets": import.record_sets,
        "state": match import.state {
            rustiron_journal::StepState::Intent => "intent",
            rustiron_journal::StepState::Done => "done",
            rustiron_journal::StepState::Failed => "failed",
        },
    })
    .to_string()
}

/// W565: one JSON line for `dns-change-status` and `dns-change-reconcile`.
fn dns_change_report(change: &rustiron_journal::DnsChange) -> String {
    let state = |state| match state {
        rustiron_journal::StepState::Intent => "intent",
        rustiron_journal::StepState::Done => "done",
        rustiron_journal::StepState::Failed => "failed",
    };
    serde_json::json!({
        "operation_id": change.operation_id.as_str(),
        "zone": change.zone.as_str(),
        "state": state(change.state),
        "sets": change.sets.iter().map(|set| serde_json::json!({
            "owner": set.owner,
            "type": set.kind.as_str(),
            "before": set.before,
            "after": set.after,
        })).collect::<Vec<_>>(),
    })
    .to_string()
}

fn quota_change_report(change: &rustiron_journal::QuotaChange) -> String {
    serde_json::json!({
        "operation_id": change.operation_id.as_str(),
        "site_id": change.site_id.as_str(),
        "block_hard_kib": change.block_hard_kib,
        "inode_hard": change.inode_hard,
        "state": match change.state {
            rustiron_journal::StepState::Intent => "intent",
            rustiron_journal::StepState::Done => "done",
            rustiron_journal::StepState::Failed => "failed",
        },
    })
    .to_string()
}

/// W609: one JSON line for `credential-rotate-status` and `credential-rotate-reconcile`.
fn credential_rotate_report(row: &rustiron_journal::CredentialRotation) -> String {
    serde_json::json!({
        "operation_id": row.operation_id.as_str(),
        "site_id": row.site_id.as_str(),
        "hostname": row.hostname.as_str(),
        "target": row.target.as_str(),
        "state": row.state.as_str(),
    })
    .to_string()
}

/// W522: one JSON line for `delete-status` and `delete-reconcile`.
fn deletion_report(deletion: &rustiron_journal::Deletion) -> String {
    serde_json::json!({
        "operation_id": deletion.operation_id.as_str(),
        "site_id": deletion.site_id.as_str(),
        "provision_operation_id": deletion.provision_operation_id.as_str(),
        "capture_operation_id": deletion.capture_operation_id.as_ref().map(rustiron_contracts::Id::as_str),
        "state": match deletion.state {
            rustiron_journal::StepState::Intent => "intent",
            rustiron_journal::StepState::Done => "done",
            rustiron_journal::StepState::Failed => "failed",
        },
    })
    .to_string()
}

/// One JSON line for `capture-status` and `capture-reconcile`.
fn capture_report(capture: &Capture) -> serde_json::Value {
    let state = match capture.state {
        CaptureState::Running => "running",
        CaptureState::Succeeded => "succeeded",
        CaptureState::Failed => "failed",
    };
    serde_json::json!({
        "operation_id": capture.intent.operation_id.as_str(),
        "site_id": capture.intent.site_id.as_str(),
        "state": state,
        "snapshot_id": capture.snapshot_id,
        "unclaimed_snapshot_id": capture.unclaimed_snapshot_id,
        "capture_method": capture.method.map(rustiron_journal::CaptureMethod::as_str),
        "retention_days": capture.retention_days,
        "started_at": capture.started_at.get(),
        "finished_at": capture.finished_at.map(rustiron_contracts::Timestamp::get),
        "manifest": capture.manifest.as_ref().map(|m| serde_json::json!({
            "sha256": m.sha256, "entries": m.entries,
            "regular_bytes": m.regular_bytes, "truncated": m.truncated})),
        "destination": "local-PC lab destination (not independent off-host)",
    })
}

/// One JSON line; resources are bounded executor-written descriptions.
fn provision_report(provision: &Provision) -> serde_json::Value {
    let state = match provision.state {
        ProvisionState::Running => "running",
        ProvisionState::Succeeded => "succeeded",
        ProvisionState::Quarantined => "quarantined",
        ProvisionState::Adopted => "adopted",
        ProvisionState::Deleted => "deleted",
    };
    let steps: Vec<_> = provision
        .steps
        .iter()
        .map(|step| {
            serde_json::json!({
                "step": format!("{:?}", step.step).to_lowercase(),
                "state": format!("{:?}", step.state).to_lowercase(),
                "resource": step.resource,
            })
        })
        .collect();
    serde_json::json!({
        "operation_id": provision.intent.operation_id.as_str(),
        "site_id": provision.intent.site_id.as_str(),
        "state": state,
        "steps": steps,
    })
}

/// One JSON line for `readopt-status` and the reconcile of a re-adoption.
fn readopt_report(row: &Readoption) -> serde_json::Value {
    let state = match row.state {
        ReadoptState::Verifying => "verifying",
        ReadoptState::Adopted => "adopted",
        ReadoptState::Refused => "refused",
    };
    let facts: serde_json::Value = row
        .facts
        .as_deref()
        .and_then(|text| serde_json::from_str(text).ok())
        .unwrap_or(serde_json::Value::Null);
    serde_json::json!({
        "operation_id": row.intent.operation_id.as_str(),
        "form": row.intent.form.as_str(),
        "site_id": row.intent.site.as_ref().map(|(site, _)| site.as_str()),
        "hostname": row.intent.site.as_ref().map(|(_, hostname)| hostname.as_str()),
        "state": state,
        "facts": facts,
        "refusal": row.refusal.as_ref().map(|(code, rule)| serde_json::json!({"code": code, "rule": rule})),
        "previous_epoch": row.intent.previous_epoch.as_str(),
        "evidence_sha256": row.intent.evidence_sha256.as_str(),
        "plan_sha256": row.intent.plan_digest.as_str(),
    })
}

fn now() -> Option<Timestamp> {
    let seconds = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    Timestamp::try_from(seconds).ok()
}

fn print_operation(operation: &Operation) {
    let state = match operation.state {
        RecordedState::Intent => "intent",
        RecordedState::Succeeded => "succeeded",
        RecordedState::Untouched => "untouched",
        RecordedState::NeedsAttention => "needs_attention",
        RecordedState::Compensating => "compensating",
        RecordedState::FailedCompensated => "failed_compensated",
    };
    println!(
        "{{\"operation_id\":\"{}\",\"state\":\"{}\",\"effect_attempted\":{},\"compensation_attempted\":{}}}",
        operation.intent.operation_id.as_str(),
        state,
        operation.effect_attempted,
        operation.compensation_attempted
    );
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!(
                "{{\"scope\":\"s02_lab_executor\",\"error\":\"{}\"}}",
                error.code()
            );
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
#[path = "main_tests.rs"]
mod tests;
