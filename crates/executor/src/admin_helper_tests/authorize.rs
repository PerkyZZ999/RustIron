use rustiron_contracts::{
    Timestamp,
    approval::{Hostname, Sha256Digest, SiteId, SnapshotId},
};
use rustiron_journal::{CaptureIntent, ProbeIntent, ProvisionIntent, StepRecord};
use std::path::PathBuf;

use super::super::*;

#[path = "authorize/jobs.rs"]
mod jobs;
#[path = "authorize/ols.rs"]
mod ols;
#[path = "authorize/peers.rs"]
mod peers;
#[path = "authorize/readopt.rs"]
mod readopt;
#[path = "authorize/recipes.rs"]
mod recipes;
#[path = "authorize/replies.rs"]
mod replies;
#[path = "authorize/steps.rs"]
mod steps;

const EXECUTOR: u32 = 0;

fn id(value: &str) -> Id {
    Id::try_from(value.to_owned()).unwrap()
}
fn digest() -> Sha256Digest {
    Sha256Digest::try_from("a".repeat(64)).unwrap()
}
fn time() -> Timestamp {
    Timestamp::try_from(1000).unwrap()
}
fn site() -> SiteId {
    SiteId::try_from("blog1".to_owned()).unwrap()
}
fn ask(step: AdminStep) -> AdminRequest {
    AdminRequest {
        operation_id: id("op_a"),
        step,
    }
}

fn provision(last: ProvisionStep, state: StepState) -> Provision {
    let position = ProvisionStep::ALL.iter().position(|s| *s == last).unwrap();
    let mut steps: Vec<_> = ProvisionStep::ALL[..=position]
        .iter()
        .map(|step| StepRecord {
            step: *step,
            state: StepState::Done,
            resource: "r".to_owned(),
        })
        .collect();
    steps.last_mut().unwrap().state = state;
    Provision {
        intent: ProvisionIntent {
            operation_id: id("op_a"),
            idempotency_key: id("k"),
            grant_id: id("g"),
            nonce: id("n"),
            plan_digest: digest(),
            grant_digest: digest(),
            host_id: id("h"),
            host_epoch: id("e"),
            site_id: site(),
            hostname: Hostname::try_from("blog1.example.test".to_owned()).unwrap(),
            expires_at: time(),
        },
        state: ProvisionState::Running,
        steps,
    }
}

fn probe(state: ProbeState) -> Probe {
    Probe {
        backup_policy_digest: None,
        intent: ProbeIntent {
            operation_id: id("op_a"),
            idempotency_key: id("k"),
            grant_id: id("g"),
            nonce: id("n"),
            plan_digest: digest(),
            grant_digest: digest(),
            host_id: id("h"),
            host_epoch: id("e"),
            site_id: site(),
            snapshot_id: SnapshotId::try_from("b".repeat(64)).unwrap(),
            probe_account: "rp_00aa11".to_owned(),
            expires_at: time(),
        },
        started_at: time(),
        state,
        receipt: None,
        finished_at: None,
    }
}

fn capture(state: CaptureState) -> Capture {
    Capture {
        backup_policy_digest: None,
        intent: CaptureIntent {
            operation_id: id("op_a"),
            idempotency_key: id("k"),
            grant_id: id("g"),
            nonce: id("n"),
            plan_digest: digest(),
            grant_digest: digest(),
            host_id: id("h"),
            host_epoch: id("e"),
            site_id: site(),
            expires_at: time(),
        },
        started_at: time(),
        state,
        snapshot_id: None,
        finished_at: None,
        method: None,
        retention_days: None,
        files: None,
        bytes: None,
        manifest: None,
        consistency: None,
        unclaimed_snapshot_id: None,
        retention_evidence: None,
        refusal: None,
    }
}

/// W543 (D-089): a restore of `blog1` with one attempt.
fn restore(
    from: rustiron_journal::RestoreFrom,
    attempt: StepState,
    steps: &[(rustiron_journal::RestoreStep, StepState)],
    state: rustiron_journal::RestoreState,
) -> rustiron_journal::SiteRestore {
    rustiron_journal::SiteRestore {
        operation_id: id("op_a"),
        site_id: site(),
        scope: rustiron_contracts::approval::RestoreScope::Database,
        capture_operation_id: id("cap_old"),
        snapshot_id: SnapshotId::try_from("b".repeat(64)).unwrap(),
        manifest_sha256: digest(),
        safety_capture_operation_id: id("cap_safe"),
        attempts: vec![rustiron_journal::RestoreAttempt {
            from,
            state: attempt,
            steps: steps
                .iter()
                .map(|(step, state)| rustiron_journal::RestoreStepRecord {
                    step: *step,
                    state: *state,
                })
                .collect(),
        }],
        state,
    }
}

pub(super) fn ols(state: RecordedState, effect_attempted: bool) -> Operation {
    Operation {
        intent: rustiron_journal::Intent {
            operation_id: id("op_a"),
            idempotency_key: id("k"),
            grant_id: id("g"),
            nonce: id("n"),
            plan_digest: digest(),
            grant_digest: digest(),
            host_id: id("h"),
            host_epoch: id("e"),
            resource_id: id("ols_lab_listener"),
            predecessor_generation: id("r0000000000000001"),
            predecessor_digest: digest(),
            target_generation: id("r0000000000000002"),
            target_digest: digest(),
            expires_at: time(),
            compensation_valid_until: time(),
        },
        state,
        effect_attempted,
        compensation_attempted: state == RecordedState::Compensating,
    }
}

/// W355: an activation whose journaled predecessor is the bootstrap
/// generation.
pub(super) fn bootstrap_ols(state: RecordedState, effect_attempted: bool) -> Operation {
    let mut operation = ols(state, effect_attempted);
    let (generation, digest) = crate::ols::bootstrap_generation();
    operation.intent.predecessor_generation = generation;
    operation.intent.predecessor_digest = digest;
    operation
}

const ROOT_FOR_RELAY: &str = "/srv/sites/rs_blog";

fn relay_snapshot(path: &str) -> crate::capture::CapturedSnapshot {
    let digest = crate::manifest::format::digest_hex(b"x");
    let stream = format!(
        "{{\"path\":\"{path}\",\"kind\":\"file\",\"size\":1,\"sha256\":\"{digest}\",\"mode\":420}}\n{{\"end\":{{\"entries\":1,\"regular_bytes\":1,\"truncated\":false}}}}\n"
    );
    crate::capture::CapturedSnapshot {
        id: "ab".repeat(32),
        files: Some(1),
        bytes: Some(1),
        manifest: crate::manifest::from_worker(
            stream.as_bytes(),
            ROOT_FOR_RELAY,
            &crate::capture::dump_path(ROOT_FOR_RELAY),
        ),
        consistency: rustiron_journal::CaptureConsistency::Matched,
        retention: None,
    }
}

/// W377: a re-adoption row of either form.
fn readoption(state: ReadoptState, site_form: bool) -> rustiron_journal::Readoption {
    use rustiron_contracts::approval::ReadoptForm;
    rustiron_journal::Readoption {
        intent: rustiron_journal::ReadoptionIntent {
            operation_id: id("op_a"),
            idempotency_key: id("k"),
            grant_id: id("g"),
            nonce: id("n"),
            plan_digest: digest(),
            grant_digest: digest(),
            host_id: id("h"),
            host_epoch: id("e"),
            form: if site_form {
                ReadoptForm::Site
            } else {
                ReadoptForm::Generation
            },
            site: site_form.then(|| {
                (
                    site(),
                    Hostname::try_from("blog1.example.test".to_owned()).unwrap(),
                )
            }),
            previous_epoch: id("e0"),
            evidence_sha256: digest(),
            expires_at: time(),
            plan: "{}".to_owned(),
        },
        state,
        facts: None,
        refusal: None,
    }
}

fn status_reply(anchor: TrustAnchor, peer_type: Option<&str>, bytes: &[u8]) -> String {
    let (mut client, server) = std::os::unix::net::UnixStream::pair().unwrap();
    client.write_all(bytes).unwrap();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    Helper::new(anchor, peer_type.map(str::to_owned)).handle(server);
    let mut reply = String::new();
    client.read_to_string(&mut reply).unwrap();
    reply
}
