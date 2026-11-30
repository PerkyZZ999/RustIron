//! W848 (item 79): the product capture and restore-probe effects and their wire encoding.

use super::*;

/// W356: what the helper runs for a product capture after the bind: the
/// write gate, then design steps 2 to 10 for `site` against the bound
/// projection `policy`. `Err` is a refusal before anything started (the
/// closed gate). `Ok` is the capture outcome line that the executor
/// journals; it is uncertain for every failure from the snapshot worker's
/// start on. Public so the root lab test drives the same code without a
/// journal; it never chooses a path, tag or argument.
pub fn product_capture_effects(
    anchor: &TrustAnchor,
    policy: &rustiron_contracts::approval::ProductBackupPolicy,
    site: &rustiron_contracts::approval::SiteId,
    operation: &Id,
    frozen: bool,
) -> Result<String, ExecutorError> {
    product_capture_effects_for(anchor, policy, site, operation, frozen, None)
}

/// W601 (D-096/P30): as [`product_capture_effects`] with optional app metadata.
pub fn product_capture_effects_for(
    anchor: &TrustAnchor,
    policy: &rustiron_contracts::approval::ProductBackupPolicy,
    site: &rustiron_contracts::approval::SiteId,
    operation: &Id,
    frozen: bool,
    app: Option<&rustiron_journal::AppFacts>,
) -> Result<String, ExecutorError> {
    product_capture_effects_for_app_db(anchor, policy, site, operation, frozen, app, None)
}

/// W658 (D-102 C2): as [`product_capture_effects_for`] with explicit modern app
/// database engine selection (`none`/`sqlite`/`mariadb`/`postgresql_18`).
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is one journaled fact of the step; a struct would only rename them"
)]
pub fn product_capture_effects_for_app_db(
    anchor: &TrustAnchor,
    policy: &rustiron_contracts::approval::ProductBackupPolicy,
    site: &rustiron_contracts::approval::SiteId,
    operation: &Id,
    frozen: bool,
    app: Option<&rustiron_journal::AppFacts>,
    app_database: Option<rustiron_contracts::approval::AppDatabase>,
) -> Result<String, ExecutorError> {
    gate(crate::write_gate::PRODUCT_WRITES_ENABLED)?;
    let layout = SiteLayout::derive(site);
    let outcome = crate::product_capture::capture_site_for_app_db(
        anchor,
        policy,
        site,
        &layout,
        operation,
        frozen,
        app,
        app_database,
    );
    Ok(encode_capture(&outcome))
}

/// Capture outcome as one JSON line.
/// A manifest that would push the reply past [`MAX_ADMIN_REPLY_BYTES`] is
/// dropped: the capture is still reported, only unrecorded (W203).
pub fn encode_capture(outcome: &crate::capture::CaptureOutcome) -> String {
    use crate::capture::CaptureOutcome as O;
    match outcome {
        O::Succeeded(snapshot) => {
            let mut base = serde_json::json!({"outcome": "succeeded",
                "id": snapshot.id, "files": snapshot.files, "bytes": snapshot.bytes,
                "consistency": {"label": snapshot.consistency.label(),
                    "reason": snapshot.consistency.reason()}});
            // W391: at most 1024 object lines; it always fits the reply.
            if let Some(evidence) = &snapshot.retention {
                base["retention"] = crate::retention_evidence::to_relay(evidence);
            }
            let with = snapshot.manifest.as_ref().and_then(|built| {
                let text = std::str::from_utf8(&built.bytes).ok()?;
                let mut value = base.clone();
                value["manifest"] = serde_json::json!({"sha256": built.sha256,
                    "truncated": built.truncated, "text": text});
                let line = value.to_string();
                (line.len() + 4 <= MAX_ADMIN_REPLY_BYTES).then_some(line)
            });
            return with.unwrap_or_else(|| base.to_string());
        }
        O::NotStarted(error) => {
            serde_json::json!({"outcome": "not_started", "error": error.code()})
        }
        O::Uncertain { error, snapshot } => serde_json::json!({"outcome": "uncertain",
            "error": error.code(), "snapshot": snapshot}),
    }
    .to_string()
}

/// Reads a capture reply. Anything unrecognised is uncertain: the helper may
/// have written a snapshot, so it is never read as a known failure.
/// A relayed manifest is re-verified against `root`; a bad one is dropped
/// without changing the outcome.
pub fn decode_capture(payload: &str, root: &str) -> crate::capture::CaptureOutcome {
    decode_capture_for(payload, root, false)
}

/// As [`decode_capture`] for a capture of the frozen recipe (W258) or not: a
/// frozen capture's missing or unknown label reads as `freeze_not_held`,
/// and only a frozen capture may carry that reason.
pub fn decode_capture_for(
    payload: &str,
    root: &str,
    frozen: bool,
) -> crate::capture::CaptureOutcome {
    decode_capture_for_kind(payload, root, frozen, false)
}

/// W601 (D-096/P30): as [`decode_capture_for`] accepting `data/` + SQLite
/// bundle manifests when `is_app` is `true`.
pub fn decode_capture_for_kind(
    payload: &str,
    root: &str,
    frozen: bool,
    is_app: bool,
) -> crate::capture::CaptureOutcome {
    use crate::capture::{CaptureOutcome as O, CapturedSnapshot};
    let uncertain = O::Uncertain {
        error: ExecutorError::Unavailable,
        snapshot: None,
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(payload) else {
        return uncertain;
    };
    let error = value["error"]
        .as_str()
        .and_then(ExecutorError::from_code)
        .unwrap_or(ExecutorError::Unavailable);
    let id = |field: &serde_json::Value| {
        field
            .as_str()
            .filter(|id| id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()))
            .map(str::to_owned)
    };
    match value["outcome"].as_str() {
        Some("succeeded") => match id(&value["id"]) {
            Some(id) => O::Succeeded(CapturedSnapshot {
                retention: crate::retention_evidence::from_relay(&value["retention"], &id),
                id,
                files: value["files"].as_u64(),
                bytes: value["bytes"].as_u64(),
                manifest: relayed(&value["manifest"], root, is_app),
                consistency: relayed_consistency(&value["consistency"], frozen),
            }),
            None => uncertain,
        },
        Some("not_started") => O::NotStarted(error),
        Some("uncertain") => O::Uncertain {
            error,
            snapshot: id(&value["snapshot"]),
        },
        _ => uncertain,
    }
}

/// W252: a relayed label; anything missing or unknown is never `matched`.
pub(super) fn relayed_consistency(
    value: &serde_json::Value,
    frozen: bool,
) -> rustiron_journal::CaptureConsistency {
    use rustiron_journal::{CaptureConsistency as C, UnmatchedReason as R};
    let unknown = if frozen {
        R::FreezeNotHeld
    } else {
        R::MarkerUnavailable
    };
    match (value["label"].as_str(), &value["reason"]) {
        (Some("matched"), serde_json::Value::Null) if value.get("reason").is_some() => C::Matched,
        (Some("unmatched"), reason) if reason == "database_changed" => {
            C::Unmatched(R::DatabaseChanged)
        }
        (Some("unmatched"), reason) if reason == "marker_unavailable" => {
            C::Unmatched(R::MarkerUnavailable)
        }
        _ => C::Unmatched(unknown),
    }
}

pub(super) fn relayed(
    value: &serde_json::Value,
    root: &str,
    is_app: bool,
) -> Option<crate::manifest::Built> {
    let (subdir, dump) = if is_app {
        ("data", crate::app_site::app_bundle_path(root))
    } else {
        ("html", crate::capture::dump_path(root))
    };
    crate::manifest::from_relay_for(
        value["text"].as_str()?.as_bytes().to_vec(),
        value["sha256"].as_str()?,
        value["truncated"].as_bool()?,
        root,
        subdir,
        &dump,
    )
}

pub(super) fn probe_state_name(state: ProbeState) -> &'static str {
    match state {
        ProbeState::Running => "running",
        ProbeState::Passed => "passed",
        ProbeState::Failed => "failed",
        ProbeState::CleanupIncomplete => "cleanup_incomplete",
    }
}

/// Probe receipt and outcome as one JSON line.
pub fn encode_probe(receipt: &serde_json::Value, state: ProbeState) -> String {
    serde_json::json!({"state": probe_state_name(state), "receipt": receipt}).to_string()
}

/// Reads a probe reply; `None` when the outcome is unknown (the probe then
/// stays `running` for the admin cleanup). `running` is never a final state.
pub fn decode_probe(payload: &str) -> Option<(serde_json::Value, ProbeState)> {
    let mut value = serde_json::from_str::<serde_json::Value>(payload).ok()?;
    let state = [
        ProbeState::Passed,
        ProbeState::Failed,
        ProbeState::CleanupIncomplete,
    ]
    .into_iter()
    .find(|state| value["state"].as_str() == Some(probe_state_name(*state)))?;
    let receipt = value.get_mut("receipt")?.take();
    receipt.is_object().then_some((receipt, state))
}

/// The probe result the executor journals for a helper reply. A refusal
/// came before the helper created anything, so the probe is `failed` with
/// nothing to clean (W175: it used to stay `running` and block new probes).
/// An unreadable payload is an unknown outcome: the probe stays `running`
/// for `probe-cleanup`.
pub fn probe_outcome(
    reply: Reply,
    probe_account: &str,
) -> Result<(serde_json::Value, ProbeState), ExecutorError> {
    match reply {
        Reply::Done(payload) => payload
            .as_deref()
            .and_then(decode_probe)
            .ok_or(ExecutorError::Unavailable),
        Reply::Refused(error) => Ok((
            serde_json::json!({
                "receipt_schema": "rustiron-lab-restore-probe/1",
                "probe_account": probe_account,
                "refused": error.code(),
                "note": "the admin helper refused before creating anything; no check is claimed",
                "cleanup": {"status": "complete", "leftover_resources": 0, "removal_failures": 0, "unverified": []},
            }),
            ProbeState::Failed,
        )),
    }
}
