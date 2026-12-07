//! W883 (item 122): the read-only observation of the fixture journal: its operations, provisions, captures, probes, and re-adoptions as JSON.

use super::*;

impl Executor {
    /// Read-only snapshot for display, safe while the service runs: no writer
    /// lease, a single read-only journal connection, and only non-secret policy facts.
    /// It reports what the executor recorded, not a fresh host observation.
    pub fn observe(anchor: &TrustAnchor) -> Result<serde_json::Value, ExecutorError> {
        let loaded = load_state_policy(anchor)?;
        let signer = crate::signer::facts(&loaded.allowed_signers, &loaded.revocations);
        let policy = &loaded.policy;
        let window_seconds = policy
            .blast_radius
            .as_ref()
            .map_or(3600_i64, |limits| limits.window_seconds as i64);
        let now_u64 = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        let (seen, usage) = FixtureJournal::observe_with_authority_usage_as_process_owner(
            &anchor.journal_dir,
            &policy.host_id,
            &policy.host_epoch,
            window_seconds,
            now_u64 as i64,
        )
        .map_err(|error| match error {
            JournalError::Conflict => ExecutorError::IdentityMismatch,
            other => other.into(),
        })?;
        let mut observation =
            observation_json(policy, &seen, crate::packages::query().as_deref(), signer);
        let verifier_matches = crate::signature::check_verifier(&loaded).is_ok();
        if let Some(backup) = loaded.product_backup {
            observation["host"]["product_backup_enrollment"] = serde_json::json!({
                "destination_id": backup.destination_id(),
                "destination_policy_digest": backup.digest(),
            });
        }
        // W464 (D-060): each served certificate and its finding; the key is
        // absent on a host without one, so earlier observations are unchanged.
        if !seen.certificates.is_empty() {
            observation["certificates"] = serde_json::Value::Array(
                seen.certificates
                    .iter()
                    .map(|served| {
                        serde_json::json!({
                            "site_id": served.site_id,
                            "hostname": served.hostname,
                            "certificate_sha256": served.certificate_sha256,
                            "not_after": served.not_after,
                            "finding": certificate_finding(served, now_u64),
                            // W473-F1: `finding` names the most urgent fact;
                            // a failed renewal stays visible beside it.
                            "last_renewal_failed": served.last_renewal_failed,
                            // D-064: who renews it.
                            "renewed_by": if served.ejected { "operator" } else { "rustiron" },
                        })
                    })
                    .collect(),
            );
        }
        // W483-F1 (P06): whether the installed signature verifier still has
        // the enrolled digest. An openssh update replaces it, and then every
        // signed request is refused until the digest is measured again.
        observation["host"]["signature_verifier"] = serde_json::json!({
            "matches_enrollment": verifier_matches,
        });
        // W392: the public receipt key, for the operator's off-host record.
        observation["host"]["receipt_key"] = crate::receipt_key::facts(
            &anchor.policy_dir.join(crate::receipt_key::KEY_DIR),
            anchor.owner_uid,
        );
        // W594 (P23, D-098): durable consumed and remaining authority budget.
        let budget = rustiron_contracts::approval::AuthorityBudgetReport::build(
            policy.blast_radius.clone(),
            usage,
        );
        observation["authority_budget"] =
            serde_json::to_value(&budget).map_err(|_| ExecutorError::Unavailable)?;
        Ok(observation)
    }

    /// D-104 (W779): the closed host summary built directly from the open
    /// journal connection without extra SQLite opens, `rpm`, or DOM roundtrips.
    pub fn host_summary(&self) -> Result<rustiron_contracts::summary::HostSummary, ExecutorError> {
        let loaded = load_state_policy(&self.anchor)?;
        self.check_enrolled_identity(&loaded.policy)?;
        let verifier_matches = crate::signature::check_verifier(&loaded).is_ok();
        let seen = self.journal.host_summary_observation()?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        crate::host_summary::project_direct(&loaded.policy, verifier_matches, &seen, now)
    }
}

/// Capture evidence for display. A running row, or a success without a
/// lowercase 64-hex snapshot id, has no fields. Digests stay out.
pub(super) fn capture_observation_fields(
    capture: &rustiron_journal::ObservedCapture,
) -> serde_json::Value {
    let Some(observed_at) = capture.finished_at else {
        return serde_json::Value::Null;
    };
    if capture.state == "running" {
        return serde_json::Value::Null;
    }
    let succeeded = capture.state == "succeeded"
        && capture.snapshot_id.as_deref().is_some_and(|id| {
            id.len() == 64
                && id
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        });
    if capture.state == "succeeded" && !succeeded {
        return serde_json::Value::Null;
    }
    let mut fields =
        crate::receipt::capture_fields(succeeded, capture.method.is_some(), observed_at);
    // W379: the same label and unclaimed-snapshot wording as the receipt.
    if let Some(label) = crate::observed::capture_consistency(capture)["label"].as_str()
        && let Some(scope) = fields["application_consistency_assessed"]["scope"].as_str()
    {
        fields["application_consistency_assessed"]["scope"] =
            format!("{scope}; database marker label: {label}").into();
    }
    if !crate::observed::unclaimed_snapshot(capture).is_null() {
        crate::receipt::mark_unclaimed_artifacts(&mut fields);
    }
    fields
}

/// Display JSON. Nonces, idempotency keys, grant ids and digests stay out:
/// a viewer needs outcomes, not replay material.
pub(crate) fn provision_step_name(position: i64) -> Option<&'static str> {
    match position {
        0 => Some("account"),
        1 => Some("directories"),
        2 => Some("labels"),
        3 => Some("database"),
        4 => Some("credentials"),
        5 => Some("recipe"),
        6 => Some("phpunits"),
        7 => Some("verify"),
        _ => None,
    }
}

pub(super) fn observation_json(
    policy: &policy::Policy,
    seen: &rustiron_journal::Observation,
    packages: Option<&[crate::packages::Pin]>,
    signer: serde_json::Value,
) -> serde_json::Value {
    use serde_json::json;
    let fields = |receipt: &Option<String>| {
        receipt
            .as_deref()
            .and_then(|text| serde_json::from_str::<serde_json::Value>(text).ok())
            .map_or(serde_json::Value::Null, |value| value["fields"].clone())
    };
    let ejected_sites: HashSet<&str> = seen
        .operations
        .iter()
        .filter(|o| o.state == "succeeded")
        .filter_map(|o| o.ejected_site.as_deref())
        .collect();
    json!({
        "schema": "rustiron-lab-observation/1",
        "limits": [WHOLE_VM_REVERT_LIMIT],
        "host": {
            "host_id": policy.host_id.as_str(),
            "host_epoch": policy.host_epoch.as_str(),
            "issuer": policy.issuer.as_str(),
            "signer_policy_epoch": policy.signer_policy_epoch.as_str(),
            "ols_listener": policy.ols.as_ref().map(|ols| ols.address.clone()),
            "migration_php_versions": policy.migration.as_ref().map(|migration| {
                migration
                    .php_versions
                    .iter()
                    .map(rustiron_contracts::migration::PhpVersion::as_str)
                    .collect::<Vec<_>>()
            }),
            "adopted_sites": policy.ols.as_ref().map(|ols| ols.adopted.iter().map(|site| json!({
                "name": site.name, "hostname": site.hostname,
            })).collect::<Vec<_>>()),
            "backup_destination": policy.backup.as_ref().map(|backup| backup.destination_id.clone()),
            "backup_retention_days": policy.backup.as_ref().and_then(|backup| backup.retention_days),
            // Absent (null) when the rpm query failed: the console shows it as missing.
            "packages": crate::packages::to_json(packages),
            // W364: `not_observed` in the product build, which runs no rpm query.
            "package_source": crate::packages::SOURCE,
            // W233: non-secret signer facts; null when the allowlist shape is unexpected.
            "signer": signer,
        },
        "journal_last_time": seen.last_time,
        "sites": seen.provisions.iter().map(|p| json!({
            "site_id": p.site_id, "hostname": p.hostname, "operation_id": p.operation_id,
            "state": p.state, "steps_done": p.steps_done, "steps_recorded": p.steps_recorded,
            "failed_step": p.failed_step.and_then(provision_step_name),
            "ejected": ejected_sites.contains(p.site_id.as_str()),
            // W379: journal facts only; live quota usage stays in `export SITE`.
            "page_cache": crate::observed::page_cache_state(p),
            "quota": crate::observed::recorded_quota(p),
            // W575 (D-095): a proxy site's loopback ports; empty otherwise.
            "proxy_ports": p.proxy_ports,
            // W591 (P01): an active D-075 static alias hostname, when present.
            "alias_hostname": p.alias_hostname,
            // W598 (D-099): P27 modern app runtime and newest done release, when present.
            "app_runtime": p.app_runtime,
            "app_active_release": p.app_active_release,
        })).collect::<Vec<_>>(),
        "operations": seen.operations.iter().map(|o| {
            let (kind, site) = crate::observed::operation_kind(o);
            json!({
                "operation_id": o.operation_id, "kind": kind,
                "resource_id": o.resource_id, "site_id": site,
                "target_generation": o.target_generation, "state": o.state,
                "effect_attempted": o.effect_attempted, "expires_at": o.expires_at,
            })
        }).collect::<Vec<_>>(),
        "captures": seen.captures.iter().map(|c| json!({
            "operation_id": c.operation_id, "site_id": c.site_id, "state": c.state,
            "snapshot_id": c.snapshot_id, "started_at": c.started_at, "finished_at": c.finished_at,
            "capture_method": c.method,
            "retention_days": c.retention_days,
            "snapshot_files": c.files,
            "snapshot_bytes": c.bytes,
            "manifest": c.manifest_sha256.as_ref().map(|sha| json!({
                "sha256": sha, "entries": c.manifest_entries,
                "regular_bytes": c.manifest_regular_bytes, "truncated": c.manifest_truncated,
            })),
            "fields": capture_observation_fields(c),
            // W379: the receipt's label and the W366 unclaimed snapshot.
            "consistency": crate::observed::capture_consistency(c),
            "unclaimed_snapshot_id": crate::observed::unclaimed_snapshot(c),
            // W391 (v18): the evidence summary and a refused capture's code.
            "retention": crate::retention_evidence::observed_retention(c),
            "refusal": crate::retention_evidence::observed_refusal(c),
        })).collect::<Vec<_>>(),
        "probes": seen.probes.iter().map(|p| json!({
            "operation_id": p.operation_id, "site_id": p.site_id, "snapshot_id": p.snapshot_id,
            "state": p.state, "started_at": p.started_at, "finished_at": p.finished_at,
            "fields": fields(&p.receipt),
            "refusal": crate::observed::probe_refusal(p.receipt.as_deref()),
        })).collect::<Vec<_>>(),
        // W372: re-adoptions beside provisions.
        "readoptions": seen.readoptions.iter().map(|r| json!({
            "operation_id": r.operation_id, "form": r.form, "site_id": r.site_id,
            "state": r.state, "previous_epoch": r.previous_epoch,
            "evidence_sha256": r.evidence_sha256, "refusal": r.refusal, "rule": r.rule,
        })).collect::<Vec<_>>(),
        // W396 (D-045): each admission's recorded digests and signed bytes.
        "admissions": crate::observed::admissions(&seen.admissions),
        "signed_objects": crate::observed::signed_objects(&seen.admissions),
    })
}
