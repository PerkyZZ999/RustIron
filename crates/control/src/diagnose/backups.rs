//! W850 (item 79): the backup, unsettled capture, P03 backup observation, and certificate checks.

use super::*;

pub(super) fn backups(merged: &Value, now: u64, out: &mut Vec<Finding>) {
    let Some(sites) = merged["sites"].as_array() else {
        out.push(finding(
            "backup",
            "unknown",
            "rustiron",
            "sites",
            "The journal observation is missing.",
            "Run the executor observation and diagnose again with --merge-observation.",
        ));
        return;
    };
    let empty = Vec::new();
    let captures = merged["captures"].as_array().unwrap_or(&empty);
    for site in sites {
        let (Some(id), Some("succeeded")) = (site["site_id"].as_str(), site["state"].as_str())
        else {
            continue;
        };
        if site["ejected"] == true {
            continue;
        }
        // W575 (D-095): Rustiron backs up nothing behind a proxy site.
        if is_proxy(site) {
            continue;
        }
        let newest = captures
            .iter()
            .filter(|capture| capture["site_id"] == id && capture["state"] == "succeeded")
            .filter_map(|capture| capture["finished_at"].as_i64())
            .max();
        let now = i64::try_from(now).unwrap_or(i64::MAX);
        out.push(match newest {
            Some(finished) if now - finished <= BACKUP_AGE_SECONDS => finding(
                "backup",
                "ok",
                "rustiron",
                id,
                "A capture succeeded within the recovery point objective.",
                "None.",
            ),
            Some(_) => finding(
                "backup",
                "warn",
                "rustiron",
                id,
                "The newest succeeded capture is older than 26 hours (D-010 RPO 24 h).",
                "Check the capture schedule and the newest capture's outcome.",
            ),
            None => finding(
                "backup",
                "warn",
                "rustiron",
                id,
                "No capture of this site has succeeded.",
                "Run or schedule a backup_capture for the site.",
            ),
        });
    }
}

/// W505 (W504 observation): a capture still `running` this long after its
/// start is not in progress: its unit has ended (the write unit's runtime is
/// at most 100 s), and the executor waits for a settlement.
pub(super) const UNSETTLED_CAPTURE_SECONDS: i64 = 15 * 60;

/// A capture left `running` (an uncertain outcome) blocks every new capture
/// of the host until an operator settles it, so the RPO is missed.
pub(super) fn unsettled_captures(merged: &Value, now: u64, out: &mut Vec<Finding>) {
    let Some(captures) = merged["captures"].as_array() else {
        return;
    };
    let now = i64::try_from(now).unwrap_or(i64::MAX);
    for capture in captures {
        let (Some("running"), Some(started), Some(operation)) = (
            capture["state"].as_str(),
            capture["started_at"].as_i64(),
            capture["operation_id"].as_str(),
        ) else {
            continue;
        };
        if now - started > UNSETTLED_CAPTURE_SECONDS {
            out.push(finding(
                "capture",
                "fail",
                "rustiron",
                operation,
                "A capture has an uncertain outcome and is not settled. Every new capture is refused until it is.",
                "Stop the admin helper and the executor, then run capture-reconcile for this operation with --settle-unclaimed (capture recovery).",
            ));
        }
    }
}

/// W600 (P04 / P03): read-only backup observations for each served, non-ejected,
/// non-proxy site: newest failed/refused/unclaimed capture attempts, recorded
/// COMPLIANCE object retention lock status (W391/D-079), D-021 consistency
/// labels, and restore-probe failures or incomplete sandbox cleanup.
pub(super) fn p03_backup_observations(merged: &Value, now: u64, out: &mut Vec<Finding>) {
    let Some(sites) = merged["sites"].as_array() else {
        return;
    };
    let empty = Vec::new();
    let captures = merged["captures"].as_array().unwrap_or(&empty);
    let now_i64 = i64::try_from(now).unwrap_or(i64::MAX);

    for site in sites {
        let (Some(id), Some("succeeded")) = (site["site_id"].as_str(), site["state"].as_str())
        else {
            continue;
        };
        if site["ejected"] == true || is_proxy(site) {
            continue;
        }
        // Newest capture attempt for this site (by started_at, breaking ties by order).
        let newest_attempt = captures
            .iter()
            .enumerate()
            .filter(|(_, c)| c["site_id"] == id)
            .max_by_key(|(idx, c)| (c["started_at"].as_i64().unwrap_or(i64::MIN), *idx))
            .map(|(_, c)| c);
        if let Some(latest) = newest_attempt
            && latest["state"] == "failed"
        {
            let op = latest["operation_id"].as_str().unwrap_or("unknown");
            let subject = format!("{id} {op}");
            if latest["refusal"].as_str().is_some_and(|s| !s.is_empty()) {
                out.push(finding(
                    "capture",
                    "fail",
                    "rustiron",
                    subject,
                    "The newest capture was refused by backup or retention policy checks.",
                    "Read the refusal code in the executor observation, verify bucket Object Lock and credentials (page 22), then run a fresh backup_capture.",
                ));
            } else if latest["unclaimed_snapshot_id"]
                .as_str()
                .is_some_and(|s| !s.is_empty())
            {
                out.push(finding(
                    "capture",
                    "warn",
                    "rustiron",
                    subject,
                    "The newest capture settled failed with an unclaimed snapshot (not a backup of record).",
                    "Check store reachability and site quota, review unclaimed snapshots with the retention principal (page 22), then run a fresh backup_capture.",
                ));
            } else {
                out.push(finding(
                    "capture",
                    "warn",
                    "rustiron",
                    subject,
                    "The newest capture attempt failed.",
                    "Inspect the capture unit journal, store reachability, and site quota, then run a fresh backup_capture.",
                ));
            }
        }

        // Newest succeeded capture: retention lock evidence and D-021 consistency.
        let newest_ok = captures
            .iter()
            .enumerate()
            .filter(|(_, c)| c["site_id"] == id && c["state"] == "succeeded")
            .max_by_key(|(idx, c)| (c["finished_at"].as_i64().unwrap_or(i64::MIN), *idx))
            .map(|(_, c)| c);
        if let Some(ok_cap) = newest_ok {
            let retention = &ok_cap["retention"];
            let policy_days = ok_cap["retention_days"].as_u64();
            if retention["status"] == "recorded" {
                let before_days = retention["before_days"].as_u64();
                let after_days = retention["after_days"].as_u64();
                let earliest = retention["earliest_retain_until"].as_i64();
                let degraded = match (before_days, after_days, earliest) {
                    (Some(b), Some(a), Some(until)) => {
                        a < b || policy_days.is_some_and(|d| a < d) || until <= now_i64
                    }
                    _ => true,
                };
                if degraded {
                    out.push(finding(
                        "backup",
                        "warn",
                        "rustiron",
                        format!("{id} retention"),
                        "The newest succeeded capture's recorded COMPLIANCE retention lock is shorter than enrolled days or has expired.",
                        "Verify bucket Object Lock default retention with the retention principal and run `rustiron backup retention-plan` (page 22).",
                    ));
                } else {
                    out.push(finding(
                        "backup",
                        "ok",
                        "rustiron",
                        format!("{id} retention"),
                        "The newest succeeded capture recorded COMPLIANCE object retention covering the enrolled window.",
                        "None.",
                    ));
                }
            } else if policy_days.is_some() {
                out.push(finding(
                    "backup",
                    "unknown",
                    "rustiron",
                    format!("{id} retention"),
                    "Retention days were copied from policy without per-object lock evidence.",
                    "Verify bucket Object Lock configuration and run a product capture with lock checks (page 22).",
                ));
            }

            if ok_cap["consistency"]["label"] == "unmatched" {
                out.push(finding(
                    "backup",
                    "warn",
                    "rustiron",
                    format!("{id} consistency"),
                    "The newest succeeded capture's database dump and file walk were not proven to match (D-021).",
                    "Check site write activity or freeze lock and run backup_capture during a quiet window.",
                ));
            }
        }
    }

    // Restore probe failures and incomplete sandbox cleanup.
    let probes = merged["probes"].as_array().unwrap_or(&empty);
    for probe in probes {
        if probe["state"] == "cleanup_incomplete" {
            let site = probe["site_id"].as_str().unwrap_or("unknown");
            let op = probe["operation_id"].as_str().unwrap_or("unknown");
            out.push(finding(
                "backup",
                "fail",
                "rustiron",
                format!("{site} probe {op}"),
                "A restore probe left sandbox cleanup incomplete.",
                "Finish restore-probe cleanup as root before starting another restore probe.",
            ));
        }
    }
    let mut latest_probe_by_site: std::collections::BTreeMap<&str, (i64, usize, &Value)> =
        std::collections::BTreeMap::new();
    for (idx, probe) in probes.iter().enumerate() {
        let Some(site) = probe["site_id"].as_str() else {
            continue;
        };
        let started = probe["started_at"].as_i64().unwrap_or(i64::MIN);
        let replace = latest_probe_by_site
            .get(site)
            .is_none_or(|(s, i, _)| (started, idx) > (*s, *i));
        if replace {
            latest_probe_by_site.insert(site, (started, idx, probe));
        }
    }
    for (site, (_, _, probe)) in latest_probe_by_site {
        if probe["state"] == "failed" {
            let op = probe["operation_id"].as_str().unwrap_or("unknown");
            out.push(finding(
                "backup",
                "warn",
                "rustiron",
                format!("{site} probe {op}"),
                "The newest restore probe for this site failed.",
                "Inspect the restore probe receipt and verify the snapshot before relying on it for recovery.",
            ));
        }
    }
}

pub(super) fn certificates(merged: &Value, now: u64, out: &mut Vec<Finding>) {
    let empty = Vec::new();
    for served in merged["certificates"].as_array().unwrap_or(&empty) {
        let site = served["site_id"]
            .as_str()
            .unwrap_or("unknown site")
            .to_owned();
        let Some(not_after) = served["not_after"].as_u64() else {
            out.push(finding(
                "certificate",
                "unknown",
                "rustiron",
                site,
                "The certificate's expiry could not be read.",
                "Run the executor observation as an operator.",
            ));
            continue;
        };
        // D-064: an ejected site's certificate is still served, but the
        // operator renews it.
        if served["renewed_by"] == "operator" {
            out.push(if not_after <= now {
                finding(
                    "certificate",
                    "fail",
                    "host",
                    site,
                    "The ejected site's certificate has expired; Rustiron no longer renews it.",
                    "Renew it outside Rustiron, or uninstall Rustiron to hand the files over (D-064).",
                )
            } else if not_after - now < CERTIFICATE_WARNING_SECONDS {
                finding(
                    "certificate",
                    "warn",
                    "host",
                    site,
                    "The ejected site's certificate expires in less than 14 days; Rustiron no longer renews it.",
                    "Renew it outside Rustiron, or uninstall Rustiron to hand the files over (D-064).",
                )
            } else {
                finding(
                    "certificate",
                    "ok",
                    "host",
                    site,
                    "The ejected site's certificate is valid; the operator renews it.",
                    "None.",
                )
            });
            continue;
        }
        out.push(if not_after <= now {
            finding(
                "certificate",
                "fail",
                "rustiron",
                site,
                "The served certificate has expired.",
                "Check the last renewal and sign a new certificate_issue if needed.",
            )
        } else if not_after - now < CERTIFICATE_WARNING_SECONDS
            && served["last_renewal_failed"] == true
        {
            // W473-F1: both facts; the failure says what to read.
            finding(
                "certificate",
                "warn",
                "rustiron",
                site,
                "The served certificate expires in less than 14 days, and the last renewal failed.",
                "Read the admin helper journal for certificate_issue failures; the next attempt waits six hours.",
            )
        } else if not_after - now < CERTIFICATE_WARNING_SECONDS {
            finding(
                "certificate",
                "warn",
                "rustiron",
                site,
                "The served certificate expires in less than 14 days.",
                "Check that renewal runs (executor journal: certificate_renew).",
            )
        } else if served["finding"] == "renewal_failed" || served["last_renewal_failed"] == true {
            finding(
                "certificate",
                "warn",
                "rustiron",
                site,
                "The last renewal failed; the served certificate is unchanged.",
                "Read the admin helper journal for certificate_issue failures.",
            )
        } else {
            finding(
                "certificate",
                "ok",
                "rustiron",
                site,
                "The served certificate is valid.",
                "None.",
            )
        });
    }
}
