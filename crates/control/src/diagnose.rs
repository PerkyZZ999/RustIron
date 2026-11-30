//! W465 (P04): read-only diagnoses over the merged host status and the
//! executor's journal observation. A pure function of that document and the
//! time: it runs nothing and changes nothing. Every check ends `ok`, `warn`,
//! `fail`, or `unknown`; an unreadable fact is `unknown` with an action, never
//! a silent pass. Texts are fixed; only identifiers and numbers from the
//! observation appear, so the output stays redacted.

use serde_json::{Value, json};

mod backups;
mod machine;
mod stack;

// W850: the checks moved into the phase modules keep their `diagnose::` paths.
use backups::{backups, certificates, p03_backup_observations, unsettled_captures};
use machine::{
    caddy, clock, database, firewall, postgresql, pressure, selinux, services, ssh, storage,
};
use stack::{app_units, is_proxy, packages, php, proxy, stack, verifier};

/// The output schema.
pub(crate) const SCHEMA: &str = "rustiron-diagnosis/1";

/// D-010: a site's newest succeeded capture may be this old (RPO 24 h plus
/// two hours for the schedule).
const BACKUP_AGE_SECONDS: i64 = 26 * 3600;
/// D-060: fewer than this many seconds before expiry is a finding.
const CERTIFICATE_WARNING_SECONDS: u64 = 14 * 24 * 3600;
/// Log rotation runs daily; two days without a run is a finding.
const LOGROTATE_SECONDS: u64 = 2 * 24 * 3600;

/// D-063 (P06): the reviewed support matrix, shared with the installer
/// preflight.
const SUPPORT_MATRIX: &str = include_str!("../support-matrix.json");

/// Units whose failure stops Rustiron's management or a site's serving.
const CRITICAL_UNITS: [&str; 7] = [
    "lshttpd.service",
    "mariadb.service",
    "rustiron-executor.service",
    "rustiron-admin-helper.service",
    "rustiron-coordinator.service",
    "rustiron-s02-lab-executor.service",
    "chronyd.service",
];

struct Finding {
    check: &'static str,
    state: &'static str,
    owner: &'static str,
    subject: String,
    reason: &'static str,
    action: &'static str,
}

impl Finding {
    fn json(&self) -> Value {
        json!({
            "check": self.check, "state": self.state, "owner": self.owner,
            "subject": self.subject, "reason": self.reason, "action": self.action,
        })
    }
}

fn finding(
    check: &'static str,
    state: &'static str,
    owner: &'static str,
    subject: impl Into<String>,
    reason: &'static str,
    action: &'static str,
) -> Finding {
    Finding {
        check,
        state,
        owner,
        subject: subject.into(),
        reason,
        action,
    }
}

/// Every finding for `merged` (a journal observation whose `machine` is the
/// host status) at Unix time `now`.
pub(crate) fn diagnose(merged: &Value, now: u64) -> Value {
    let matrix = serde_json::from_str(SUPPORT_MATRIX).unwrap_or(Value::Null);
    diagnose_with(merged, now, &matrix)
}

fn diagnose_with(merged: &Value, now: u64, matrix: &Value) -> Value {
    let machine = &merged["machine"];
    let mut out = Vec::new();
    clock(machine, &mut out);
    selinux(machine, &mut out);
    ssh(machine, &mut out);
    firewall(machine, &mut out);
    storage(machine, &mut out);
    pressure(machine, &mut out);
    services(machine, now, &mut out);
    database(machine, &mut out);
    postgresql(machine, &mut out);
    caddy(machine, &mut out);
    packages(machine, &mut out);
    backups(merged, now, &mut out);
    unsettled_captures(merged, now, &mut out);
    p03_backup_observations(merged, now, &mut out);
    certificates(merged, now, &mut out);
    php(merged, &mut out);
    proxy(merged, &mut out);
    app_units(merged, &mut out);
    stack(machine, now, matrix, &mut out);
    verifier(merged, &mut out);
    let worst = ["fail", "unknown", "warn"]
        .into_iter()
        .find(|state| out.iter().any(|finding| finding.state == *state))
        .unwrap_or("ok");
    json!({
        "schema": SCHEMA,
        "observed_at": machine["observed_at"],
        "summary": worst,
        "repairs": "none: diagnoses change nothing",
        "findings": out.iter().map(Finding::json).collect::<Vec<_>>(),
    })
}

/// One line per finding that is not `ok`, then the summary.
/// D-083: the checks whose `warn` also alerts: what Rustiron owns for the
/// owner's sites (backup age, certificates, unsettled captures) and space.
const ALERT_WARN_CHECKS: [&str; 5] = ["backup", "certificate", "capture", "storage", "support"];
/// Longest alert message, so Kuma's mail stays short.
const MAX_ALERT_MESSAGE: usize = 300;

/// D-083 (P05): the Uptime Kuma push query for `diagnosis`. `down` when a
/// finding fails, or warns in one of [`ALERT_WARN_CHECKS`]; the message
/// names those findings (`state check subject`), most severe first, and is
/// percent-encoded. `unknown` findings (facts the unprivileged diagnosis
/// cannot read) do not alert.
pub(crate) fn alert_query(diagnosis: &Value) -> String {
    let empty = Vec::new();
    let findings = diagnosis["findings"].as_array().unwrap_or(&empty);
    let mut alerts: Vec<String> = Vec::new();
    for wanted in ["fail", "warn"] {
        for finding in findings {
            let check = finding["check"].as_str().unwrap_or("unknown");
            let state = finding["state"].as_str().unwrap_or("");
            if state == wanted && (wanted == "fail" || ALERT_WARN_CHECKS.contains(&check)) {
                let subject = finding["subject"].as_str().unwrap_or("");
                alerts.push(format!("{state} {check} {subject}"));
            }
        }
    }
    let (status, message) = if alerts.is_empty() {
        ("up", "ok".to_owned())
    } else {
        let mut message = alerts.join("; ");
        if message.len() > MAX_ALERT_MESSAGE {
            let cut = (0..=MAX_ALERT_MESSAGE)
                .rev()
                .find(|index| message.is_char_boundary(*index))
                .unwrap_or(0);
            message.truncate(cut);
            message.push_str(" ...");
        }
        ("down", message)
    };
    format!("status={status}&msg={}&ping=", percent_encode(&message))
}

/// RFC 3986 unreserved characters stay; every other byte is `%XX`.
fn percent_encode(text: &str) -> String {
    text.bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                (byte as char).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect()
}

pub(crate) fn human(diagnosis: &Value) -> String {
    let mut text = String::new();
    let empty = Vec::new();
    for finding in diagnosis["findings"].as_array().unwrap_or(&empty) {
        if finding["state"] == "ok" {
            continue;
        }
        text.push_str(&format!(
            "{:<7} {:<11} {:<8} {}: {} Action: {}\n",
            finding["state"].as_str().unwrap_or("?").to_uppercase(),
            finding["check"].as_str().unwrap_or("?"),
            finding["owner"].as_str().unwrap_or("?"),
            rustiron_contracts::escape_human(finding["subject"].as_str().unwrap_or("?")),
            finding["reason"].as_str().unwrap_or(""),
            finding["action"].as_str().unwrap_or(""),
        ));
    }
    let count = |state: &str| {
        diagnosis["findings"]
            .as_array()
            .map_or(0, |all| all.iter().filter(|f| f["state"] == state).count())
    };
    text.push_str(&format!(
        "summary: {} ({} ok, {} warn, {} fail, {} unknown). Nothing was changed.\n",
        diagnosis["summary"].as_str().unwrap_or("?"),
        count("ok"),
        count("warn"),
        count("fail"),
        count("unknown")
    ));
    text
}

#[cfg(test)]
mod tests;
