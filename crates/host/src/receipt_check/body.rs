use std::collections::BTreeSet;

use serde_json::Value;

const FIELDS: [&str; 7] = [
    "artifacts_complete",
    "repository_integrity_checked",
    "decryption_tested",
    "application_consistency_assessed",
    "restored_in_isolation",
    "health_checks_passed",
    "independent_copy_confirmed",
];
const AGGREGATES: [&str; 5] = ["healthy", "backup_healthy", "overall", "verdict", "ok"];
// The lock reader allows the store clock skew permitted by the SigV4 profile.
const STORE_SKEW_SECONDS: u128 = 15 * 60;

pub(super) fn check(body: &Value, problems: &mut Vec<String>) {
    if body["receipt_schema"] != "rustiron-recovery-receipt/1" {
        problems.push("unknown receipt_schema".into());
    }
    check_fields(&body["fields"], problems);
    for name in AGGREGATES {
        if body.get(name).is_some() {
            problems.push(format!("aggregate verdict '{name}' is not allowed"));
        }
    }
    if body["attester"]["kind"] != "local_executor_self_attested" {
        problems.push("attester must be labelled local_executor_self_attested".into());
    }
    if !stated(&body["limitations"]) {
        problems.push("limitations must be stated".into());
    }
    if let Some(unclaimed) = body.get("unclaimed_snapshot")
        && !unclaimed_ok(body, unclaimed)
    {
        problems.push(
            "unclaimed_snapshot needs a failed capture without a snapshot, a 64 lowercase hex id, claimed false and a scope".into(),
        );
    }
    if body["retention"].is_object() && !retention_ok(body) {
        problems.push(
            "retention evidence needs a succeeded capture, passed before and after checks, and one COMPLIANCE version per object that names the snapshot once and covers the days".into(),
        );
    }
    if let Some(refusal) = body.get("refusal")
        && !refusal_ok(body, refusal)
    {
        problems.push(
            "refusal needs a failed capture without a snapshot and a code of 1 to 64 characters A-Z, 0-9 and _".into(),
        );
    }
}

pub(super) fn statuses(body: &Value) -> String {
    FIELDS
        .iter()
        .filter_map(|name| {
            body["fields"][*name]["status"]
                .as_str()
                .map(|status| format!("{name}={status}"))
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn check_fields(fields: &Value, problems: &mut Vec<String>) {
    if !has_keys(fields, &FIELDS) {
        problems.push("the seven fields are not exactly present".into());
        return;
    }
    for name in FIELDS {
        let entry = &fields[name];
        if !matches!(
            entry["status"].as_str(),
            Some("pass" | "fail" | "unknown" | "not_run")
        ) || !stated(&entry["scope"])
        {
            problems.push(format!("{name}: needs an allowed status and a scope"));
            continue;
        }
        if let Some(observed) = entry.get("observed_at")
            && observed.as_u64().is_none()
        {
            problems.push(format!(
                "{name}: observed_at must be a non-negative integer"
            ));
        }
        if let Some(references) = entry.get("evidence_refs")
            && !strings(references, true)
        {
            problems.push(format!(
                "{name}: evidence_refs must be an array of non-empty strings"
            ));
        }
        if let Some(limitations) = entry.get("limitations")
            && !strings(limitations, false)
        {
            problems.push(format!("{name}: limitations must be non-empty strings"));
        }
    }
}

fn has_keys(value: &Value, keys: &[&str]) -> bool {
    value.as_object().is_some_and(|map| {
        map.len() == keys.len() && keys.iter().all(|name| map.contains_key(*name))
    })
}

fn stated(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_u64().is_some_and(|number| number != 0),
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(members) => !members.is_empty(),
    }
}

fn strings(value: &Value, allow_empty_array: bool) -> bool {
    value.as_array().is_some_and(|items| {
        (allow_empty_array || !items.is_empty())
            && items
                .iter()
                .all(|item| item.as_str().is_some_and(|text| !text.is_empty()))
    })
}

fn hash(value: &Value) -> Option<&str> {
    value.as_str().filter(|text| {
        text.len() == 64
            && text
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    })
}

fn failed_without_snapshot(body: &Value) -> bool {
    body["operation"]["state"] == "failed" && body["snapshot_id"].is_null()
}

fn unclaimed_ok(body: &Value, unclaimed: &Value) -> bool {
    failed_without_snapshot(body)
        && hash(&unclaimed["snapshot_id"]).is_some()
        && unclaimed["claimed"] == false
        && stated(&unclaimed["scope"])
}

fn refusal_ok(body: &Value, refusal: &Value) -> bool {
    failed_without_snapshot(body)
        && body.get("unclaimed_snapshot").is_none()
        && refusal.as_str().is_some_and(|code| {
            (1..=64).contains(&code.len())
                && code
                    .bytes()
                    .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
        })
}

fn retention_ok(body: &Value) -> bool {
    let retention = &body["retention"];
    if retention["status"] == "not_recorded" {
        return retention.get("checks").is_none() && retention.get("objects").is_none();
    }
    let (Some(snapshot), Some(started), Some(days), Some(objects)) = (
        hash(&body["snapshot_id"]),
        body["operation"]["started_at"].as_u64(),
        retention["days"].as_u64(),
        retention["objects"].as_array(),
    ) else {
        return false;
    };
    if retention["status"] != "recorded"
        || body["operation"]["state"] != "succeeded"
        || !(1..=3650).contains(&days)
        || !(1..=1024).contains(&objects.len())
        || !stated(&retention["scope"])
        || !retention_checks_ok(&retention["checks"], days)
    {
        return false;
    }
    let earliest = u128::from(started) + u128::from(days) * 86_400 - STORE_SKEW_SECONDS;
    retention_objects_ok(objects, snapshot, earliest)
}

fn retention_checks_ok(checks: &Value, days: u64) -> bool {
    has_keys(checks, &["before", "after"])
        && ["before", "after"].into_iter().all(|name| {
            let check = &checks[name];
            check["result"] == "passed"
                && check["versioning"] == "Enabled"
                && check["default_mode"] == "COMPLIANCE"
                && check["default_days"]
                    .as_u64()
                    .is_some_and(|default_days| default_days >= days)
        })
}

fn retention_objects_ok(objects: &[Value], snapshot: &str, earliest: u128) -> bool {
    let mut seen = BTreeSet::new();
    for object in objects {
        let (Some(kind @ ("snapshot" | "index" | "pack")), Some(id), Some(until)) = (
            object["kind"].as_str(),
            hash(&object["object_id"]),
            object["retain_until"].as_u64(),
        ) else {
            return false;
        };
        if !has_keys(
            object,
            &["kind", "object_id", "version_id", "mode", "retain_until"],
        ) || object["mode"] != "COMPLIANCE"
            || u128::from(until) < earliest
            || !object["version_id"].as_str().is_some_and(valid_version)
            || (kind == "snapshot" && id != snapshot)
            || !seen.insert((kind, id))
        {
            return false;
        }
    }
    seen.contains(&("snapshot", snapshot))
}

fn valid_version(version: &str) -> bool {
    (1..=128).contains(&version.len())
        && version != "null"
        && version
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}
