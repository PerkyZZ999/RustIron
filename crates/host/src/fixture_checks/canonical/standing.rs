use std::{io, path::Path};

use serde::Deserialize;
use serde_json::{Value, json};

use super::super::require;
use super::{external, in_case, plans::Pair, read_json, sorted_site_ids};

#[derive(Deserialize)]
struct Series {
    #[serde(flatten)]
    pair: Pair,
    grant_sha256: String,
    runs: Vec<Run>,
}

#[derive(Deserialize)]
struct Run {
    site_id: String,
    window: u64,
    operation_id: String,
    idempotency_key: String,
    grant_id: String,
    nonce: String,
}

pub(super) fn check(root: &Path) -> io::Result<usize> {
    let vectors: Vec<Series> = read_json(&root.join("standing-capture-vectors.json"))?;
    require(
        vectors
            .iter()
            .map(|series| series.pair.name.as_str())
            .eq(["daily", "compressed"]),
        || "unexpected standing capture fixture names or order".into(),
    )?;
    for series in &vectors {
        in_case(&series.pair.name, || {
            let (plan, grant) = series.pair.verify(false)?;
            let max_runs = check_schedule(&plan, &grant)?;
            let digest = external::sha256(&[series.pair.grant_canonical.as_bytes()])?;
            require(digest == series.grant_sha256, || {
                "standing grant digest mismatch".into()
            })?;
            for run in &series.runs {
                check_run(run, &plan, &digest, max_runs)?;
            }
            Ok(())
        })?;
    }
    Ok(vectors.len())
}

fn check_schedule(plan: &Value, grant: &Value) -> io::Result<u64> {
    let site_ids = &plan["site_ids"];
    require(
        plan["schema_version"] == 3
            && grant["schema_version"] == 3
            && plan["verb"] == "backup_capture"
            && grant["verbs"] == json!(["backup_capture"])
            && sorted_site_ids(site_ids)
            && site_ids
                .as_array()
                .is_some_and(|sites| (1..=16).contains(&sites.len()))
            && grant["site_ids"] == *site_ids
            && plan["destination_id"].is_string()
            && grant["destinations"] == json!([plan["destination_id"]])
            && grant["destinations"] != json!(["lab_pc_store"])
            && grant.get("max_operations").is_none(),
        || "standing capture scope mismatch".into(),
    )?;
    require(
        [
            "first_window_start",
            "period_seconds",
            "window_seconds",
            "max_runs",
        ]
        .into_iter()
        .all(|key| plan[key] == grant[key]),
        || "standing plan and grant schedule mismatch".into(),
    )?;
    let first_start = unsigned(plan, "first_window_start")?;
    let period = unsigned(plan, "period_seconds")?;
    let window = unsigned(plan, "window_seconds")?;
    let max_runs = unsigned(plan, "max_runs")?;
    require(
        (300..=86_400).contains(&period)
            && (60..=14_400.min(period / 2)).contains(&window)
            && (1..=35).contains(&max_runs),
        || "standing schedule exceeds its bounds".into(),
    )?;
    let start = unsigned(plan, "valid_from")?;
    let expiry = unsigned(plan, "expires_at")?;
    let last_end = first_start + (max_runs - 1) * period + window;
    require(
        first_start >= start
            && last_end <= expiry
            && expiry
                .checked_sub(start)
                .is_some_and(|lifetime| (1..=35 * 86_400).contains(&lifetime)),
        || "standing schedule falls outside the grant interval".into(),
    )?;
    Ok(max_runs)
}

fn unsigned(object: &Value, field: &str) -> io::Result<u64> {
    object[field]
        .as_u64()
        .ok_or_else(|| io::Error::other(format!("invalid standing field {field}")))
}

fn check_run(run: &Run, plan: &Value, digest: &str, max_runs: u64) -> io::Result<()> {
    require(
        run.window < max_runs
            && plan["site_ids"]
                .as_array()
                .is_some_and(|sites| sites.iter().any(|site| site == &run.site_id)),
        || "derived run lies outside its standing series".into(),
    )?;
    let index = run.window.to_string();
    let hash = external::sha256(&[
        b"rustiron/standing-capture-run/v1\0",
        digest.as_bytes(),
        b"\0",
        run.site_id.as_bytes(),
        b"\0",
        index.as_bytes(),
    ])?;
    let (first, last) = hash.split_at(32);
    require(
        run.operation_id == format!("sc_{first}")
            && run.idempotency_key == format!("sk_{last}")
            && run.grant_id == format!("sg_{first}")
            && run.nonce == format!("sn_{last}"),
        || "standing capture run identity mismatch".into(),
    )
}
