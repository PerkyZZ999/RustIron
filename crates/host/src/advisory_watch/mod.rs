//! Report dependency advisories and support-matrix findings without applying updates.

mod feeds;
mod inputs;
mod matrix;
mod osv;
mod rpm;

use std::{
    cmp::Ordering,
    collections::BTreeMap,
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use clap::Args;
use serde::Serialize;
use serde_json::{Value, json};

use crate::command::{HOST_TIMEOUT, query};

const SCHEMA: &str = "rustiron-advisory-watch/1";

#[derive(Args)]
pub(crate) struct Watch {
    /// Checkout containing the lockfiles and support matrix.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Saved read-only host observation.
    #[arg(long)]
    observation: Option<PathBuf>,
    /// Use a saved advisory bundle and avoid network requests.
    #[arg(long)]
    offline_bundle: Option<PathBuf>,
    /// Override the current UTC epoch for a repeatable check.
    #[arg(long, allow_negative_numbers = true)]
    now: Option<i64>,
    /// HTTPS request timeout in seconds.
    #[arg(long, default_value_t = 20)]
    timeout: u64,
}

#[derive(Serialize)]
struct Finding {
    source: &'static str,
    component: String,
    installed_version: String,
    advisory_id: String,
    severity: &'static str,
    sla_hours: u16,
    fixed_version: Option<String>,
    summary: String,
    next_action: &'static str,
}

impl Watch {
    pub(crate) fn run(self) -> ExitCode {
        let (report, code) = self
            .check()
            .unwrap_or_else(|error| (json!({"schema": SCHEMA, "error": error.to_string()}), 2));
        let result = {
            let mut stdout = io::stdout().lock();
            serde_json::to_writer_pretty(&mut stdout, &report)
                .map_err(io::Error::other)
                .and_then(|()| stdout.write_all(b"\n"))
        };
        if result.is_err() {
            return ExitCode::from(2);
        }
        ExitCode::from(code)
    }

    fn check(&self) -> io::Result<(Value, u8)> {
        if !(1..=60).contains(&self.timeout) {
            return Err(io::Error::other("timeout must be 1..60 seconds"));
        }
        let now = match self.now {
            Some(now) => now,
            None => i64::try_from(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(io::Error::other)?
                    .as_secs(),
            )
            .map_err(io::Error::other)?,
        };
        let checked_at = timestamp(now)?;
        let crates = inputs::cargo(&self.repo)?;
        let npm = inputs::bun(&self.repo)?;
        let observation = self
            .observation
            .as_deref()
            .map(inputs::observation)
            .transpose()?;
        let mut feeds = self.open_feeds()?;
        let mut findings = matrix::check(&inputs::matrix(&self.repo)?, now, observation.as_ref())?;
        let mut feed_errors = Vec::new();

        for (source, result) in [
            (
                "osv_crates",
                osv::check(&crates, osv::Ecosystem::Crates, &mut feeds),
            ),
            ("osv_npm", osv::check(&npm, osv::Ecosystem::Npm, &mut feeds)),
            (
                "almalinux_errata",
                rpm::check(&mut feeds, observation.as_ref()),
            ),
        ] {
            match result {
                Ok(entries) => findings.extend(entries),
                Err(error) => feed_errors.push(json!({"feed": source, "error": error.to_string()})),
            }
        }

        let ordered = findings
            .into_iter()
            .map(|finding| {
                (
                    (
                        finding.source,
                        finding.component.clone(),
                        finding.advisory_id.clone(),
                    ),
                    finding,
                )
            })
            .collect::<BTreeMap<_, _>>()
            .into_values()
            .collect::<Vec<_>>();
        let code = if feed_errors.is_empty() {
            u8::from(!ordered.is_empty())
        } else {
            2
        };
        Ok((
            json!({
                "schema": SCHEMA,
                "checked_at": checked_at,
                "mode": if self.offline_bundle.is_some() { "offline_bundle" } else { "online" },
                "policy": {
                    "decision": "D-082", "critical_sla_hours": 48, "other_sla_hours": 168,
                    "owner_signs_all_changes": true, "auto_apply": false,
                },
                "inventory": {
                    "crates_checked": crates.len(), "npm_packages_checked": npm.len(),
                    "watched_alma_rpms": rpm::WATCHED.len(), "observation_included": observation.is_some(),
                },
                "findings": ordered,
                "feed_errors": feed_errors,
            }),
            code,
        ))
    }

    fn open_feeds(&self) -> io::Result<feeds::Feeds> {
        if let Some(path) = self.offline_bundle.as_deref() {
            Ok(feeds::Feeds::Offline(inputs::bundle(path)?))
        } else {
            Ok(feeds::Feeds::Online {
                timeout: Duration::from_secs(self.timeout),
                details: BTreeMap::new(),
            })
        }
    }
}

fn timestamp(now: i64) -> io::Result<String> {
    query(
        "/usr/bin/date",
        &["-u", "-d", &format!("@{now}"), "+%Y-%m-%dT%H:%M:%SZ"],
        HOST_TIMEOUT,
    )
    .map(|date| date.trim().to_owned())
    .map_err(|_| io::Error::other("invalid watch timestamp"))
}

fn sanitize(value: &str, limit: usize) -> String {
    let mut characters = value
        .split(|ch: char| ch.is_whitespace() || ch.is_control())
        .filter(|word| !word.is_empty())
        .flat_map(|word| std::iter::once(' ').chain(word.chars()))
        .skip(1);
    let mut bounded = characters.by_ref().take(limit).collect::<String>();
    if characters.next().is_some() {
        bounded.pop();
        bounded.push('…');
    }
    bounded
}

fn string(value: &Value) -> &str {
    value.as_str().unwrap_or_default()
}

fn summary(primary: &Value, fallback: &Value) -> String {
    let primary = string(primary);
    sanitize(
        if primary.is_empty() {
            string(fallback)
        } else {
            primary
        },
        240,
    )
}

fn severity(value: &Value) -> (&'static str, u16) {
    match string(value).trim().to_ascii_lowercase().as_str() {
        "critical" => ("critical", 48),
        "important" | "high" => ("high", 48),
        "moderate" | "medium" => ("moderate", 168),
        "low" => ("low", 168),
        _ => ("unknown", 168),
    }
}

fn decimal_order(left: &str, right: &str) -> Ordering {
    let left = left.trim_start_matches('0');
    let right = right.trim_start_matches('0');
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}
