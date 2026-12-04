//! Bounded observations of units that can block or participate in an update.

use std::io;

use crate::command::{HOST_TIMEOUT, output, query};

const SYSTEMCTL: &str = "/usr/bin/systemctl";
const STOP_UNITS: &[&str] = &[
    "rustiron-alert-checkin.timer",
    "rustiron-site-cron.timer",
    "rustiron-scheduled-capture.timer",
    "rustiron-scheduled-capture-check.timer",
    "rustiron-coordinator.service",
    "rustiron-executor.service",
    "rustiron-admin-helper.service",
];
const BUSY_PATTERNS: &[&str] = &[
    "rustiron-capture-*",
    "rustiron-probe-*",
    "rustiron-scheduled-capture.service",
    "rustiron-scheduled-capture-check.service",
    "rustiron-alert-checkin.service",
];

pub(super) fn refuse_busy() -> io::Result<()> {
    let mut args = vec![
        "list-units",
        "--state=active,activating,deactivating",
        "--plain",
        "--no-legend",
    ];
    args.extend(BUSY_PATTERNS);
    let text = query(SYSTEMCTL, &args, HOST_TIMEOUT)?;
    let busy: Vec<_> = text
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .map(|name| format!("operation unit active: {name}"))
        .collect();
    if busy.is_empty() {
        return Ok(());
    }
    Err(io::Error::other(busy.join("\n")))
}

pub(super) fn active() -> io::Result<Vec<&'static str>> {
    let mut active = Vec::new();
    for &unit in STOP_UNITS {
        if matches!(state(unit)?.as_str(), "active" | "activating" | "reloading") {
            active.push(unit);
        }
    }
    Ok(active)
}

pub(super) fn state(unit: &str) -> io::Result<String> {
    let (status, state) = output(SYSTEMCTL, &["is-active", unit], HOST_TIMEOUT)?;
    if !matches!(status.code(), Some(0 | 3 | 4)) || state.trim().is_empty() {
        return Err(io::Error::other(format!(
            "could not inspect unit {unit}: {status}"
        )));
    }
    Ok(state.trim().to_owned())
}
