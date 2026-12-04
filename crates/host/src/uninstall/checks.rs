//! Inspect the journal, SELinux removal scope, and the archive filesystem.

use std::{collections::BTreeSet, io, path::Path, time::Duration};

use rustix::fs::{self, FileType};
use serde::Serialize;
use serde_json::Value;

use super::{record::Record, units};
use crate::{
    command::{query, query_piped},
    target::Target,
    update,
};

pub(super) const EXECUTOR: &str = "usr/libexec/rustiron/rustiron-executor";
const JOURNAL: &str = "var/lib/rustiron/executor";
const STATE: &str = "var/lib/rustiron";
pub(super) const ARCHIVE: &str = "var/lib/rustiron-archive";
const TIMEOUT: Duration = Duration::from_secs(120);
pub(super) const SERVING_MODULES: &[&str] =
    &["rustiron_admin", "rustiron_executor", "rustiron_php"];
const UNRESOLVED: &[&str] = &[
    "intent",
    "running",
    "verifying",
    "compensating",
    "needs_attention",
    "cleanup_incomplete",
];
const PORT_TYPES: &[(&str, &str)] = &[
    ("rustiron_admin", "rustiron_ols_port_t"),
    ("rustiron_store_relay", "rustiron_store_port_t"),
];

pub(super) fn journal(target: &Target, executor_verified: bool) -> Vec<String> {
    let inspect = (|| -> io::Result<Vec<String>> {
        if units::entries(target, JOURNAL)?.is_empty() {
            return Ok(Vec::new());
        }
        if !executor_verified {
            return Err(io::Error::other("recorded executor is missing or changed"));
        }
        let bytes = query_piped(
            "/usr/bin/systemd-run",
            &[
                "--wait",
                "--pipe",
                "--quiet",
                "/usr/libexec/rustiron/rustiron-executor",
                "observe",
            ],
            TIMEOUT,
            32 * 1024 * 1024,
        )?;
        let observation: Value = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        if !observation.is_object() {
            return Err(io::Error::other(
                "journal observation must be a JSON object",
            ));
        }
        let mut found = Vec::new();
        unsettled(&observation, &mut found);
        Ok(found)
    })();
    inspect.unwrap_or_else(|error| vec![format!("the journal observation failed ({error})")])
}

fn unsettled(observation: &Value, found: &mut Vec<String>) {
    match observation {
        Value::Object(object) => {
            if let Some((state, id)) = object
                .get("state")
                .and_then(Value::as_str)
                .zip(object.get("operation_id").and_then(Value::as_str))
                && UNRESOLVED.contains(&state)
            {
                found.push(format!("{id} {state}"));
            }
            for value in object.values() {
                unsettled(value, found);
            }
        }
        Value::Array(list) => {
            for value in list {
                unsettled(value, found);
            }
        }
        _ => (),
    }
}

#[derive(Serialize)]
pub(super) struct Selinux {
    removed_modules: Vec<String>,
    pub(super) removable_ports: Vec<(String, String, String)>,
    #[serde(skip)]
    pub(super) loaded_removals: Vec<String>,
    #[serde(skip)]
    pub(super) local_ports: String,
    #[serde(skip)]
    pub(super) local_contexts: String,
}

pub(super) fn selinux(
    record: &Record,
    keep: bool,
    problems: &mut Vec<String>,
) -> io::Result<Selinux> {
    let recorded: BTreeSet<_> = record.modules.iter().map(String::as_str).collect();
    let removed: BTreeSet<_> = recorded
        .iter()
        .copied()
        .filter(|name| !(keep && SERVING_MODULES.contains(name)))
        .collect();
    let ports = query("/usr/sbin/semanage", &["port", "-l", "-C"], TIMEOUT)?;
    let contexts = query("/usr/sbin/semanage", &["fcontext", "-l", "-C"], TIMEOUT)?;
    let modules = query("/usr/sbin/semodule", &["-l"], TIMEOUT)?;
    let loaded: BTreeSet<_> = modules
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    for &name in &loaded {
        if name.starts_with("rustiron_") && !recorded.contains(name) {
            problems.push(format!(
                "unknown loaded Rustiron SELinux module not in install record: {name}"
            ));
        }
    }
    let mut removable_ports = Vec::new();
    for line in ports.lines() {
        let mut parts = line
            .split(|character: char| character.is_whitespace() || character == ',')
            .filter(|part| !part.is_empty());
        let (Some(kind), Some(protocol)) = (parts.next(), parts.next()) else {
            continue;
        };
        if !kind.ends_with("_t") || !matches!(protocol, "tcp" | "udp" | "sctp" | "dccp") {
            continue;
        }
        let module = PORT_TYPES
            .iter()
            .find_map(|&(module, port)| (kind == port).then_some(module));
        for port in parts {
            if module.is_some_and(|module| removed.contains(module)) {
                removable_ports.push((kind.to_owned(), protocol.to_owned(), port.to_owned()));
            } else if module.is_none() && kind.starts_with("rustiron_") {
                problems.push(format!(
                    "local port label {kind} {protocol} {port} names an unknown Rustiron type"
                ));
            }
        }
    }
    for line in contexts.lines().filter(|line| line.contains("rustiron_")) {
        problems.push(format!(
            "local file context rule names a Rustiron type: {}",
            line.trim()
        ));
    }
    Ok(Selinux {
        loaded_removals: removed
            .intersection(&loaded)
            .map(|name| (*name).to_owned())
            .collect(),
        removed_modules: removed.into_iter().map(str::to_owned).collect(),
        removable_ports,
        local_ports: ports,
        local_contexts: contexts,
    })
}

#[derive(Serialize)]
pub(super) struct Evidence {
    pub(super) paths: Vec<String>,
    pub(super) archive: Option<String>,
}

pub(super) fn evidence(
    target: &Target,
    units: &units::Paths,
    keep: bool,
    destroy: bool,
    problems: &mut Vec<String>,
) -> io::Result<Evidence> {
    let mut candidates = vec!["etc/rustiron".to_owned()];
    if keep {
        candidates.push("etc/rustiron-caddy".to_owned());
        candidates.extend(
            units::entries(target, STATE)?
                .into_iter()
                .filter(|name| !matches!(name.as_str(), "ols-package" | "install-record.json"))
                .map(|name| format!("{STATE}/{name}")),
        );
    } else {
        candidates.extend(
            [
                STATE,
                "etc/rustiron-ols",
                "etc/rustiron-caddy",
                "etc/rustiron-ejected",
                "etc/rustiron-tls",
            ]
            .map(str::to_owned),
        );
        candidates.extend(units.site_dropins.iter().cloned());
    }
    candidates.extend(["var/lib/rustiron-acme", "var/lib/rustiron-coordinator"].map(str::to_owned));
    candidates.extend(units.enrollment.iter().cloned());
    let mut paths = Vec::new();
    for path in candidates {
        if !paths.contains(&path) && update::metadata(target, &path)?.is_some() {
            paths.push(path);
        }
    }
    if destroy {
        return Ok(Evidence {
            paths,
            archive: None,
        });
    }

    let timestamp = query("/usr/bin/date", &["-u", "+%Y%m%dT%H%M%SZ"], TIMEOUT)?;
    let archive = format!("{ARCHIVE}/uninstall-{}", timestamp.trim());
    if let Some(info) = update::metadata(target, ARCHIVE)? {
        if FileType::from_raw_mode(info.st_mode) != FileType::Directory
            || info.st_uid != 0
            || info.st_gid != 0
            || info.st_mode & 0o7777 != 0o700
        {
            problems.push(format!(
                "/{ARCHIVE} must be a root-owned folder with mode 0700"
            ));
        } else if update::metadata(target, &archive)?.is_some() {
            problems.push(format!("/{archive} exists"));
        }
    }
    let device = fs::fstat(target.folder(Path::new("var/lib"))?)?.st_dev;
    for path in &paths {
        let (parent, _) = target.parent(path)?;
        if fs::fstat(parent)?.st_dev != device {
            problems.push(format!("/{path} is on another file system than /{ARCHIVE}"));
        }
    }
    Ok(Evidence {
        paths,
        archive: Some(format!("/{archive}")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn finds_unsettled_operations_at_any_depth() {
        let observed = json!({
            "sites": [{ "provision": { "operation_id": "op_p", "state": "running" }}],
            "captures": [{ "operation_id": "op_c", "state": "failed" }],
            "probes": [{ "operation_id": "op_r", "state": "cleanup_incomplete" }],
        });
        let mut operations = Vec::new();
        unsettled(&observed, &mut operations);
        operations.sort_unstable();
        assert_eq!(operations, ["op_p running", "op_r cleanup_incomplete"]);
    }
}
