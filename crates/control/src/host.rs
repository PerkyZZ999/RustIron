//! Read-only, unprivileged host status for the console: kernel counters,
//! root filesystem space and the state of a fixed set of systemd units. Every
//! path and argument is a compiled constant; no caller input reaches a file
//! name or a command line. Unreadable facts are reported as unknown (null).

use rustiron_contracts::{ErrorCode, MAX_RESPONSE_BYTES, local};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    process::{Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde_json::{Value, json};

mod annotate;
mod samples;
mod services;
mod system;

// Items moved into the phase modules keep their old paths.
pub(crate) use annotate::read_observation;
use annotate::{annotate_app_units, annotate_proxy_ports, annotate_site_http, proc_tcp_tables};
#[cfg(test)]
use annotate::{
    app_unit_indices, parse_http_status, php_health, probe_order, probe_php, proxy_listeners,
};
#[cfg(test)]
pub(crate) use samples::sample;
#[cfg(test)]
use samples::used_percent;
pub(crate) use samples::{merge_observation, read_json, record_samples, write_json};
pub(crate) use services::hostname_token;
use services::{
    caddy_status, chrony_offset_us, context_for_main_pid, database_status, duplicate_packages,
    executor_selinux, failed_units, firewall_policy, logrotate_last_trigger, map_hostname,
    ntp_synchronized, ols_map, postgresql_status, site_accounts, site_php_units, ssh_policy,
    stack_versions, systemd_unix, unknown_unit,
};
#[cfg(test)]
use services::{
    chrony_float, database_ping, parse_busctl_usec, parse_duplicate_packages, parse_failed_units,
    parse_ols_hosts, parse_php_modules, parse_selinux_context, parse_tracking_reply,
    site_accounts_from_passwd, tracking_request, version_after,
};
pub(crate) use system::read_small;
#[cfg(test)]
use system::{count_exposed_listeners, count_listeners, inode_counts};
use system::{
    disk, exposed_listeners_on, firewall_output, listeners_on, loadavg, loopback_hex,
    meminfo_bytes, os_field, parse_firewall, parse_ntp_synchronized, parse_sshd_effective, show,
    unread_firewall,
};

const SYSTEMCTL: &str = "/usr/bin/systemctl";
const TIMEDATECTL: &str = "/usr/bin/timedatectl";
const RPM: &str = "/usr/bin/rpm";
const MAX_PROC_BYTES: usize = 64 * 1024;
const MAX_UNITS: usize = 64;
const MAX_STATUS_BYTES: usize = 256 * 1024;
const MAX_SAMPLES: usize = 2880;
const SAMPLE_SCHEMA: &str = "rustiron-host-samples/1";
const OBSERVATION_SCHEMA: &str = "rustiron-lab-observation/1";
const STATUS_SCHEMA: &str = "rustiron-host-status/1";

/// Units the lab profile depends on, in display order.
const UNITS: [(&str, &str); 14] = [
    ("lshttpd.service", "OpenLiteSpeed web server"),
    ("rustiron-caddy.service", "Caddy edge ingress"),
    ("mariadb.service", "MariaDB database"),
    ("postgresql-18.service", "PostgreSQL 18 database"),
    (
        "rustiron-s02-lab-executor.service",
        "Rustiron executor (lab)",
    ),
    // W465 (P04): the product units; a unit absent on this host is skipped
    // by its load state.
    ("rustiron-executor.service", "Rustiron executor"),
    (
        "rustiron-admin-helper.service",
        "Rustiron administration helper",
    ),
    ("rustiron-coordinator.service", "Rustiron coordinator"),
    ("sshd.service", "OpenSSH server"),
    ("firewalld.service", "Firewall"),
    ("crond.service", "Scheduled jobs (cron)"),
    ("chronyd.service", "Time synchronisation"),
    ("auditd.service", "Security audit log"),
    ("logrotate.timer", "Log rotation"),
];
/// Per-site PHP pools, listed by pattern so new sites appear on their own.
const SITE_PHP: &str = "rustiron-site-php@*.service";
/// Lab executor unit. Its SELinux context is read from the process, not changed.
const EXECUTOR_UNIT: &str = "rustiron-s02-lab-executor.service";
/// Active generation map. The path is fixed. The file text is not returned.
pub(crate) const OLS_MAP: &str = "/etc/rustiron-ols/current/vhosts.conf";

pub(crate) fn status() -> Value {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .ok();
    let meminfo = read_small("/proc/meminfo").unwrap_or_default();
    let release = read_small("/etc/os-release").unwrap_or_default();
    let load = read_small("/proc/loadavg").and_then(|text| loadavg(&text));
    let uptime = read_small("/proc/uptime")
        .and_then(|text| text.split_whitespace().next()?.parse::<f64>().ok())
        .map(|seconds| seconds as u64);
    let selinux = read_small("/sys/fs/selinux/enforce").map(|text| match text.trim() {
        "1" => "enforcing",
        "0" => "permissive",
        _ => "unknown",
    });
    let names: Vec<&str> = UNITS.iter().map(|(unit, _)| *unit).collect();
    let mut services: Vec<Value> = show(&names)
        .into_iter()
        .map(|mut value| {
            let label = UNITS
                .iter()
                .find(|(unit, _)| value["unit"].as_str() == Some(*unit))
                .map(|(_, label)| *label);
            value["label"] = json!(label);
            if value["unit"] == "logrotate.timer" && value["last_trigger"].is_null() {
                value["last_trigger"] = json!(logrotate_last_trigger());
            }
            value
        })
        .collect();
    let sites = site_php_units();
    let site_refs: Vec<&str> = sites.iter().map(String::as_str).collect();
    services.extend(show(&site_refs).into_iter().map(|mut value| {
        value["label"] = json!("Site PHP pool");
        value
    }));
    let kernel = rustix::system::uname();
    json!({
        "schema": "rustiron-host-status/1",
        "observed_at": now,
        "os": {
            "name": os_field(&release, "NAME"),
            "version": os_field(&release, "VERSION_ID"),
            "kernel": kernel.release().to_str().ok(),
        },
        "uptime_seconds": uptime,
        "cpu": {
            "count": std::thread::available_parallelism().ok().map(usize::from),
            "load": load,
        },
        "memory": {
            "total_bytes": meminfo_bytes(&meminfo, "MemTotal:"),
            "available_bytes": meminfo_bytes(&meminfo, "MemAvailable:"),
        },
        "disk": disk("/"),
        "selinux": selinux,
        "executor_selinux": executor_selinux(),
        "clock": { "synchronized": ntp_synchronized(), "offset_us": chrony_offset_us() },
        "ssh": ssh_policy(),
        "firewall": firewall_policy(),
        "database": database_status(),
        "postgresql": postgresql_status(),
        "caddy": caddy_status(),
        "stack": stack_versions(),
        "tls": { "listeners_443": listeners_on(443) },
        "failed_units": failed_units(),
        "packages": duplicate_packages(),
        "ols_map": ols_map(),
        "site_accounts": site_accounts(),
        "services": services,
    })
}

#[cfg(test)]
mod tests;
