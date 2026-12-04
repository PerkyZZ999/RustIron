//! W850 (item 79): the host checks: clock, SELinux, SSH, firewall, storage, pressure, services, MariaDB, PostgreSQL, and Caddy.

use super::*;

pub(super) fn clock(machine: &Value, out: &mut Vec<Finding>) {
    let clock = &machine["clock"];
    out.push(match clock["synchronized"].as_bool() {
        Some(true) => match clock["offset_us"].as_i64() {
            Some(offset) if offset.unsigned_abs() > 1_000_000 => finding(
                "clock",
                "warn",
                "host",
                "system clock",
                "The clock is synchronized but more than one second off.",
                "Check `chronyc tracking` and the NTP sources.",
            ),
            _ => finding(
                "clock",
                "ok",
                "host",
                "system clock",
                "The clock is synchronized.",
                "None.",
            ),
        },
        Some(false) => finding(
            "clock",
            "fail",
            "host",
            "system clock",
            "The clock is not synchronized. Grant times, renewals, and backups depend on it.",
            "Start chronyd and check `chronyc sources`.",
        ),
        None => finding(
            "clock",
            "unknown",
            "host",
            "system clock",
            "The synchronization state could not be read.",
            "Run `timedatectl show -p NTPSynchronized` as an operator.",
        ),
    });
}

pub(super) fn selinux(machine: &Value, out: &mut Vec<Finding>) {
    out.push(match machine["selinux"].as_str() {
        Some("enforcing") => finding(
            "selinux",
            "ok",
            "host",
            "SELinux",
            "SELinux is enforcing.",
            "None.",
        ),
        Some("permissive") => finding(
            "selinux",
            "fail",
            "host",
            "SELinux",
            "SELinux is permissive: site and executor confinement is not enforced.",
            "Find why it was changed, then run `setenforce 1` and set SELINUX=enforcing.",
        ),
        _ => finding(
            "selinux",
            "unknown",
            "host",
            "SELinux",
            "The SELinux mode could not be read.",
            "Run `getenforce` as an operator.",
        ),
    });
}

pub(super) fn ssh(machine: &Value, out: &mut Vec<Finding>) {
    let ssh = &machine["ssh"];
    if ssh["readable"] != true {
        out.push(finding(
            "ssh",
            "unknown",
            "host",
            "OpenSSH policy",
            "The effective sshd policy could not be read.",
            "Run `sshd -T` as an operator.",
        ));
        return;
    }
    let mut weak = false;
    if ssh["password_authentication"] == "yes" || ssh["kbd_interactive_authentication"] == "yes" {
        weak = true;
        out.push(finding(
            "ssh",
            "warn",
            "host",
            "OpenSSH policy",
            "sshd accepts passwords.",
            "Use keys and set PasswordAuthentication no.",
        ));
    }
    if ssh["permit_root_login"] == "yes" {
        weak = true;
        out.push(finding(
            "ssh",
            "warn",
            "host",
            "OpenSSH policy",
            "sshd permits root login with a password.",
            "Set PermitRootLogin prohibit-password or no.",
        ));
    }
    if !weak {
        out.push(finding(
            "ssh",
            "ok",
            "host",
            "OpenSSH policy",
            "sshd accepts keys only.",
            "None.",
        ));
    }
}

pub(super) fn firewall(machine: &Value, out: &mut Vec<Finding>) {
    let firewall = &machine["firewall"];
    out.push(if firewall["readable"] != true {
        finding(
            "firewall",
            "unknown",
            "host",
            "firewalld",
            "The firewall state could not be read.",
            "As root, run `firewall-cmd --state` and use the staged `rustiron-host firewall-zone --check` to check for drift (page 28).",
        )
    } else if firewall["state"] == "running" {
        finding(
            "firewall",
            "ok",
            "host",
            "firewalld",
            "firewalld is running.",
            "None.",
        )
    } else {
        finding(
            "firewall",
            "fail",
            "host",
            "firewalld",
            "firewalld is not running.",
            "Start firewalld; Rustiron never opens ports itself.",
        )
    });
}

pub(super) fn storage(machine: &Value, out: &mut Vec<Finding>) {
    let disk = &machine["disk"];
    let path = disk["path"].as_str().unwrap_or("/").to_owned();
    for (total, available, what) in [
        ("total_bytes", "available_bytes", "space"),
        ("inode_total", "inode_available", "inodes"),
    ] {
        let (Some(total), Some(available)) = (disk[total].as_u64(), disk[available].as_u64())
        else {
            out.push(finding(
                "storage",
                "unknown",
                "host",
                format!("{path} {what}"),
                "The file system could not be read.",
                "Run `df -h` and `df -i` as an operator.",
            ));
            continue;
        };
        let percent = available
            .saturating_mul(100)
            .checked_div(total)
            .unwrap_or(0);
        out.push(if percent < 10 {
            finding(
                "storage",
                "fail",
                "host",
                format!("{path} {what} {percent}% free"),
                "Less than 10% is free. Captures, imports, and the journal can fail.",
                "Free space or grow the file system; Rustiron deletes nothing.",
            )
        } else if percent < 20 {
            finding(
                "storage",
                "warn",
                "host",
                format!("{path} {what} {percent}% free"),
                "Less than 20% is free.",
                "Plan to free space or grow the file system.",
            )
        } else {
            finding(
                "storage",
                "ok",
                "host",
                format!("{path} {what} {percent}% free"),
                "Enough is free.",
                "None.",
            )
        });
    }
}

pub(super) fn pressure(machine: &Value, out: &mut Vec<Finding>) {
    let memory = &machine["memory"];
    if let (Some(total), Some(available)) = (
        memory["total_bytes"].as_u64(),
        memory["available_bytes"].as_u64(),
    ) {
        let percent = available
            .saturating_mul(100)
            .checked_div(total)
            .unwrap_or(0);
        out.push(if percent < 10 {
            finding(
                "pressure",
                "warn",
                "host",
                format!("memory {percent}% available"),
                "Less than 10% of memory is available.",
                "Find the largest processes; site limits bound each PHP pool.",
            )
        } else {
            finding(
                "pressure",
                "ok",
                "host",
                format!("memory {percent}% available"),
                "Memory is available.",
                "None.",
            )
        });
    } else {
        out.push(finding(
            "pressure",
            "unknown",
            "host",
            "memory",
            "Memory could not be read.",
            "Read /proc/meminfo as an operator.",
        ));
    }
    let cpus = machine["cpu"]["count"]
        .as_f64()
        .filter(|count| *count > 0.0);
    let load = machine["cpu"]["load"][1].as_f64();
    if let (Some(cpus), Some(load)) = (cpus, load)
        && load / cpus > 2.0
    {
        out.push(finding(
            "pressure",
            "warn",
            "host",
            format!("load {load:.2} on {cpus} CPUs"),
            "The five-minute load is more than twice the CPU count.",
            "Find what is busy; per-site CPU limits bound each PHP pool.",
        ));
    }
}

pub(super) fn services(machine: &Value, now: u64, out: &mut Vec<Finding>) {
    let empty = Vec::new();
    for service in machine["services"].as_array().unwrap_or(&empty) {
        let Some(unit) = service["unit"].as_str() else {
            continue;
        };
        if service["load"]
            .as_str()
            .is_some_and(|load| load != "loaded")
        {
            continue;
        }
        let owner = if unit.starts_with("rustiron") {
            "rustiron"
        } else {
            "host"
        };
        if unit == "logrotate.timer" {
            out.push(match service["last_trigger"].as_u64() {
                Some(last) if now.saturating_sub(last) <= LOGROTATE_SECONDS => finding(
                    "logrotate",
                    "ok",
                    "host",
                    unit,
                    "Logs were rotated in the last two days.",
                    "None.",
                ),
                Some(_) => finding(
                    "logrotate",
                    "warn",
                    "host",
                    unit,
                    "Logs were not rotated in the last two days.",
                    "Check `systemctl status logrotate.service`.",
                ),
                None => finding(
                    "logrotate",
                    "unknown",
                    "host",
                    unit,
                    "The last rotation time could not be read.",
                    "Check `systemctl list-timers logrotate.timer`.",
                ),
            });
            continue;
        }
        let active = service["active"].as_str();
        // W465-F1: a site's PHP pool is socket-activated, so its service is
        // `inactive` while idle; only `failed` is a finding.
        let site_pool = unit.starts_with("rustiron-site-php@");
        if site_pool && active == Some("inactive") {
            out.push(finding(
                "service",
                "ok",
                owner,
                unit,
                "The socket-activated pool is idle.",
                "None.",
            ));
            continue;
        }
        let critical = CRITICAL_UNITS.contains(&unit) || site_pool;
        out.push(match active {
            Some("active") => finding("service", "ok", owner, unit, "The unit is active.", "None."),
            Some("failed") => finding(
                "service",
                "fail",
                owner,
                unit,
                "The unit failed.",
                "Read `journalctl -u` for the unit; Rustiron does not restart it.",
            ),
            Some(_) if critical => finding(
                "service",
                "fail",
                owner,
                unit,
                "A unit that serving or management needs is not active.",
                "Read `systemctl status` for the unit and start it if that is intended.",
            ),
            Some(_) => finding(
                "service",
                "warn",
                owner,
                unit,
                "The unit is not active.",
                "Check whether it should run.",
            ),
            None => finding(
                "service",
                "unknown",
                owner,
                unit,
                "The unit state could not be read.",
                "Run `systemctl status` for the unit as an operator.",
            ),
        });
    }
    let failed = &machine["failed_units"];
    if failed["readable"] == true {
        for unit in failed["units"].as_array().unwrap_or(&empty) {
            if let Some(unit) = unit.as_str() {
                out.push(finding(
                    "service",
                    "fail",
                    if unit.starts_with("rustiron") {
                        "rustiron"
                    } else {
                        "host"
                    },
                    unit,
                    "systemd lists the unit as failed.",
                    "Read `journalctl -u` for the unit; Rustiron does not reset it.",
                ));
            }
        }
    } else {
        out.push(finding(
            "service",
            "unknown",
            "host",
            "failed units",
            "The list of failed units could not be read.",
            "Run `systemctl --failed` as an operator.",
        ));
    }
}

pub(super) fn database(machine: &Value, out: &mut Vec<Finding>) {
    // W465-F2: the host status reports `responding`, `not_responding`, or
    // `unknown`.
    out.push(match machine["database"]["ping"].as_str() {
        Some("responding") => finding(
            "database",
            "ok",
            "host",
            "MariaDB",
            "MariaDB answers on its socket.",
            "None.",
        ),
        Some("not_responding") => finding(
            "database",
            "fail",
            "host",
            "MariaDB",
            "MariaDB does not answer on its socket. Sites and captures need it.",
            "Read `journalctl -u mariadb` and check its disk space.",
        ),
        _ => finding(
            "database",
            "unknown",
            "host",
            "MariaDB",
            "The database could not be asked.",
            "Run `mariadb-admin ping` as an operator.",
        ),
    });
    // W569 (W558-F1): an older observation has no listener count.
    match machine["database"]["listeners_beyond_loopback"].as_u64() {
        Some(0) => out.push(finding(
            "database",
            "ok",
            "host",
            "MariaDB network",
            "MariaDB listens on loopback only.",
            "None.",
        )),
        Some(_) => out.push(finding(
            "database",
            "fail",
            "host",
            "MariaDB network",
            "MariaDB listens on an address beyond loopback. Rustiron and its sites use the socket only.",
            "Check that /etc/my.cnf.d/zz-rustiron-loopback.cnf is installed and nothing later sets bind-address, then restart mariadb.",
        )),
        None => {}
    }
}

/// W656 (D-102): optional PostgreSQL 18 (`postgresql-18.service`) check;
/// silent when not installed on this host.
pub(super) fn postgresql(machine: &Value, out: &mut Vec<Finding>) {
    let pg = &machine["postgresql"];
    if pg["installed"] != true {
        return;
    }
    out.push(match pg["ping"].as_str() {
        Some("responding") => finding(
            "database",
            "ok",
            "host",
            "PostgreSQL 18",
            "PostgreSQL 18 answers on loopback.",
            "None.",
        ),
        Some("not_responding") => finding(
            "database",
            "fail",
            "host",
            "PostgreSQL 18",
            "PostgreSQL 18 is installed but does not answer on 127.0.0.1:5432.",
            "Read `journalctl -u postgresql-18` and check disk space and configuration.",
        ),
        _ => finding(
            "database",
            "unknown",
            "host",
            "PostgreSQL 18",
            "PostgreSQL 18 health could not be probed.",
            "Run `/usr/pgsql-18/bin/pg_isready -h 127.0.0.1 -p 5432` as an operator.",
        ),
    });
    match pg["listeners_beyond_loopback"].as_u64() {
        Some(0) => out.push(finding(
            "database",
            "ok",
            "host",
            "PostgreSQL 18 network",
            "PostgreSQL 18 listens on loopback only.",
            "None.",
        )),
        Some(_) => out.push(finding(
            "database",
            "fail",
            "host",
            "PostgreSQL 18 network",
            "PostgreSQL 18 listens on an address beyond loopback; Rustiron requires listen_addresses = '127.0.0.1'.",
            "Set `listen_addresses = '127.0.0.1'` in `/var/lib/pgsql/18/data/postgresql.conf` and restart `postgresql-18`.",
        )),
        None => {}
    }
}

/// W656 (D-102): optional confined `rustiron-caddy` check; silent when not
/// installed on this host.
pub(super) fn caddy(machine: &Value, out: &mut Vec<Finding>) {
    let c = &machine["caddy"];
    if c["installed"] != true {
        return;
    }
    match c["admin_port_listeners"].as_u64() {
        Some(0) => out.push(finding(
            "caddy",
            "ok",
            "rustiron",
            "Caddy admin API",
            "Caddy admin TCP port 2019 is closed (admin API only on /run/rustiron-caddy/admin.sock).",
            "None.",
        )),
        Some(_) => out.push(finding(
            "caddy",
            "fail",
            "rustiron",
            "Caddy admin API",
            "A listener is active on Caddy admin TCP port 2019; D-102 allows the admin API only on its Unix socket.",
            "Verify `/etc/rustiron-caddy/current/Caddyfile` declares `admin unix//run/rustiron-caddy/admin.sock` and reload `rustiron-caddy.service`.",
        )),
        None => out.push(finding(
            "caddy",
            "unknown",
            "rustiron",
            "Caddy admin API",
            "Caddy admin port listener state could not be read.",
            "Check `ss -tlnp 'sport = :2019'` as an operator.",
        )),
    }
}
