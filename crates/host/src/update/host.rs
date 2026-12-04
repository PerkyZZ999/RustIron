//! Fixed host commands for one product payload transaction.

use std::{io, path::Path, thread, time::Duration};

use super::{
    plan::{JOURNALD_DROPIN, MODULE_PREFIX},
    units,
};
use crate::{
    command::{self, HOST_TIMEOUT},
    install::host::{check_mariadb, prepare_acme, run},
    inventory::SYSUSERS,
};

const SYSTEMCTL: &str = "/usr/bin/systemctl";
const MARIADB_DROPIN: &str = "etc/my.cnf.d/zz-rustiron-loopback.cnf";

pub(super) fn stop(active: &[&str]) -> io::Result<()> {
    for unit in active {
        run(SYSTEMCTL, &["stop", unit])?;
    }
    Ok(())
}

pub(super) fn start(active: &[&str]) -> io::Result<()> {
    for unit in active.iter().rev() {
        run(SYSTEMCTL, &["start", unit])?;
    }
    if active.is_empty() {
        return Ok(());
    }
    for check in 0..6 {
        if check != 0 {
            thread::sleep(Duration::from_millis(500));
        }
        for unit in active {
            let state = units::state(unit)?;
            if state != "active" {
                return Err(io::Error::other(format!(
                    "{unit} is {state} after the update"
                )));
            }
        }
    }
    for unit in active {
        println!("ACTIVE {unit}");
    }
    Ok(())
}

pub(super) fn removed_module(path: &str) -> io::Result<Option<&str>> {
    let Some(relative) = path.strip_prefix(MODULE_PREFIX) else {
        return Ok(None);
    };
    let name = relative
        .strip_suffix(".pp")
        .filter(|name| {
            name.starts_with("rustiron_")
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        })
        .ok_or_else(|| io::Error::other(format!("unrecognized product policy module: /{path}")))?;
    Ok(Some(name))
}

pub(super) fn unload(modules: &[&str]) -> io::Result<()> {
    if !modules.is_empty() {
        let mut args = vec!["-r"];
        args.extend(modules);
        run("/usr/sbin/semodule", &args)?;
    }
    Ok(())
}

pub(super) fn finish(paths: &[&str]) -> io::Result<()> {
    let modules: Vec<_> = paths
        .iter()
        .filter(|path| path.starts_with(MODULE_PREFIX))
        .map(|path| format!("/{path}"))
        .collect();
    if !modules.is_empty() {
        let mut args = vec!["-i"];
        args.extend(modules.iter().map(String::as_str));
        run("/usr/sbin/semodule", &args)?;
    }
    if !paths.is_empty() {
        let absolute: Vec<_> = paths.iter().map(|path| format!("/{path}")).collect();
        let mut args = vec!["-v"];
        args.extend(absolute.iter().map(String::as_str));
        run("/usr/sbin/restorecon", &args)?;
    }
    if paths.contains(&SYSUSERS) {
        run("/usr/bin/systemd-sysusers", &[&format!("/{SYSUSERS}")])?;
        let group = command::query(
            "/usr/bin/getent",
            &["group", "rustiron-requesters"],
            HOST_TIMEOUT,
        )?;
        if group
            .trim_end()
            .rsplit_once(':')
            .is_some_and(|(_, members)| {
                members
                    .split(',')
                    .any(|member| member == "rustiron-coordinator")
            })
        {
            run(
                "/usr/bin/gpasswd",
                &["-d", "rustiron-coordinator", "rustiron-requesters"],
            )?;
        }
        if !Path::new("/var/lib/rustiron-acme").try_exists()? {
            prepare_acme()?;
            run(
                "/usr/sbin/restorecon",
                &["-R", "-v", "/var/lib/rustiron-acme"],
            )?;
        }
    }
    run(SYSTEMCTL, &["daemon-reload"])?;
    if paths.contains(&JOURNALD_DROPIN) {
        run(SYSTEMCTL, &["restart", "systemd-journald.service"])?;
        run("/usr/bin/journalctl", &["--flush"])?;
    }
    if paths.contains(&MARIADB_DROPIN) {
        run(SYSTEMCTL, &["restart", "mariadb.service"])?;
        check_mariadb()?;
    }
    Ok(())
}
