//! Apply the checked removal actions in order and surface the first failure.

mod files;

use std::{io, path::Path, time::Duration};

use rustiron_host::uninstall_archive::Archive;
use serde_json::Value;

use super::{
    Report,
    action::Action,
    checks, ols,
    record::{self, Record},
};
use crate::{
    command::query,
    conflicts::{OLS_EXPECTED, OLS_UNIT, account_id, inspect_unit},
    install::{host::run, ols::wait_closed},
    target::Target,
    update,
};

const SYSTEMCTL: &str = "/usr/bin/systemctl";
const TIMEOUT: Duration = Duration::from_secs(120);

pub(super) fn apply(
    target: &Target,
    record: &Record,
    mut original: Value,
    report: &Report,
    accept_unresolved: bool,
) -> io::Result<()> {
    let actions = report
        .actions
        .as_deref()
        .ok_or_else(|| io::Error::other("missing removal actions"))?;
    let mut archive = None;
    let root = target.folder(Path::new(""))?;
    let stop_phase = actions
        .iter()
        .take_while(|action| {
            matches!(
                action,
                Action::CreateArchive { .. }
                    | Action::StopOls { .. }
                    | Action::StopAndDisable { .. }
            )
        })
        .count();
    for (index, action) in actions.iter().enumerate() {
        if index == stop_phase {
            recheck_journal(target, record, accept_unresolved)?;
        }
        println!("{action}");
        match action {
            Action::CreateArchive { path } => create_archive(target, path, &mut archive)?,
            Action::StopOls { ports } => {
                run(SYSTEMCTL, &["stop", OLS_UNIT])?;
                wait_closed(ports, TIMEOUT)?;
            }
            Action::StopAndDisable { units } => stop_and_disable(units)?,
            Action::SaveSelinux => require_archive(&archive)?.save_selinux(
                report.selinux.local_ports.as_bytes(),
                report.selinux.local_contexts.as_bytes(),
            )?,
            Action::UnpinParent
            | Action::CopyVhost { .. }
            | Action::InstallParent { .. }
            | Action::RelabelParent
            | Action::StartAndProbeOls { .. } => {
                ols::apply(target, record, &report.ols, action)?;
            }
            Action::CopyInstallRecord { .. } => {
                require_archive(&archive)?.copy_install_record(&root)?
            }
            Action::ArchiveEvidence { path, .. } => {
                require_archive(&archive)?.move_entry(&root, path)?
            }
            Action::DeleteEvidence { path } => files::delete_evidence(target, path)?,
            Action::RemovePayload { path, .. } => {
                if record::present(target, path, &record.payload[path])? {
                    update::unlink(target, path)?;
                }
            }
            Action::RemoveDirectory { path } => files::remove_directory(target, path)?,
            Action::CleanRuntime => files::clean_runtime(target)?,
            Action::DeletePort {
                kind,
                protocol,
                port,
            } => run(
                "/usr/sbin/semanage",
                &["port", "-d", "-t", kind, "-p", protocol, port],
            )?,
            Action::RemoveModules { modules } => {
                let args: Vec<_> = std::iter::once("-r")
                    .chain(modules.iter().map(String::as_str))
                    .collect();
                run("/usr/sbin/semodule", &args)?;
            }
            Action::Relabel { path, recursive } => {
                let mode = if *recursive { "-R" } else { "-v" };
                run("/usr/sbin/restorecon", &[mode, &format!("/{path}")])?;
            }
            Action::DeleteUser { name } => run("/usr/sbin/userdel", &[name])?,
            Action::DeleteGroup { name } => {
                if account_id("group", name)?.is_some() {
                    run("/usr/sbin/groupdel", &[name])?;
                }
            }
            Action::UnmaskCertbot => run(SYSTEMCTL, &["unmask", "certbot-renew.timer"])?,
            Action::DaemonReload => run(SYSTEMCTL, &["daemon-reload"])?,
            Action::VerifyOlsUnit => verify_ols_unit()?,
            Action::ReduceRecord { payload, modules } => {
                record::reduce(target, &mut original, payload, modules)?
            }
            Action::SealArchive { .. } => archive.take().ok_or_else(missing_archive)?.finish()?,
        }
    }
    if report.ols.package_parent.is_none() {
        println!("PASS management removed; the serving set stays");
    } else if report.ols.standalone.is_empty() {
        println!("PASS uninstalled; lshttpd.service stays stopped with the package parent");
    } else {
        let accounts: Vec<_> = report
            .ols
            .standalone
            .iter()
            .map(|site| site.account.as_str())
            .collect();
        println!(
            "PASS uninstalled; lshttpd.service serves {} with the standalone parent",
            accounts.join(", ")
        );
    }
    Ok(())
}

fn recheck_journal(target: &Target, record: &Record, accept_unresolved: bool) -> io::Result<()> {
    let executor = match record.payload.get(checks::EXECUTOR) {
        Some(expected) => record::present(target, checks::EXECUTOR, expected)?,
        None => false,
    };
    let unsettled = checks::journal(target, executor);
    if !unsettled.is_empty() {
        if !accept_unresolved {
            return Err(io::Error::other(format!(
                "unresolved operations after stopping management: {}",
                unsettled.join(", ")
            )));
        }
        for operation in unsettled {
            println!("UNRESOLVED after stopping management: {operation}");
        }
    }
    Ok(())
}

fn create_archive(target: &Target, path: &str, archive: &mut Option<Archive>) -> io::Result<()> {
    if path == checks::ARCHIVE {
        return target.create_directory(path, 0o700);
    }
    let parent = target.folder(Path::new(checks::ARCHIVE))?;
    let name = path
        .strip_prefix("var/lib/rustiron-archive/")
        .ok_or_else(missing_archive)?;
    *archive = Some(Archive::create(&parent, name)?);
    Ok(())
}

fn require_archive(archive: &Option<Archive>) -> io::Result<&Archive> {
    archive.as_ref().ok_or_else(missing_archive)
}

fn missing_archive() -> io::Error {
    io::Error::other("missing verified archive destination")
}

fn stop_and_disable(units: &[String]) -> io::Result<()> {
    let mut loaded = Vec::new();
    for unit in units {
        let state = query(
            SYSTEMCTL,
            &["show", "--property=LoadState", "--value", unit],
            TIMEOUT,
        )?;
        match state.trim() {
            "loaded" => loaded.push(unit.as_str()),
            "not-found" | "masked" => (),
            unexpected => {
                return Err(io::Error::other(format!(
                    "{unit} has unexpected load state {unexpected}"
                )));
            }
        }
    }
    if loaded.is_empty() {
        return Ok(());
    }
    let stop: Vec<_> = std::iter::once("stop")
        .chain(loaded.iter().copied())
        .collect();
    run(SYSTEMCTL, &stop)?;
    let mut disable = vec!["disable"];
    for unit in loaded {
        let state = query(
            SYSTEMCTL,
            &["show", "--property=UnitFileState", "--value", unit],
            TIMEOUT,
        )?;
        if matches!(state.trim(), "enabled" | "enabled-runtime") {
            disable.push(unit);
        }
    }
    if disable.len() > 1 {
        run(SYSTEMCTL, &disable)?;
    }
    Ok(())
}

fn verify_ols_unit() -> io::Result<()> {
    let problems = inspect_unit(&OLS_EXPECTED)?;
    if problems.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(problems.join(". ")))
    }
}
