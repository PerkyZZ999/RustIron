//! Build ordered removal actions from verified host facts.

use std::{collections::BTreeSet, io, path::Path, time::Duration};

use rustix::fs::FileType;

use super::{
    Report,
    action::Action,
    checks::{ARCHIVE, SERVING_MODULES},
    record::Record,
    units,
};
use crate::{
    command::query,
    conflicts::{SITES_ROOT, account_id},
    target::Target,
    update,
};

const SERVING_PAYLOAD: &[&str] = &[
    "etc/systemd/system/rustiron-site-php@.service",
    "etc/systemd/system/rustiron-site-php@.socket",
    "etc/systemd/system/rustiron-site-sandbox-check@.service",
    "etc/systemd/system/rustiron-site-sandbox-check@.timer",
    "usr/libexec/rustiron/check-site-sandbox",
];
const CREDENTIALS: &[&str] = &[
    "etc/rustiron/receipt-key/ed25519",
    "etc/rustiron/alert-push.url",
];
const PROBES: &str = "srv/restore-probes";
const BOOT_GUARD: &str = "rustiron-ols-boot-guard.service";
const RELAYS: &[&str] = &["rustiron-store-relay@", "rustiron-mail-relay@"];

pub(super) fn build(
    target: &Target,
    record: &Record,
    report: &Report,
    keep: bool,
) -> io::Result<Vec<Action>> {
    let mut actions = Vec::new();
    let archive = report
        .evidence
        .archive
        .as_deref()
        .and_then(|path| path.strip_prefix('/'));
    if let Some(path) = archive {
        if update::metadata(target, ARCHIVE)?.is_none() {
            actions.push(Action::CreateArchive {
                path: ARCHIVE.to_owned(),
            });
        }
        actions.push(Action::CreateArchive {
            path: path.to_owned(),
        });
    }
    stop(&mut actions, report, keep)?;
    if archive.is_some() {
        actions.push(Action::SaveSelinux);
    }
    parent(&mut actions, record, report, keep)?;
    archive_evidence(&mut actions, target, report, archive, keep)?;
    let kept: Vec<_> = SERVING_PAYLOAD
        .iter()
        .copied()
        .filter(|path| keep && record.payload.contains_key(*path))
        .collect();
    remove_payload(&mut actions, target, record, report, &kept, keep)?;
    policy(&mut actions, record, report, archive, keep);
    accounts(&mut actions, record)?;
    actions.extend([
        Action::UnmaskCertbot,
        Action::DaemonReload,
        Action::VerifyOlsUnit,
    ]);
    if !report.ols.standalone.is_empty() {
        let (listener, address) = report
            .ols
            .http_listener()
            .ok_or_else(|| io::Error::other("standalone sites lack a reviewed OLS listener"))?;
        actions.push(Action::StartAndProbeOls {
            accounts: report
                .ols
                .standalone
                .iter()
                .map(|site| site.account.clone())
                .collect(),
            listener: listener.to_owned(),
            address: address.to_owned(),
        });
    }
    if keep {
        actions.push(Action::ReduceRecord {
            payload: kept.into_iter().map(str::to_owned).collect(),
            modules: SERVING_MODULES.to_vec(),
        });
    }
    if let Some(path) = archive {
        actions.push(Action::SealArchive {
            path: path.to_owned(),
        });
    }
    Ok(actions)
}

fn stop(actions: &mut Vec<Action>, report: &Report, keep: bool) -> io::Result<()> {
    if !keep {
        actions.push(Action::StopOls {
            ports: report.ols.listener_ports.iter().copied().collect(),
        });
        for account in &report.units.accounts {
            actions.push(Action::StopAndDisable {
                units: vec![
                    format!("rustiron-site-php@{account}.socket"),
                    format!("rustiron-site-sandbox-check@{account}.timer"),
                    format!("rustiron-site-php@{account}.service"),
                ],
            });
        }
    }
    let mut management = management_units(&report.payload_present);
    let relays = query(
        "/usr/bin/systemctl",
        &[
            "list-units",
            "--all",
            "--plain",
            "--no-legend",
            "--full",
            "rustiron-store-relay@*",
            "rustiron-mail-relay@*",
        ],
        Duration::from_secs(120),
    )?;
    for unit in relays
        .lines()
        .filter_map(|line| line.split_whitespace().next())
    {
        if !relay_unit(unit) {
            return Err(io::Error::other(format!("unexpected relay unit {unit}")));
        }
        management.push(unit.to_owned());
    }
    if !management.is_empty() {
        actions.push(Action::StopAndDisable { units: management });
    }
    Ok(())
}

fn management_units(payload: &[String]) -> Vec<String> {
    let installed = payload
        .iter()
        .filter_map(|path| path.strip_prefix("usr/lib/systemd/system/"))
        .filter(|unit| !unit.contains('@') && *unit != BOOT_GUARD);
    let mut units: Vec<_> = installed
        .filter(|unit| unit.ends_with(".timer") || unit.ends_with(".service"))
        .map(str::to_owned)
        .collect();
    units.sort_by(|left, right| {
        (!left.ends_with(".timer"), left).cmp(&(!right.ends_with(".timer"), right))
    });
    units
}

fn relay_unit(unit: &str) -> bool {
    RELAYS.iter().any(|prefix| {
        unit.strip_prefix(prefix)
            .and_then(|rest| {
                rest.strip_suffix(".socket")
                    .or_else(|| rest.strip_suffix(".service"))
            })
            .is_some_and(|instance| {
                !instance.is_empty()
                    && instance
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"-_:.\\".contains(&byte))
            })
    })
}

fn parent(
    actions: &mut Vec<Action>,
    record: &Record,
    report: &Report,
    keep: bool,
) -> io::Result<()> {
    if keep {
        actions.push(Action::UnpinParent);
        return Ok(());
    }
    let original = record
        .package_parent
        .as_ref()
        .ok_or_else(|| io::Error::other("missing package parent record"))?;
    let selected = report
        .ols
        .package_parent
        .as_ref()
        .ok_or_else(|| io::Error::other("missing verified parent plan"))?;
    for site in &report.ols.standalone {
        actions.push(Action::CopyVhost {
            account: site.account.clone(),
            sha256: site.sha256.clone(),
            uid: original.uid,
            gid: original.gid,
            mode: original.mode,
            leaf_sha256: site.leaf_sha256.clone(),
        });
    }
    if selected.already_restored {
        actions.push(Action::RelabelParent);
    } else {
        actions.push(Action::InstallParent {
            sha256: selected.selected_sha256.clone(),
            uid: original.uid,
            gid: original.gid,
            mode: original.mode,
            selinux_type: original.selinux_type.clone(),
            standalone_config: selected.standalone_config.clone(),
        });
    }
    Ok(())
}

fn archive_evidence(
    actions: &mut Vec<Action>,
    target: &Target,
    report: &Report,
    archive: Option<&str>,
    keep: bool,
) -> io::Result<()> {
    if let Some(destination) = archive
        && keep
    {
        actions.push(Action::CopyInstallRecord {
            destination: destination.to_owned(),
        });
    }
    for path in &report.evidence.paths {
        if let Some(destination) = archive {
            let mut excluded_credentials = Vec::new();
            if path == "etc/rustiron" {
                for &credential in CREDENTIALS {
                    if update::metadata(target, credential)?.is_some() {
                        excluded_credentials.push(credential);
                    }
                }
            }
            actions.push(Action::ArchiveEvidence {
                path: path.clone(),
                destination: destination.to_owned(),
                excluded_credentials,
            });
        } else {
            actions.push(Action::DeleteEvidence { path: path.clone() });
        }
    }
    Ok(())
}

fn remove_payload(
    actions: &mut Vec<Action>,
    target: &Target,
    record: &Record,
    report: &Report,
    kept: &[&str],
    keep: bool,
) -> io::Result<()> {
    for path in &report.payload_present {
        if !kept.contains(&path.as_str()) {
            actions.push(Action::RemovePayload {
                path: path.clone(),
                sha256: record.payload[path].sha256.clone(),
            });
        }
    }
    let ancestors: BTreeSet<_> = kept
        .iter()
        .flat_map(|name| Path::new(name).ancestors().skip(1))
        .collect();
    let mut created = record.created_directories.clone();
    created.sort_by(|left, right| {
        right
            .bytes()
            .filter(|&byte| byte == b'/')
            .count()
            .cmp(&left.bytes().filter(|&byte| byte == b'/').count())
            .then_with(|| left.cmp(right))
    });
    for path in created {
        if !ancestors.contains(Path::new(&path)) && directory_present(target, &path)? {
            actions.push(Action::RemoveDirectory { path });
        }
    }
    for path in [PROBES, SITES_ROOT] {
        if (path == PROBES || !keep)
            && record.state_directories.iter().any(|name| name == path)
            && directory_present(target, path)?
            && units::entries(target, path)?.is_empty()
        {
            actions.push(Action::RemoveDirectory {
                path: path.to_owned(),
            });
        }
    }
    if !keep {
        actions.push(Action::CleanRuntime);
    }
    Ok(())
}

fn directory_present(target: &Target, path: &str) -> io::Result<bool> {
    Ok(update::metadata(target, path)?
        .is_some_and(|stat| FileType::from_raw_mode(stat.st_mode) == FileType::Directory))
}

fn policy(
    actions: &mut Vec<Action>,
    record: &Record,
    report: &Report,
    archive: Option<&str>,
    keep: bool,
) {
    for (kind, protocol, port) in &report.selinux.removable_ports {
        actions.push(Action::DeletePort {
            kind: kind.clone(),
            protocol: protocol.clone(),
            port: port.clone(),
        });
    }
    if !report.selinux.loaded_removals.is_empty() {
        actions.push(Action::RemoveModules {
            modules: report.selinux.loaded_removals.clone(),
        });
    }
    if !keep {
        let mut relabelled = record.relabelled.clone();
        if report.sites_mount_kept {
            relabelled.push(SITES_ROOT.to_owned());
        }
        for path in relabelled {
            actions.push(Action::Relabel {
                path,
                recursive: false,
            });
        }
    }
    if let Some(path) = archive {
        actions.push(Action::Relabel {
            path: path.to_owned(),
            recursive: true,
        });
    }
}

fn accounts(actions: &mut Vec<Action>, record: &Record) -> io::Result<()> {
    for name in &record.users {
        if account_id("passwd", name)?.is_some() {
            actions.push(Action::DeleteUser { name: name.clone() });
        }
    }
    for name in &record.groups {
        if account_id("group", name)?.is_some() {
            actions.push(Action::DeleteGroup { name: name.clone() });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timers_precede_services_and_templates_are_excluded() {
        let payload = [
            "usr/lib/systemd/system/rustiron-site-cron.service",
            "usr/lib/systemd/system/rustiron-site-cron.timer",
            "usr/lib/systemd/system/rustiron-admin-helper.service",
            "usr/lib/systemd/system/rustiron-store-relay@.service",
            "usr/lib/systemd/system/rustiron-ols-boot-guard.service",
        ]
        .map(str::to_owned);
        assert_eq!(
            management_units(&payload),
            [
                "rustiron-site-cron.timer",
                "rustiron-admin-helper.service",
                "rustiron-site-cron.service",
            ]
        );
        assert!(relay_unit("rustiron-store-relay@rs_shop.socket"));
        assert!(!relay_unit("rustiron-store-relay@.socket"));
        assert!(!relay_unit("ssh.service"));
    }
}
