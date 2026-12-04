//! Verify an assembled root and install it on a fresh host.

pub(crate) mod host;
pub(crate) mod ols;

use std::{io, path::PathBuf, process::ExitCode};

use clap::Args;
use serde::Serialize;

use crate::{
    conflicts::{self, PackageParent, SITES_ROOT},
    inventory::{
        LSPHP, MODULES, PARENT_TEMPLATE, STATE_DIRECTORIES, SYSUSERS_GROUPS, SYSUSERS_USERS,
    },
    offline::{OfflineRoot, Payload},
    prerequisites,
    release::{ReleaseOptions, ReleaseTrust},
    target::Target,
};

pub(crate) const INSTALL_RECORD: &str = "var/lib/rustiron/install-record.json";

#[derive(Args)]
pub(crate) struct Install {
    install_root: PathBuf,
    management_root: PathBuf,
    host_job_root: PathBuf,
    job_profile: PathBuf,
    #[command(flatten)]
    release: ReleaseOptions,
}

struct Prepared<'a> {
    offline: OfflineRoot<'a>,
    target: Target,
}

impl Install {
    pub(crate) fn run(&self) -> ExitCode {
        let prepared = match self.prepare() {
            Ok(prepared) => prepared,
            Err(error) => {
                eprintln!("REFUSED {error}");
                return ExitCode::FAILURE;
            }
        };
        let findings = conflicts::inspect();
        if !findings.is_empty() {
            for reason in findings {
                eprintln!("REFUSED {reason}");
            }
            return ExitCode::FAILURE;
        }
        match prepared.offline.release {
            ReleaseTrust::Signed {
                namespace,
                signer_id,
                ..
            } => {
                println!(
                    "PASS release signature verified (namespace={namespace}, signer={signer_id})"
                );
            }
            ReleaseTrust::UnsignedLab { .. } => {
                println!("WARN unsigned lab install explicitly requested (--allow-unsigned-lab)");
            }
        }
        println!("PASS install root and fresh-host checks");
        match prepared.apply() {
            Ok(()) => {
                println!("PASS installed; no Rustiron unit was enabled or started");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("FAILED incomplete installation: {error}");
                ExitCode::FAILURE
            }
        }
    }

    fn prepare(&self) -> io::Result<Prepared<'_>> {
        let offline = OfflineRoot::verify(
            &self.install_root,
            &self.management_root,
            &self.host_job_root,
            &self.job_profile,
            &self.release,
        )?;
        prerequisites::verify()?;
        host::require_install_policy()?;
        let target = Target::open()?;
        target.require_absent(offline.files.keys().copied())?;
        Ok(Prepared { offline, target })
    }
}

impl Prepared<'_> {
    fn apply(&self) -> io::Result<()> {
        let original = conflicts::package_parent()?;
        let kept_sites = conflicts::kept_sites_mount()?;
        let target = &self.target;
        let created = target.missing_directories(&self.offline.directories)?;
        let state_dirs: std::collections::BTreeMap<_, _> = STATE_DIRECTORIES
            .iter()
            .copied()
            .filter(|(name, _)| !kept_sites || *name != SITES_ROOT)
            .collect();
        let template = self
            .offline
            .files
            .get(PARENT_TEMPLATE)
            .ok_or_else(|| io::Error::other("OLS parent template is absent"))?;
        let record = record_bytes(&InstallRecord {
            schema: "rustiron-install-record/1",
            payload: &self.offline.files,
            created_directories: &created,
            state_directories: state_dirs.keys().copied().collect(),
            sites_mount_kept: kept_sites,
            package_parent: &original,
            shipped_parent_sha256: &template.sha256,
            modules: MODULES,
            users: SYSUSERS_USERS,
            groups: SYSUSERS_GROUPS,
            relabelled: [LSPHP],
            serving_kept: false,
            release_signature: &self.offline.release,
        })?;
        if kept_sites {
            println!("KEPT empty mount point /{SITES_ROOT}");
        }
        for (name, mode) in state_dirs {
            target.create_directory(name, mode)?;
        }
        target.write_new(INSTALL_RECORD, &record, 0o400)?;
        println!("INSTALLED /{INSTALL_RECORD}");
        for name in &created {
            target.create_directory(name, 0o755)?;
        }
        for name in self.offline.files.keys() {
            target.copy_file(&self.offline.root, name)?;
        }
        host::configure(&self.offline.files)?;
        host::receipt_key()?;
        ols::replace_and_seal(target, &original, &template.sha256)
    }
}

#[derive(Serialize)]
struct InstallRecord<'a> {
    schema: &'static str,
    payload: &'a Payload,
    created_directories: &'a [String],
    state_directories: Vec<&'static str>,
    sites_mount_kept: bool,
    package_parent: &'a PackageParent,
    shipped_parent_sha256: &'a str,
    modules: &'static [&'static str],
    users: &'static [&'static str],
    groups: &'static [&'static str],
    relabelled: [&'static str; 1],
    serving_kept: bool,
    release_signature: &'a ReleaseTrust<'a>,
}

fn record_bytes(record: &InstallRecord<'_>) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let formatter = serde_json::ser::PrettyFormatter::with_indent(b" ");
    let mut serializer = serde_json::Serializer::with_formatter(&mut bytes, formatter);
    let value = serde_json::to_value(record).map_err(io::Error::other)?;
    value.serialize(&mut serializer).map_err(io::Error::other)?;
    bytes.push(b'\n');
    Ok(bytes)
}
