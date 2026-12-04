//! Validate that a removal record names only files and identities from the product.

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::Path,
};

use rustiron_host::staged_payload::{ExpectedFile, sha256};
use rustix::fs::{self, FileType};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    command::read_bounded,
    install::INSTALL_RECORD,
    inventory::{self, LSPHP, MODULES, STATE_DIRECTORIES, SYSUSERS_GROUPS, SYSUSERS_USERS},
    target::Target,
    update,
};

#[derive(Deserialize)]
pub(super) struct Record {
    schema: String,
    pub(super) payload: BTreeMap<String, ExpectedFile>,
    pub(super) created_directories: Vec<String>,
    pub(super) state_directories: Vec<String>,
    pub(super) modules: Vec<String>,
    pub(super) users: Vec<String>,
    pub(super) groups: Vec<String>,
    pub(super) relabelled: Vec<String>,
    sites_mount_kept: bool,
    serving_kept: bool,
    pub(super) shipped_parent_sha256: String,
    pub(super) package_parent: Option<PackageParent>,
}

#[derive(Deserialize)]
pub(super) struct PackageParent {
    pub(super) sha256: String,
    pub(super) mode: u32,
    pub(super) uid: u32,
    pub(super) gid: u32,
    pub(super) selinux_type: Option<String>,
}

impl Record {
    pub(super) fn read(target: &Target) -> io::Result<(Self, Value)> {
        let file = update::trusted_file(target, INSTALL_RECORD)?;
        let bytes = read_bounded(file, 256 * 1024)?;
        let record = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        let original = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        Ok((record, original))
    }

    pub(super) fn serving_flags(&self) -> (bool, bool) {
        (self.sites_mount_kept, self.serving_kept)
    }

    pub(super) fn validate(&self, problems: &mut Vec<String>) {
        if self.schema != "rustiron-install-record/1" {
            problems.push("unrecognized install record".into());
        }

        let mut files = inventory::management_files();
        files.extend(inventory::job_files());
        for (name, entry) in &self.payload {
            match files.get(name.as_str()) {
                None => problems.push(format!(
                    "install record names /{name}, which is not a product file"
                )),
                Some(mode) if *mode != entry.mode || !update::is_digest(&entry.sha256) => {
                    problems.push(format!("install record entry for /{name} is not valid"));
                }
                Some(_) => (),
            }
        }
        let states: BTreeSet<_> = STATE_DIRECTORIES.iter().map(|(name, _)| *name).collect();
        let directories = files
            .keys()
            .copied()
            .chain(states.iter().copied())
            .flat_map(|name| Path::new(name).ancestors().skip(1))
            .filter_map(Path::to_str)
            .filter(|name| !name.is_empty() && !states.contains(name))
            .collect();
        for (key, names, allowed) in [
            (
                "created_directories",
                &self.created_directories,
                directories,
            ),
            ("state_directories", &self.state_directories, states),
            ("modules", &self.modules, MODULES.iter().copied().collect()),
            (
                "users",
                &self.users,
                SYSUSERS_USERS.iter().copied().collect(),
            ),
            (
                "groups",
                &self.groups,
                SYSUSERS_GROUPS.iter().copied().collect(),
            ),
            ("relabelled", &self.relabelled, BTreeSet::from([LSPHP])),
        ] {
            for name in names {
                if !allowed.contains(name.as_str()) {
                    problems.push(format!(
                        "install record names {name} in {key}, which the product does not make"
                    ));
                }
            }
        }
        if !update::is_digest(&self.shipped_parent_sha256) {
            problems.push("install record has no shipped parent digest".into());
        }
        if self
            .package_parent
            .as_ref()
            .is_some_and(|parent| !update::is_digest(&parent.sha256) || parent.mode > 0o777)
        {
            problems.push("install record has an invalid package parent entry".into());
        }
    }
}

pub(super) fn reduce(
    target: &Target,
    original: &mut Value,
    kept_payload: &[String],
    modules: &[&str],
) -> io::Result<()> {
    const SERVING_STATE: &[&str] = &[
        "etc/rustiron-ols",
        "etc/rustiron-ols/generations",
        "etc/rustiron-ejected",
        "srv/sites",
        "var/lib/rustiron",
        "var/lib/rustiron/ols-package",
    ];
    let needed: BTreeSet<_> = kept_payload
        .iter()
        .flat_map(|name| Path::new(name).ancestors().skip(1))
        .collect();
    let object = original
        .as_object_mut()
        .ok_or_else(|| io::Error::other("invalid install record"))?;
    object
        .get_mut("payload")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| io::Error::other("missing install record payload"))?
        .retain(|name, _| kept_payload.contains(name));
    let probes = update::metadata(target, "srv/restore-probes")?
        .is_some_and(|stat| FileType::from_raw_mode(stat.st_mode) == FileType::Directory);
    for field in ["created_directories", "state_directories"] {
        let entries = object
            .get_mut(field)
            .and_then(Value::as_array_mut)
            .ok_or_else(|| io::Error::other(format!("missing install record {field}")))?;
        entries.retain(|entry| {
            entry.as_str().is_some_and(|name| {
                if field == "created_directories" {
                    needed.contains(Path::new(name))
                } else {
                    SERVING_STATE.contains(&name) || (probes && name == "srv/restore-probes")
                }
            })
        });
        entries.sort_by(|left, right| left.as_str().cmp(&right.as_str()));
    }
    for (field, value) in [
        ("modules", json!(modules)),
        ("users", json!([])),
        ("groups", json!([])),
        ("serving_kept", json!(true)),
    ] {
        object.insert(field.to_owned(), value);
    }
    let mut bytes = serde_json::to_vec_pretty(original).map_err(io::Error::other)?;
    bytes.push(b'\n');
    update::replace_bytes(target, INSTALL_RECORD, &bytes, 0o400)
}

pub(super) fn present(target: &Target, name: &str, expected: &ExpectedFile) -> io::Result<bool> {
    if update::metadata(target, name)?.is_none() {
        return Ok(false);
    }
    let matches = (|| -> io::Result<bool> {
        let file = update::trusted_file(target, name)?;
        let stat = fs::fstat(&file)?;
        Ok(
            FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
                && stat.st_mode & 0o7777 == expected.mode
                && sha256(file)? == expected.sha256,
        )
    })();
    if matches.unwrap_or(false) {
        return Ok(true);
    }
    Err(io::Error::other(format!(
        "/{name} differs from the installed file"
    )))
}
