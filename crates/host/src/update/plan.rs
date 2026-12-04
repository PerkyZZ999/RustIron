//! Compare a verified incoming payload or a retained rollback point with the installed files.

use std::{
    collections::BTreeMap,
    io::{self, Write},
    path::Path,
};

use rustiron_host::staged_payload::ExpectedFile;

use super::record::{self, FILES, Manifest, Record};
use crate::{inventory::PARENT_TEMPLATE, offline::Payload, target::Target};

pub(super) const MODULE_PREFIX: &str = "usr/share/rustiron/selinux/";
pub(super) const JOURNALD_DROPIN: &str = "etc/systemd/journald.conf.d/50-rustiron-persistent.conf";

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Changes {
    pub(super) changed: Vec<String>,
    pub(super) added: Vec<String>,
    pub(super) removed: Vec<String>,
}

impl Changes {
    fn between(
        current: &Record,
        next: &BTreeMap<&str, &ExpectedFile>,
        problems: &mut Vec<String>,
    ) -> Self {
        let mut differences = Self::default();
        for (name, before) in &current.payload {
            match next.get(name.as_str()) {
                None => differences.removed.push(name.clone()),
                Some(after) if before.mode != after.mode => {
                    problems.push(format!("mode of /{name} differs from the install record"));
                }
                Some(after) if before.sha256 != after.sha256 => {
                    differences.changed.push(name.clone())
                }
                Some(_) => (),
            }
        }
        for &name in next.keys() {
            if !current.payload.contains_key(name) {
                differences.added.push(name.to_owned());
            }
        }
        differences
    }

    fn verify_manifest(&self, manifest: &Manifest) -> io::Result<()> {
        // The manifest describes the forward update. These differences describe its reversal.
        let mut changed = manifest.changed.clone();
        let mut added = manifest.added.clone();
        let mut removed = manifest.removed.clone();
        changed.sort_unstable();
        added.sort_unstable();
        removed.sort_unstable();
        if changed != self.changed
            || added != self.removed
            || removed != self.added
            || manifest
                .created_folders
                .iter()
                .any(|name| !record::normalized(name))
        {
            return Err(io::Error::other(
                "update manifest does not match the recorded payload changes",
            ));
        }
        Ok(())
    }

    pub(super) fn report<'a>(
        &self,
        current: &Record,
        next: impl Fn(&str) -> &'a ExpectedFile,
        output: &mut dyn Write,
    ) -> io::Result<usize> {
        for name in &self.changed {
            writeln!(
                output,
                "CHANGE /{name} {} -> {}",
                current.payload[name].sha256,
                next(name).sha256
            )?;
        }
        for name in &self.added {
            writeln!(output, "ADD /{name} {}", next(name).sha256)?;
        }
        for name in &self.removed {
            writeln!(output, "REMOVE /{name}")?;
        }
        Ok(self.changed.len() + self.added.len() + self.removed.len())
    }
}

pub(super) fn update(target: &Target, current: &Record, incoming: &Payload) -> io::Result<Changes> {
    let next: BTreeMap<_, _> = incoming.iter().map(|(&name, file)| (name, file)).collect();
    let mut problems = Vec::new();
    let changes = Changes::between(current, &next, &mut problems);
    for name in &changes.added {
        if record::metadata(target, name)?.is_some() {
            problems.push(format!("/{name} exists but is not in the install record"));
        } else if !added_parent_available(target, name)? {
            problems.push(format!("the folder of added /{name} does not exist"));
        }
    }
    for name in &changes.removed {
        if name.starts_with(MODULE_PREFIX) {
            problems.push(format!(
                "the release removes the SELinux module /{name}; that needs its own procedure"
            ));
        }
    }
    if next
        .get(PARENT_TEMPLATE)
        .is_none_or(|template| template.sha256 != current.shipped_parent_sha256)
    {
        problems.push(
            "the shipped OLS parent template changes; the parent needs its own procedure"
                .to_owned(),
        );
    }
    current.verify_installed(target, &mut problems)?;
    require_no_problems(problems)?;
    Ok(changes)
}

pub(super) struct Rollback {
    pub(super) previous: Record,
    pub(super) changes: Changes,
    pub(super) cleanup: Vec<String>,
}

pub(super) fn rollback(target: &Target, current: &Record, folder: &str) -> io::Result<Rollback> {
    let previous = Record::read(target, &format!("{folder}/{}", record::OLD_RECORD))?;
    let manifest = Manifest::verified(target, folder, current, &previous)?;
    let next: BTreeMap<_, _> = previous
        .payload
        .iter()
        .map(|(name, file)| (name.as_str(), file))
        .collect();
    let mut problems = Vec::new();
    let changes = Changes::between(current, &next, &mut problems);
    changes.verify_manifest(&manifest)?;
    current.verify_installed(target, &mut problems)?;
    for name in changes.changed.iter().chain(&changes.added) {
        let path = format!("{folder}/{FILES}/{name}");
        if record::digest(target, &path)? != next[name.as_str()].sha256 {
            problems.push(format!("kept copy of /{name} differs from the old record"));
        }
    }
    for name in &changes.added {
        if record::metadata(target, name)?.is_some() {
            problems.push(format!("/{name}, removed by the update, exists again"));
        }
    }
    require_no_problems(problems)?;
    let cleanup = allowed_cleanup(manifest)?;
    Ok(Rollback {
        previous,
        changes,
        cleanup,
    })
}

fn added_parent_available(target: &Target, name: &str) -> io::Result<bool> {
    let parent = Path::new(name)
        .parent()
        .ok_or_else(|| io::Error::other("added file has no parent"))?;
    if folder_exists(target, parent)? {
        return Ok(true);
    }
    if let Some(ancestor) = creatable_parent(name).and_then(Path::parent) {
        return folder_exists(target, ancestor);
    }
    Ok(false)
}

pub(super) fn creatable_parent(name: &str) -> Option<&Path> {
    let parent = Path::new(name).parent()?;
    let allowed = name == JOURNALD_DROPIN
        || [
            Path::new("usr/share/rustiron"),
            Path::new("usr/libexec/rustiron"),
        ]
        .iter()
        .any(|tree| parent != *tree && parent.starts_with(tree));
    allowed.then_some(parent)
}

fn allowed_cleanup(manifest: Manifest) -> io::Result<Vec<String>> {
    use crate::{conflicts::SITES_ROOT, inventory::STATE_DIRECTORIES};
    let valid = |folder: &str| {
        (folder != SITES_ROOT && STATE_DIRECTORIES.iter().any(|(name, _)| *name == folder))
            || manifest
                .added
                .iter()
                .any(|file| creatable_parent(file) == Some(Path::new(folder)))
    };
    if manifest.created_folders.iter().any(|folder| !valid(folder)) {
        return Err(io::Error::other(
            "rollback manifest names a folder outside the update scope",
        ));
    }
    Ok(manifest.created_folders)
}

pub(super) fn folder_exists(target: &Target, path: &Path) -> io::Result<bool> {
    match target.folder(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn require_no_problems(problems: Vec<String>) -> io::Result<()> {
    if problems.is_empty() {
        return Ok(());
    }
    Err(io::Error::other(problems.join("\n")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(payload: &str, mode: u32) -> ExpectedFile {
        ExpectedFile {
            sha256: payload.to_owned(),
            mode,
        }
    }

    #[test]
    fn distinguishes_changes_additions_removals_and_mode_drift() {
        let current = Record {
            bytes: Vec::new(),
            payload: BTreeMap::from([
                ("changed".to_owned(), file("old", 0o644)),
                ("removed".to_owned(), file("old", 0o755)),
                ("mode".to_owned(), file("same", 0o755)),
                ("unchanged".to_owned(), file("same", 0o644)),
            ]),
            shipped_parent_sha256: String::new(),
        };
        let next = BTreeMap::from([
            ("changed", file("new", 0o644)),
            ("added", file("new", 0o644)),
            ("mode", file("same", 0o700)),
            ("unchanged", file("same", 0o644)),
        ]);
        let refs = next.iter().map(|(&name, file)| (name, file)).collect();
        let mut problems = Vec::new();
        let changes = Changes::between(&current, &refs, &mut problems);
        assert_eq!(
            changes,
            Changes {
                changed: vec!["changed".to_owned()],
                added: vec!["added".to_owned()],
                removed: vec!["removed".to_owned()],
            }
        );
        assert_eq!(problems, ["mode of /mode differs from the install record"]);
    }
}
