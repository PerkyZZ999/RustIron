//! Retain the old payload, apply the verified delta, and publish completion.

use std::{collections::BTreeMap, fs::File, io, path::Path};

use rustiron_host::staged_payload::ExpectedFile;
use serde::Serialize;

use super::{
    ReleaseEffects, files, host,
    plan::{self, Changes},
    record::{self, FILES, MANIFEST, OLD_RECORD, Record},
    units,
};
use crate::{
    conflicts::SITES_ROOT, install::INSTALL_RECORD, inventory::STATE_DIRECTORIES,
    offline::OfflineRoot, release::ReleaseTrust, target::Target,
};

pub(super) enum Source<'a> {
    Incoming(OfflineRoot<'a>),
    Retained {
        folder: String,
        previous: Record,
        cleanup: Vec<String>,
    },
}

impl Source<'_> {
    pub(super) fn mode(&self) -> &'static str {
        match self {
            Self::Incoming(_) => "update",
            Self::Retained { .. } => "rollback",
        }
    }

    pub(super) fn expected(&self, name: &str) -> &ExpectedFile {
        match self {
            Self::Incoming(incoming) => &incoming.files[name],
            Self::Retained { previous, .. } => &previous.payload[name],
        }
    }

    fn copy(&self, target: &Target, name: &str, destination: &mut File) -> io::Result<()> {
        match self {
            Self::Incoming(incoming) => incoming.root.copy_file(name, destination),
            Self::Retained { folder, .. } => {
                files::copy_from(target, &format!("{folder}/{FILES}/{name}"), destination)
            }
        }
    }

    fn cleanup(&self) -> Vec<&str> {
        match self {
            Self::Incoming(_) => Vec::new(),
            Self::Retained { cleanup, .. } => {
                let mut names: Vec<_> = cleanup.iter().map(String::as_str).collect();
                names.sort_unstable_by(|a, b| b.cmp(a));
                names
            }
        }
    }
}

#[derive(Serialize)]
struct Manifest<'a> {
    schema: &'static str,
    mode: &'static str,
    state: &'static str,
    changed: &'a [String],
    added: &'a [String],
    removed: &'a [String],
    stopped: &'a [&'a str],
    created_folders: Vec<&'a str>,
    record_before_sha256: String,
    record_after_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    release_signature: Option<&'a ReleaseTrust<'a>>,
}

pub(super) enum Completion<'a> {
    Core { leave_stopped: bool },
    Release(&'a mut dyn ReleaseEffects),
}

pub(super) fn execute(
    target: &Target,
    current: &Record,
    changes: &Changes,
    source: &Source<'_>,
    active: &[&str],
    mut completion: Completion<'_>,
) -> io::Result<String> {
    let modules = changes
        .removed
        .iter()
        .map(|path| host::removed_module(path))
        .collect::<io::Result<Vec<_>>>()?;
    let modules: Vec<_> = modules.into_iter().flatten().collect();
    let payload_changes =
        !changes.changed.is_empty() || !changes.added.is_empty() || !changes.removed.is_empty();
    let directories = if payload_changes {
        directories(target, changes, source)?
    } else {
        BTreeMap::new()
    };
    let folder = files::new_folder(target)?;
    let next = match source {
        Source::Incoming(_) if !payload_changes => current.bytes.clone(),
        Source::Incoming(incoming) => {
            let created = directories.iter().filter_map(|(name, kind)| {
                matches!(kind, Directory::Payload).then_some(name.as_str())
            });
            let state = directories.iter().filter_map(|(name, kind)| {
                matches!(kind, Directory::State(_)).then_some(name.as_str())
            });
            record::updated(current, &incoming.files, &folder, created, state)?
        }
        Source::Retained { previous, .. } => previous.bytes.clone(),
    };
    let manifest_path = format!("{folder}/{MANIFEST}");
    let mut manifest = Manifest {
        schema: "rustiron-update/1",
        mode: source.mode(),
        state: "started",
        changed: &changes.changed,
        added: &changes.added,
        removed: &changes.removed,
        stopped: active,
        created_folders: directories.keys().map(String::as_str).collect(),
        record_before_sha256: record::hash_bytes(&current.bytes),
        record_after_sha256: record::hash_bytes(&next),
        release_signature: match source {
            Source::Incoming(incoming) => Some(&incoming.release),
            Source::Retained { .. } => None,
        },
    };

    keep_previous(target, current, changes, &folder)?;
    target.write_new(&manifest_path, &record::encode(&manifest)?, 0o600)?;
    target.write_new(files::PENDING, format!("/{folder}\n").as_bytes(), 0o400)?;
    println!("UPDATE FOLDER /{folder}");
    let result = (|| {
        host::stop(active)?;
        if let Err(busy) = units::refuse_busy() {
            host::start(active)?;
            manifest.state = "aborted";
            files::replace_bytes(target, &manifest_path, &record::encode(&manifest)?, 0o400)?;
            files::unlink(target, files::PENDING)?;
            return Err(busy);
        }
        if let Completion::Release(effects) = &mut completion {
            effects.preserve(target, &folder)?;
        }
        if payload_changes {
            apply_payload(target, changes, source, &directories, &modules)?;
        }
        if next != current.bytes {
            files::replace_bytes(target, INSTALL_RECORD, &next, 0o400)?;
        }
        if let Completion::Release(effects) = &mut completion {
            effects.finish(target, &folder, active)?;
        }
        manifest.state = "complete";
        files::replace_bytes(target, &manifest_path, &record::encode(&manifest)?, 0o400)?;
        match completion {
            Completion::Core {
                leave_stopped: true,
            } => {
                for unit in active {
                    println!("STOPPED {unit} (left stopped for the journal migration)");
                }
            }
            Completion::Core {
                leave_stopped: false,
            } => host::start(active)?,
            Completion::Release(_) => (),
        }
        files::unlink(target, files::PENDING)?;
        Ok(())
    })();
    if let Err(error) = result {
        let label = if manifest.state == "aborted" {
            "FAILED"
        } else {
            "FAILED incomplete"
        };
        return Err(io::Error::other(format!(
            "{label} {}: {error}. The kept copies are in /{folder}",
            source.mode()
        )));
    }
    Ok(folder)
}

fn keep_previous(
    target: &Target,
    current: &Record,
    changes: &Changes,
    folder: &str,
) -> io::Result<()> {
    for name in changes.changed.iter().chain(&changes.removed) {
        let mut parent = format!("{folder}/{FILES}");
        if let Some((ancestors, _)) = name.rsplit_once('/') {
            for part in ancestors.split('/') {
                parent.push('/');
                parent.push_str(part);
                files::ensure_directory(target, &parent, 0o700)?;
            }
        }
        let path = format!("{folder}/{FILES}/{name}");
        files::replace(
            target,
            &path,
            0o400,
            &current.payload[name].sha256,
            true,
            |file| files::copy_from(target, name, file),
        )?;
    }
    target.write_new(&format!("{folder}/{OLD_RECORD}"), &current.bytes, 0o400)
}

fn apply_payload(
    target: &Target,
    changes: &Changes,
    source: &Source<'_>,
    directories: &BTreeMap<String, Directory>,
    modules: &[&str],
) -> io::Result<()> {
    for (name, kind) in directories {
        target.create_directory(name, kind.mode())?;
    }
    for (names, new, label) in [
        (&changes.changed, false, "REPLACED"),
        (&changes.added, true, "ADDED"),
    ] {
        for name in names {
            let expected = source.expected(name);
            files::replace(target, name, expected.mode, &expected.sha256, new, |file| {
                source.copy(target, name, file)
            })?;
            println!("{label} /{name} sha256={}", expected.sha256);
        }
    }
    host::unload(modules)?;
    for name in &changes.removed {
        files::unlink(target, name)?;
        println!("REMOVED /{name}");
    }
    for name in source.cleanup() {
        files::remove_empty(target, name)?;
    }
    let paths: Vec<_> = directories
        .keys()
        .chain(&changes.changed)
        .chain(&changes.added)
        .map(String::as_str)
        .collect();
    host::finish(&paths)
}

#[derive(Clone, Copy)]
enum Directory {
    Payload,
    State(u32),
}

impl Directory {
    fn mode(self) -> u32 {
        match self {
            Self::Payload => 0o755,
            Self::State(mode) => mode,
        }
    }
}

fn directories(
    target: &Target,
    changes: &Changes,
    source: &Source<'_>,
) -> io::Result<BTreeMap<String, Directory>> {
    let mut needed = BTreeMap::new();
    for name in &changes.added {
        let parent = Path::new(name)
            .parent()
            .ok_or_else(|| io::Error::other("added file has no parent"))?;
        if plan::folder_exists(target, parent)? {
            continue;
        }
        if plan::creatable_parent(name).is_none() {
            return Err(io::Error::other(format!(
                "the folder of added /{name} does not exist"
            )));
        }
        needed.insert(parent.to_string_lossy().into_owned(), Directory::Payload);
    }
    if matches!(source, Source::Incoming(_)) {
        let states: BTreeMap<_, _> = STATE_DIRECTORIES.iter().copied().collect();
        for (name, mode) in states {
            if name == SITES_ROOT || record::metadata(target, name)?.is_some() {
                continue;
            }
            let parent = Path::new(name)
                .parent()
                .ok_or_else(|| io::Error::other("state folder has no parent"))?;
            if needed.contains_key(parent.to_string_lossy().as_ref())
                || plan::folder_exists(target, parent)?
            {
                needed.insert(name.to_owned(), Directory::State(mode));
            }
        }
    }
    Ok(needed)
}
