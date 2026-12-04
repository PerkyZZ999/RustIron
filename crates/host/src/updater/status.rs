//! Present operator status and retained rollback points.

use std::{
    fs,
    path::{Path, PathBuf},
};

use serde::Serialize;
use serde_json::Value;

use super::{
    installed::{InstalledVersion, document},
    journal::MARK,
};
use crate::{
    command::{read_bounded, regular_file},
    install::INSTALL_RECORD,
};

const UPDATES: &str = "var/lib/rustiron/updates";

#[derive(Serialize)]
pub(super) struct Status {
    schema: &'static str,
    installed: bool,
    version: Option<String>,
    git_commit: Option<String>,
    channel: Option<String>,
    journal_schema_version: Option<u64>,
    updated_at: Option<String>,
    payload_files: usize,
    release_signature: Value,
    update_history: Value,
    available_rollbacks: Vec<PathBuf>,
    admission_mark: Option<String>,
}

impl Status {
    pub(super) fn read(root: &Path) -> Self {
        let install = document(&root.join(INSTALL_RECORD)).unwrap_or_default();
        let installed = InstalledVersion::read(root);
        let facts = installed.facts();
        let text = |key| installed.text(key).map(str::to_owned);
        Self {
            schema: "rustiron-updater-status/1",
            installed: install.is_object(),
            version: facts.version.map(str::to_owned),
            git_commit: text("git_commit"),
            channel: text("channel"),
            journal_schema_version: facts.journal_schema_version,
            updated_at: text("updated_at"),
            payload_files: install["payload"]
                .as_object()
                .map_or(0, serde_json::Map::len),
            release_signature: install["release_signature"].clone(),
            update_history: install
                .get("updates")
                .cloned()
                .unwrap_or_else(|| Value::Array(Vec::new())),
            available_rollbacks: rollback_points(&root.join(UPDATES)),
            admission_mark: regular_file(&root.join(MARK))
                .ok()
                .and_then(|(file, _)| read_bounded(file, 4096).ok())
                .map(|bytes| String::from_utf8_lossy(&bytes).trim().to_owned()),
        }
    }

    pub(super) fn print(&self) {
        println!(
            "Installed: {} | Version: {} | Commit: {}",
            if self.installed { "True" } else { "False" },
            self.version.as_deref().unwrap_or("untracked"),
            self.git_commit.as_deref().unwrap_or("unknown"),
        );
        println!(
            "Payload files: {} | Rollback points: {}",
            self.payload_files,
            self.available_rollbacks.len()
        );
        if self.release_signature.is_object() {
            let show = |name| self.release_signature[name].as_str().unwrap_or("None");
            let verified = self.release_signature["verified"]
                .as_bool()
                .map_or("None", |value| if value { "True" } else { "False" });
            println!(
                "Release trust: verified={verified} signer={} ns={}",
                show("signer_id"),
                show("namespace")
            );
        }
    }
}

fn rollback_points(dir: &Path) -> Vec<PathBuf> {
    if !fs::symlink_metadata(dir).is_ok_and(|metadata| metadata.is_dir()) {
        return Vec::new();
    }
    let Ok(entries) = dir.read_dir() else {
        return Vec::new();
    };
    let mut points: Vec<_> = entries
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .map(|entry| entry.path())
        .filter(|path| {
            document(&path.join("update.json")).is_some_and(|value| value["state"] == "complete")
        })
        .collect();
    points.sort_unstable_by(|a, b| b.cmp(a));
    points
}
