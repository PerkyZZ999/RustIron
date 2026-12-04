//! Rebuild the channel map from the latest release in each channel.

use std::{
    fs::OpenOptions,
    io::{self, Seek},
    path::{Path, PathBuf},
};

use clap::Args;
use rustiron_host::staged_payload::sha256;
use serde_json::{Value, json};

use super::{
    super::{bundle, index, output, version::Version},
    lock_directory,
};
use crate::workspace;

const SCHEMA: &str = "rustiron-release-index/1";

#[derive(Args)]
pub(super) struct UpdateIndex {
    #[arg(long)]
    index: PathBuf,
    #[arg(long)]
    bundle: PathBuf,
    #[arg(long)]
    bundle_url: String,
    #[arg(long)]
    sig_url: Option<String>,
    #[arg(long)]
    min_upgrade_from: Option<String>,
}

impl UpdateIndex {
    pub(super) fn run(&self) -> io::Result<Value> {
        let default = format!("{}.sig", self.bundle_url);
        let sig_url = self.sig_url.as_deref().unwrap_or(&default);
        if !self.bundle_url.starts_with("https://") || !sig_url.starts_with("https://") {
            return Err(io::Error::other(
                "bundle and signature URLs must use https://",
            ));
        }
        if let Some(version) = &self.min_upgrade_from {
            Version::parse(version)?;
        }
        let mut entry = workspace::run(Path::new("/tmp"), |work| {
            let mut snapshot = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(work.join("bundle"))?;
            bundle::copy_local(&self.bundle, &mut snapshot)?;
            snapshot.rewind()?;
            let hash = sha256(snapshot.try_clone()?)?;
            snapshot.rewind()?;
            let (_, meta) = bundle::unpack(work, snapshot)?;
            bundle::validate_metadata(&meta)?;
            let released_at = meta["built_at"]
                .as_str()
                .ok_or_else(|| io::Error::other("bundle is missing built_at"))?;
            let mut entry = json!({
                "version": meta["version"],
                "channel": meta["channel"],
                "git_commit": meta["git_commit"],
                "released_at": released_at,
                "arch": meta["arch"],
                "os": meta["os"],
                "journal_schema_version": meta["journal_schema_version"],
                "includes_console": meta["includes_console"],
                "bundle_url": self.bundle_url,
                "sig_url": sig_url,
                "bundle_sha256": hash,
            });
            if let Some(url) = meta.get("release_notes_url") {
                entry["release_notes_url"] = url.clone();
            }
            Ok(entry)
        })?;
        if let Some(version) = &self.min_upgrade_from {
            entry["min_upgrade_from"] = json!(version);
        }

        let parent = self
            .index
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let _lock = lock_directory(parent)?;
        let mut doc = match self.index.symlink_metadata() {
            Ok(_) => {
                serde_json::from_slice::<Value>(&index::read(&self.index, index::INDEX_LIMIT)?)
                    .map_err(io::Error::other)?
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                json!({"schema": SCHEMA, "channels": {}, "releases": []})
            }
            Err(error) => return Err(error),
        };
        if doc["schema"] != SCHEMA {
            return Err(io::Error::other("invalid releases.json schema"));
        }
        let releases = doc["releases"]
            .as_array_mut()
            .ok_or_else(|| io::Error::other("existing index lacks a releases array"))?;
        releases.retain(|old| old["version"] != entry["version"]);
        releases.push(entry);
        let mut versions = releases
            .iter()
            .map(|release| {
                let version = Version::parse(release["version"].as_str().unwrap_or_default())?;
                Ok((version, release))
            })
            .collect::<io::Result<Vec<_>>>()?;
        versions.sort_by(|(left, _), (right, _)| right.cmp(left));
        let mut channels = serde_json::Map::new();
        for (_, release) in &versions {
            if let Some(channel @ ("stable" | "beta" | "nightly")) = release["channel"].as_str() {
                channels
                    .entry(channel)
                    .or_insert_with(|| release["version"].clone());
            }
        }
        doc["releases"] = Value::Array(
            versions
                .into_iter()
                .map(|(_, release)| release.clone())
                .collect(),
        );
        doc["channels"] = Value::Object(channels);
        let bytes = output::json(&doc)?;
        if bytes.len() > index::INDEX_LIMIT {
            return Err(io::Error::other("release index exceeds size limit"));
        }
        output::write_result(&self.index, &bytes)?;
        Ok(doc)
    }
}
