//! Verify the bytes of a release index before using its channel map.

use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
};

use clap::ValueEnum;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{installed::ReleaseFacts, transport, version::Version};
use crate::{
    command::{read_bounded, regular_file},
    release::DetachedTrust,
};

const DEFAULT_URL: &str =
    "https://github.com/PerkyZZ999/RustIron/releases/latest/download/releases.json";
pub(super) const INDEX_LIMIT: usize = 1024 * 1024;
const SIGNATURE_LIMIT: usize = 64 * 1024;

#[derive(Clone, Copy, ValueEnum)]
pub(super) enum Channel {
    Stable,
    Beta,
    Nightly,
}

impl Channel {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Beta => "beta",
            Self::Nightly => "nightly",
        }
    }
}

#[derive(Deserialize)]
pub(super) struct Index {
    schema: String,
    #[serde(default)]
    channels: BTreeMap<String, String>,
    #[serde(default)]
    releases: Vec<Value>,
}

impl Index {
    pub(super) fn load(
        file: Option<&Path>,
        url: Option<&str>,
        signature: Option<&Path>,
        trust: &DetachedTrust,
    ) -> io::Result<Self> {
        let (contents, signature) = match (file, url) {
            (Some(_), Some(_)) => {
                return Err(io::Error::other(
                    "provide at most one of --manifest-file or --manifest-url",
                ));
            }
            (Some(path), None) => {
                let default = signature_path(path);
                (
                    read(path, INDEX_LIMIT)?,
                    read(signature.unwrap_or(&default), SIGNATURE_LIMIT)?,
                )
            }
            (None, url) => {
                let url = url.unwrap_or(DEFAULT_URL);
                (
                    transport::fetch(url, INDEX_LIMIT)?,
                    transport::fetch(&format!("{url}.sig"), SIGNATURE_LIMIT)?,
                )
            }
        };
        trust.verify(&contents, &signature)?;
        let index: Self = serde_json::from_slice(&contents).map_err(io::Error::other)?;
        if index.schema != "rustiron-release-index/1" {
            return Err(io::Error::other("invalid releases.json schema"));
        }
        Ok(index)
    }

    pub(super) fn check(&self, installed: ReleaseFacts<'_>, channel: Channel) -> io::Result<Value> {
        let channel = channel.name();
        let mut result = json!({
            "schema": "rustiron-update-check/1",
            "channel": channel,
            "current_version": installed.version,
            "latest_version": null,
            "update_available": false,
            "release": null,
        });
        let Some(latest) = self
            .channels
            .get(channel)
            .filter(|version| !version.is_empty())
        else {
            return Ok(result);
        };
        let mut entries = self
            .releases
            .iter()
            .filter(|entry| entry["version"].as_str() == Some(latest));
        let release = entries.next().ok_or_else(|| {
            io::Error::other(format!(
                "channel {channel} points to missing release {latest}"
            ))
        })?;
        if entries.next().is_some() {
            return Err(io::Error::other(
                "verified index contains duplicate releases for the selected version",
            ));
        }
        let version = Version::parse(latest)?;
        let current = installed.version.map(Version::parse).transpose()?;
        let target_schema = release["journal_schema_version"].as_u64();
        let migration = installed
            .journal_schema_version
            .zip(target_schema)
            .is_some_and(|(before, after)| before < after);

        result["latest_version"] = json!(latest);
        result["update_available"] = json!(current.is_none_or(|current| version > current));
        result["journal_migration_required"] = json!(migration);
        result["release"] = release.clone();
        Ok(result)
    }
}

pub(super) fn signature_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".sig");
    PathBuf::from(name)
}

pub(super) fn read(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    (|| {
        let (file, _) = regular_file(path)?;
        read_bounded(file, limit)
    })()
    .map_err(|error: io::Error| io::Error::other(format!("read {}: {error}", path.display())))
}
