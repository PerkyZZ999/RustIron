//! Read bounded lockfiles, offline feeds and saved observations.

use std::{collections::BTreeSet, io, path::Path};

use serde_json::Value;

use crate::{
    command::{read_bounded, regular_file},
    unique_json,
};

const MAX_INPUT_BYTES: usize = 8 * 1024 * 1024;
pub(super) const MAX_FEED_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Ord, PartialOrd, Eq, PartialEq)]
pub(super) struct Package {
    pub(super) name: String,
    pub(super) version: String,
}

pub(super) fn cargo(repo: &Path) -> io::Result<Vec<Package>> {
    let bytes = read_input(&repo.join("Cargo.lock"), MAX_INPUT_BYTES)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| io::Error::other("invalid Cargo.lock"))?;
    let lock: toml::Value =
        toml::from_str(text).map_err(|_| io::Error::other("invalid Cargo.lock"))?;
    let packages = lock
        .get("package")
        .and_then(toml::Value::as_array)
        .ok_or_else(|| io::Error::other("Cargo.lock missing package list"))?;
    let packages = packages.iter().filter_map(|package| {
        package
            .get("source")?
            .as_str()?
            .starts_with("registry+")
            .then_some(())?;
        let name = package.get("name")?.as_str()?;
        let version = package.get("version")?.as_str()?;
        Some(Package {
            name: nonempty(name)?,
            version: nonempty(version)?,
        })
    });
    Ok(packages.collect::<BTreeSet<_>>().into_iter().collect())
}

pub(super) fn bun(repo: &Path) -> io::Result<Vec<Package>> {
    let bytes = read_input(&repo.join("console/bun.lock"), MAX_INPUT_BYTES)?;
    let lock = unique_json::parse(&without_trailing_commas(&bytes))
        .map_err(|_| io::Error::other("invalid bun.lock"))?;
    let packages = lock["packages"]
        .as_object()
        .ok_or_else(|| io::Error::other("bun.lock missing packages object"))?;
    let packages = packages.values().filter_map(|entry| {
        let (name, version) = entry.as_array()?.first()?.as_str()?.rsplit_once('@')?;
        if name.contains(' ') || version.contains(' ') {
            return None;
        }
        Some(Package {
            name: nonempty(name)?,
            version: nonempty(version)?,
        })
    });
    Ok(packages.collect::<BTreeSet<_>>().into_iter().collect())
}

pub(super) fn observation(path: &Path) -> io::Result<Value> {
    let observation = json_file(path, MAX_INPUT_BYTES, "invalid observation JSON")?;
    if observation["schema"] != "rustiron-lab-observation/1" {
        return Err(io::Error::other("unsupported observation schema"));
    }
    Ok(observation)
}

pub(super) fn matrix(repo: &Path) -> io::Result<Value> {
    json_file(
        &repo.join("crates/control/support-matrix.json"),
        MAX_INPUT_BYTES,
        "invalid support-matrix.json",
    )
}

pub(super) fn bundle(path: &Path) -> io::Result<Value> {
    let bundle = json_file(path, MAX_FEED_BYTES, "invalid offline bundle JSON")?;
    if bundle["schema"] != "rustiron-advisory-bundle/1" {
        return Err(io::Error::other("unsupported offline bundle schema"));
    }
    Ok(bundle)
}

fn json_file(path: &Path, limit: usize, message: &str) -> io::Result<Value> {
    unique_json::parse(&read_input(path, limit)?).map_err(|_| io::Error::other(message.to_owned()))
}

fn read_input(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let (file, _) = regular_file(path)
        .map_err(|_| io::Error::other("cannot open regular advisory watch input"))?;
    read_bounded(file, limit)
        .map_err(|_| io::Error::other("cannot read bounded advisory watch input"))
}

fn nonempty(value: &str) -> Option<String> {
    (!value.is_empty()).then(|| value.to_owned())
}

fn without_trailing_commas(source: &[u8]) -> Vec<u8> {
    let mut cleaned = Vec::with_capacity(source.len());
    let mut in_string = false;
    let mut escaped = false;
    for (index, &byte) in source.iter().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
        } else if byte == b'"' {
            in_string = true;
        } else if byte == b','
            && matches!(
                source[index + 1..]
                    .iter()
                    .find(|byte| !matches!(byte, b' ' | b'\t' | b'\r' | b'\n')),
                Some(b'}' | b']')
            )
        {
            continue;
        }
        cleaned.push(byte);
    }
    cleaned
}
