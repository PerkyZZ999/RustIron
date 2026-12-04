//! Validate the installed payload and the durable rollback records.

use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read},
    path::{Component, Path},
};

use rustiron_host::staged_payload::{ExpectedFile, sha256};
use rustix::fs::{self, AtFlags, FileType, Mode, OFlags, Stat};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::{install::INSTALL_RECORD, target::Target};

pub(super) const UPDATES: &str = "var/lib/rustiron/updates";
pub(super) const OLD_RECORD: &str = "install-record.before.json";
pub(super) const MANIFEST: &str = "update.json";
pub(super) const FILES: &str = "files";
const RECORD_LIMIT: u64 = 256 * 1024;

pub(super) struct Record {
    pub(super) bytes: Vec<u8>,
    pub(super) payload: BTreeMap<String, ExpectedFile>,
    pub(super) shipped_parent_sha256: String,
}

#[derive(Deserialize)]
struct Document {
    schema: String,
    payload: BTreeMap<String, ExpectedFile>,
    shipped_parent_sha256: String,
}

impl Record {
    pub(super) fn installed(target: &Target) -> io::Result<Self> {
        Self::read(target, INSTALL_RECORD)
    }

    pub(super) fn read(target: &Target, path: &str) -> io::Result<Self> {
        Self::parse(read_record(target, path)?)
    }

    fn parse(bytes: Vec<u8>) -> io::Result<Self> {
        let record: Document = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        if record.schema != "rustiron-install-record/1" {
            return Err(io::Error::other("unrecognized install record schema"));
        }
        for (name, expected) in &record.payload {
            if !normalized(name) || !is_digest(&expected.sha256) || expected.mode & !0o7777 != 0 {
                return Err(io::Error::other(
                    "install record has an invalid payload entry",
                ));
            }
        }
        if record.payload.is_empty() || !is_digest(&record.shipped_parent_sha256) {
            return Err(io::Error::other(
                "install record lacks payload or shipped OLS parent digest",
            ));
        }
        Ok(Self {
            bytes,
            payload: record.payload,
            shipped_parent_sha256: record.shipped_parent_sha256,
        })
    }

    pub(super) fn verify_installed(
        &self,
        target: &Target,
        problems: &mut Vec<String>,
    ) -> io::Result<()> {
        for (name, expected) in &self.payload {
            let Some(stat) = metadata(target, name)? else {
                problems.push(format!("/{name} is missing"));
                continue;
            };
            if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile || stat.st_nlink != 1
            {
                problems.push(format!("/{name} is not a single-link regular file"));
                continue;
            }
            if stat.st_uid != 0 || stat.st_gid != 0 || stat.st_mode & 0o7777 != expected.mode {
                problems.push(format!(
                    "/{name} has another owner or mode than the install record"
                ));
                continue;
            }
            match self::digest(target, name) {
                Ok(digest) if digest == expected.sha256 => (),
                Ok(_) => problems.push(format!("/{name} differs from the install record")),
                Err(error) => return Err(io::Error::other(format!("read /{name}: {error}"))),
            }
        }
        Ok(())
    }
}

#[derive(Deserialize)]
pub(super) struct Manifest {
    schema: String,
    state: String,
    pub(super) changed: Vec<String>,
    #[serde(default)]
    pub(super) added: Vec<String>,
    #[serde(default)]
    pub(super) removed: Vec<String>,
    #[serde(default)]
    pub(super) created_folders: Vec<String>,
    record_before_sha256: String,
    record_after_sha256: String,
}

impl Manifest {
    pub(super) fn verified(
        target: &Target,
        folder: &str,
        current: &Record,
        previous: &Record,
    ) -> io::Result<Self> {
        let bytes = read_record(target, &format!("{folder}/{MANIFEST}"))?;
        let manifest: Self = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        if manifest.schema != "rustiron-update/1" || manifest.state != "complete" {
            return Err(io::Error::other(format!(
                "/{folder} does not hold a complete update"
            )));
        }
        if hash_bytes(&current.bytes) != manifest.record_after_sha256 {
            return Err(io::Error::other(
                "the install record is not the one this update wrote",
            ));
        }
        if hash_bytes(&previous.bytes) != manifest.record_before_sha256 {
            return Err(io::Error::other(
                "the kept install record differs from the update manifest",
            ));
        }
        Ok(manifest)
    }
}

pub(crate) fn rollback_folder(path: &Path) -> io::Result<String> {
    let absolute = std::path::absolute(path)?;
    let relative = absolute.strip_prefix(Path::new("/").join(UPDATES)).ok();
    if let Some(Component::Normal(stamp)) = relative.and_then(|rest| {
        let mut components = rest.components();
        components.next().filter(|_| components.next().is_none())
    }) && let Some(stamp) = stamp.to_str()
        && normalized(stamp)
    {
        return Ok(format!("{UPDATES}/{stamp}"));
    }
    Err(io::Error::other(format!(
        "{} is not an update folder below /{UPDATES}",
        path.display()
    )))
}

pub(crate) fn metadata(target: &Target, name: &str) -> io::Result<Option<Stat>> {
    let result = (|| -> io::Result<Stat> {
        let (parent, name) = target.parent(name)?;
        Ok(fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)?)
    })();
    match result {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
        Ok(metadata) => Ok(Some(metadata)),
    }
}

pub(super) fn digest(target: &Target, path: &str) -> io::Result<String> {
    sha256(trusted_file(target, path)?)
}

fn read_record(target: &Target, path: &str) -> io::Result<Vec<u8>> {
    let result = (|| -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        trusted_file(target, path)?
            .take(RECORD_LIMIT + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > RECORD_LIMIT {
            return Err(io::Error::other("record exceeds 256 KiB"));
        }
        Ok(bytes)
    })();
    result.map_err(|error| io::Error::other(format!("unreadable record /{path}: {error}")))
}

pub(crate) fn trusted_file(target: &Target, path: &str) -> io::Result<File> {
    let (parent, name) = target.parent(path)?;
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = fs::openat(parent, name, flags, Mode::empty())?;
    let stat = fs::fstat(&fd)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || stat.st_nlink != 1
        || stat.st_uid != 0
        || stat.st_gid != 0
        || stat.st_mode & 0o022 != 0
    {
        return Err(io::Error::other(
            "expected a root-owned single-link regular file protected from other writers",
        ));
    }
    Ok(File::from(fd))
}

pub(super) fn normalized(name: &str) -> bool {
    name.split('/').all(|part| {
        !matches!(part, "" | "." | "..")
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-@".contains(&byte))
    })
}

pub(crate) fn is_digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn hash_bytes(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub(super) fn encode(value: &impl serde::Serialize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let formatter = serde_json::ser::PrettyFormatter::with_indent(b" ");
    value
        .serialize(&mut serde_json::Serializer::with_formatter(
            &mut bytes, formatter,
        ))
        .map_err(io::Error::other)?;
    bytes.push(b'\n');
    if bytes.len() as u64 > RECORD_LIMIT {
        return Err(io::Error::other("resulting record exceeds 256 KiB"));
    }
    Ok(bytes)
}

pub(super) fn updated<'a>(
    current: &Record,
    files: &crate::offline::Payload,
    folder: &str,
    created: impl Iterator<Item = &'a str>,
    state: impl Iterator<Item = &'a str>,
) -> io::Result<Vec<u8>> {
    use crate::inventory::{SYSUSERS_GROUPS, SYSUSERS_USERS};
    use serde_json::Value;

    let mut next: Value = serde_json::from_slice(&current.bytes).map_err(io::Error::other)?;
    let payload = next["payload"]
        .as_object_mut()
        .ok_or_else(|| io::Error::other("install record is missing its payload"))?;
    payload.retain(|name, _| files.contains_key(name.as_str()));
    for (&name, file) in files {
        if let Some(entry) = payload.get_mut(name) {
            entry["sha256"] = Value::String(file.sha256.clone());
        } else {
            payload.insert(
                name.to_owned(),
                serde_json::to_value(file).map_err(io::Error::other)?,
            );
        }
    }
    for (key, identities) in [("users", SYSUSERS_USERS), ("groups", SYSUSERS_GROUPS)] {
        if next.get(key).is_some() {
            let list = next[key]
                .as_array_mut()
                .ok_or_else(|| io::Error::other(format!("install record has invalid {key}")))?;
            for &identity in identities {
                if !list.iter().any(|entry| entry == identity) {
                    list.push(Value::String(identity.to_owned()));
                }
            }
        }
    }
    let obj = next
        .as_object_mut()
        .ok_or_else(|| io::Error::other("install record must be an object"))?;
    let history = obj
        .entry("updates")
        .or_insert_with(|| Value::Array(Vec::new()));
    history
        .as_array_mut()
        .ok_or_else(|| io::Error::other("install record has invalid update history"))?
        .push(Value::String(folder.to_owned()));

    extend_directories(obj, "created_directories", created)?;
    extend_directories(obj, "state_directories", state)?;
    encode(&next)
}

fn extend_directories<'a>(
    record: &mut serde_json::Map<String, serde_json::Value>,
    field: &str,
    mut names: impl Iterator<Item = &'a str>,
) -> io::Result<()> {
    use serde_json::Value;
    let Some(first) = names.next() else {
        return Ok(());
    };
    let list = record
        .entry(field)
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or_else(|| io::Error::other(format!("install record has invalid {field}")))?;
    if list.iter().any(|entry| !entry.is_string()) {
        return Err(io::Error::other(format!(
            "install record has invalid {field} entry"
        )));
    }
    list.extend(
        std::iter::once(first)
            .chain(names)
            .map(|name| Value::String(name.to_owned())),
    );
    list.sort_unstable_by(|a, b| a.as_str().cmp(&b.as_str()));
    list.dedup();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rejects_noncanonical_paths_in_installed_records() {
        let digest = "a".repeat(64);
        for name in ["/etc/file", "etc/../file", "etc/./file", "usr//bin/file"] {
            let bytes = serde_json::to_vec(&json!({
                "schema": "rustiron-install-record/1",
                "payload": {name: {"sha256": digest, "mode": 0o644}},
                "shipped_parent_sha256": digest
            }))
            .unwrap();
            assert!(Record::parse(bytes).is_err(), "{name}");
        }
    }

    #[test]
    fn rollback_points_are_direct_children_of_the_retention_folder() {
        let actual =
            rollback_folder(Path::new("/var/lib/rustiron/updates/20261129T212852Z")).unwrap();
        assert_eq!(actual, "var/lib/rustiron/updates/20261129T212852Z");
        for path in [
            "/var/lib/rustiron/updates/..",
            "/var/lib/rustiron/updates/old/extra",
            "/tmp/old",
        ] {
            assert!(rollback_folder(Path::new(path)).is_err(), "{path}");
        }
    }
}
