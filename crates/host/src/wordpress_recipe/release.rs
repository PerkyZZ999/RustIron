//! Read one release ZIP, validate upstream checksums and describe its files.

use std::{collections::BTreeMap, fmt::Write as _, io, io::Cursor, path::Path};

use md5::Md5;
use serde::Deserialize;
use sha1::Sha1;
use sha2::Digest;
use zip::ZipArchive;

use crate::{
    command::{read_bounded, regular_file},
    update::hash_bytes,
};

use super::{Checks, Input, MAX_RECIPE, UpdateKind};

const MAX_FILES: usize = 5_000;
const MAX_ZIP_ENTRIES: usize = 25_000;
const MAX_FILE: usize = 32 * 1024 * 1024;
const MAX_CHECKSUMS: usize = 16 * 1024 * 1024;
const CORE_CONTENT: &str = "wp-content/";
const TYPE_BITS: u32 = 0o170_000;
const REGULAR: u32 = 0o100_000;
const DIRECTORY: u32 = 0o040_000;

pub(super) struct Prepared<'a> {
    pub(super) kind: UpdateKind,
    pub(super) slug: &'a str,
    pub(super) version: &'a str,
    pub(super) archive_digest: String,
    pub(super) listing: String,
    pub(super) files: BTreeMap<String, Vec<u8>>,
}

pub(super) fn prepare<'a>(input: Input<'a>, room: &mut usize) -> io::Result<Prepared<'a>> {
    let bytes = load(input.zip, MAX_RECIPE)?;
    let core = input.kind == UpdateKind::Core;
    let files = match input.checks {
        Checks::Plugin(checksums) => {
            let document = load(checksums, MAX_CHECKSUMS)?;
            let plugin: PluginList = serde_json::from_slice(&document)
                .map_err(|_| io::Error::other("invalid plugin checksum document"))?;
            if plugin.plugin != input.slug || plugin.version != input.version {
                return Err(io::Error::other("checksums name another plugin or version"));
            }
            let files = release_files(&bytes, input.slug, core, room)?;
            verify(
                &files,
                plugin
                    .files
                    .into_iter()
                    .map(|(path, sum)| sum.sha256.into_list().map(|list| (path, list)))
                    .collect::<io::Result<Vec<_>>>()?,
                hash_bytes,
            )?;
            files
        }
        Checks::Theme => {
            let files = release_files(&bytes, input.slug, core, room)?;
            if !theme_version(&files, input.version) {
                return Err(io::Error::other("theme style.css states another version"));
            }
            files
        }
        Checks::Core {
            published,
            checksums,
        } => {
            let published = load(published, 4_096)?;
            let published = String::from_utf8_lossy(&published);
            let expected = published
                .split_ascii_whitespace()
                .next()
                .unwrap_or_default();
            if !expected.eq_ignore_ascii_case(&legacy_hex(&Sha1::digest(&bytes))) {
                return Err(io::Error::other(
                    "ZIP differs from the published core SHA-1",
                ));
            }
            let document = load(checksums, MAX_CHECKSUMS)?;
            let checksums: CoreList = serde_json::from_slice(&document)
                .map_err(|_| io::Error::other("invalid core checksum document"))?;
            let checksums = checksums.for_version(input.version)?;
            let files = release_files(&bytes, input.slug, core, room)?;
            verify(
                &files,
                checksums
                    .into_iter()
                    .map(|(path, digest)| (path, vec![digest])),
                |bytes| legacy_hex(&Md5::digest(bytes)),
            )?;
            if !core_version(&files, input.version) {
                return Err(io::Error::other("core version.php states another version"));
            }
            files
        }
    };
    let mut listing = String::new();
    for (path, bytes) in &files {
        writeln!(listing, "{}  {path}", hash_bytes(bytes)).map_err(io::Error::other)?;
    }
    Ok(Prepared {
        kind: input.kind,
        slug: input.slug,
        version: input.version,
        archive_digest: hash_bytes(&bytes),
        listing,
        files,
    })
}

pub(super) fn load(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let (file, _) = regular_file(path)?;
    read_bounded(file, limit)
}

fn legacy_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn valid_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 255
        && path.split('/').count() <= 16
        && path.split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && part
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._@,+~-".contains(&c))
        })
}

pub(super) fn release_files(
    bytes: &[u8],
    slug: &str,
    core: bool,
    room: &mut usize,
) -> io::Result<BTreeMap<String, Vec<u8>>> {
    let prefix = format!("{slug}/");
    let invalid = |_| io::Error::other("release ZIP could not be read");
    let mut archive = ZipArchive::new(Cursor::new(bytes)).map_err(invalid)?;
    if archive.len() > MAX_ZIP_ENTRIES || archive.has_duplicate_names() {
        return Err(io::Error::other(
            "release ZIP has too many or repeated members",
        ));
    }
    archive.validate_header_consistency().map_err(invalid)?;
    let mut files = BTreeMap::new();
    for index in 0..archive.len() {
        let member = archive.by_index(index).map_err(invalid)?;
        let name = member.name().map_err(invalid)?;
        let path = name
            .strip_prefix(&prefix)
            .ok_or_else(|| io::Error::other("member outside the release folder"))?;
        if core && (path.starts_with(CORE_CONTENT) || path == "wp-content") {
            continue;
        }
        let kind = member.unix_mode().unwrap_or_default() & TYPE_BITS;
        if member.is_dir() {
            if !matches!(kind, 0 | DIRECTORY)
                || (!path.is_empty() && !path.strip_suffix('/').is_some_and(valid_path))
            {
                return Err(io::Error::other("invalid directory in release ZIP"));
            }
            continue;
        }
        if !matches!(kind, 0 | REGULAR) || !valid_path(path) {
            return Err(io::Error::other("special or unsafe member in release ZIP"));
        }
        if files.len() == MAX_FILES {
            return Err(io::Error::other("too many files in release ZIP"));
        }
        let name = path.to_owned();
        let limit = (*room).min(MAX_FILE);
        if member.size() > limit as u64 {
            return Err(io::Error::other(
                "release file or recipe exceeds the size limit",
            ));
        }
        let size = member.size();
        let data = read_bounded(member, limit)
            .map_err(|_| io::Error::other("could not read release member"))?;
        if data.len() as u64 != size {
            return Err(io::Error::other(
                "release member size differs from ZIP metadata",
            ));
        }
        *room -= data.len();
        if files.insert(name, data).is_some() {
            return Err(io::Error::other("repeated release member"));
        }
    }
    if files.is_empty() {
        return Err(io::Error::other("release ZIP contains no recipe files"));
    }
    for path in files.keys() {
        let mut name = path.as_str();
        while let Some((parent, _)) = name.rsplit_once('/') {
            if files.contains_key(parent) {
                return Err(io::Error::other(
                    "release treats one path as a file and directory",
                ));
            }
            name = parent;
        }
    }
    Ok(files)
}

#[derive(Deserialize)]
struct PluginList {
    plugin: String,
    version: String,
    files: BTreeMap<String, PluginDigest>,
}

#[derive(Deserialize)]
struct PluginDigest {
    sha256: PluginSha256,
}

/// WordPress.org gives one digest, or a list when tags of the same version differ.
#[derive(Deserialize)]
#[serde(untagged)]
enum PluginSha256 {
    One(String),
    Many(Vec<String>),
}

impl PluginSha256 {
    const MAX_DIGESTS: usize = 64;

    fn into_list(self) -> io::Result<Vec<String>> {
        let list = match self {
            Self::One(digest) => vec![digest],
            Self::Many(list) if (1..=Self::MAX_DIGESTS).contains(&list.len()) => list,
            Self::Many(_) => return Err(io::Error::other("invalid plugin checksum document")),
        };
        Ok(list)
    }
}

#[derive(Deserialize)]
struct CoreList {
    checksums: BTreeMap<String, CoreDigest>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum CoreDigest {
    Hash(String),
    Version(BTreeMap<String, String>),
}

impl CoreList {
    fn for_version(mut self, version: &str) -> io::Result<BTreeMap<String, String>> {
        let results = if self.checksums.len() == 1
            && matches!(self.checksums.get(version), Some(CoreDigest::Version(_)))
        {
            let Some(CoreDigest::Version(list)) = self.checksums.remove(version) else {
                return Err(io::Error::other("missing nested core checksum list"));
            };
            list
        } else {
            self.checksums
                .into_iter()
                .map(|(path, digest)| match digest {
                    CoreDigest::Hash(digest) => Ok((path, digest)),
                    CoreDigest::Version(_) => {
                        Err(io::Error::other("unexpected nested core checksum list"))
                    }
                })
                .collect::<io::Result<_>>()?
        };
        for digest in results.values() {
            if digest.len() != 32
                || !digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                return Err(io::Error::other("invalid core MD5 checksum"));
            }
        }
        Ok(results
            .into_iter()
            .filter(|(path, _)| !path.starts_with(CORE_CONTENT))
            .collect())
    }
}

fn verify(
    files: &BTreeMap<String, Vec<u8>>,
    expected: impl IntoIterator<Item = (String, Vec<String>)>,
    digest: impl Fn(&[u8]) -> String,
) -> io::Result<()> {
    let expected: BTreeMap<_, _> = expected.into_iter().collect();
    if !expected.keys().eq(files.keys()) {
        return Err(io::Error::other(
            "archive members differ from the checksum list",
        ));
    }
    if files
        .iter()
        .any(|(path, bytes)| !expected[path].contains(&digest(bytes)))
    {
        return Err(io::Error::other(
            "release file differs from its published checksum",
        ));
    }
    Ok(())
}

fn theme_version(files: &BTreeMap<String, Vec<u8>>, expected: &str) -> bool {
    let Some(style) = files.get("style.css") else {
        return false;
    };
    let text = String::from_utf8_lossy(&style[..style.len().min(8_192)]);
    text.lines().find_map(|line| {
        let line = line.trim_start_matches([' ', '\t', '/', '*', '#', '@']);
        let (label, value) = line.split_once(':')?;
        label
            .eq_ignore_ascii_case("version")
            .then(|| value.trim_matches([' ', '\t', '\r']))
    }) == Some(expected)
}

fn core_version(files: &BTreeMap<String, Vec<u8>>, expected: &str) -> bool {
    let Some(version) = files.get("wp-includes/version.php") else {
        return false;
    };
    let text = String::from_utf8_lossy(&version[..version.len().min(65_536)]);
    let marker = "$wp_version";
    text.match_indices(marker)
        .filter(|(offset, _)| *offset == 0 || text.as_bytes()[offset - 1] == b'\n')
        .find_map(|(offset, _)| {
            let rhs = text[offset + marker.len()..]
                .trim_ascii_start()
                .strip_prefix('=')?;
            let (value, rest) = rhs
                .trim_ascii_start()
                .strip_prefix('\'')?
                .split_once('\'')?;
            (rest.starts_with(';') && !value.contains(['\n', '\r'])).then_some(value)
        })
        == Some(expected)
}
