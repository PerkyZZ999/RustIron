//! Find and prepare WordPress updates on the operator PC (W531, D-087).
//!
//! INVENTORY is the output of `rustiron-executor update-inventory SITE
//! --admin-helper` for one site. The watch asks WordPress.org's public APIs
//! for the newest release of the installed core (in the installed branch) and
//! of each plugin and theme folder, and prints one JSON line per component. A
//! folder that WordPress.org does not serve is `unknown`; a single-file plugin
//! is skipped. A newer core branch is reported as `newer_branch` and never
//! fetched: a branch change is the owner's decision.
//!
//! With `--fetch OUTDIR`, it downloads each newer release and its checksum
//! list into a new OUTDIR and builds the recipes: `OUTDIR/core/recipe.tar` for
//! core and `OUTDIR/extensions/recipe.tar` for plugins and themes (D-086: a
//! core update names core only). Each recipe folder gets `components.txt`, the
//! plan's `KIND SLUG FROM TO` lines, and `recipe_digest`. Nothing here has
//! authority: the owner reviews and signs each plan.

use std::{
    cmp::Ordering,
    collections::BTreeMap,
    ffi::OsString,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Write as _},
    os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _},
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::Args;
use serde_json::Value;

use super::WordPressRecipe;
use crate::{command::read_bounded, update::hash_bytes, updater::transport};

const API: &str = "https://api.wordpress.org";
const DOWNLOADS: &str = "https://downloads.wordpress.org";
const CORE_DOWNLOADS: &str = "https://wordpress.org";
const MAX_JSON_BYTES: usize = 4 * 1024 * 1024;
const MAX_ARCHIVE_BYTES: usize = 128 * 1024 * 1024;
const MAX_INVENTORY_BYTES: usize = 16 * 1024 * 1024;

#[derive(Args)]
pub(crate) struct UpdateWatch {
    /// The `update-inventory` JSON of one site.
    inventory: PathBuf,
    /// Download the newer releases into this new folder and build the recipes.
    #[arg(long, value_name = "OUTDIR")]
    fetch: Option<PathBuf>,
}

/// GET `url` with a size limit; tests replace the network.
type Get<'a> = dyn FnMut(&str, usize) -> io::Result<Vec<u8>> + 'a;

impl UpdateWatch {
    pub(crate) fn run(self) -> ExitCode {
        match self.execute(&mut transport::wordpress) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("REFUSED: {error}");
                ExitCode::FAILURE
            }
        }
    }

    fn execute(&self, get: &mut Get<'_>) -> io::Result<()> {
        let file = File::open(&self.inventory)?;
        let inventory: Value = serde_json::from_slice(&read_bounded(file, MAX_INVENTORY_BYTES)?)
            .map_err(|_| io::Error::other("not an update inventory"))?;
        let found = statuses(&inventory, get)?;
        for status in &found {
            println!("{}", status.json());
        }
        if let Some(out) = &self.fetch {
            let updates: Vec<&Status> = found.iter().filter(|s| s.to.is_some()).collect();
            for folder in prepare(&updates, out, get)? {
                println!("prepared {}", folder.display());
            }
        }
        Ok(())
    }
}

#[derive(Debug, PartialEq)]
struct Status {
    kind: &'static str,
    slug: String,
    from: String,
    state: &'static str,
    to: Option<String>,
    latest: Option<String>,
    newer_branch: Option<String>,
}

impl Status {
    fn new(kind: &'static str, slug: &str, from: &str) -> Self {
        Self {
            kind,
            slug: slug.to_owned(),
            from: from.to_owned(),
            state: "current",
            to: None,
            latest: None,
            newer_branch: None,
        }
    }

    /// Python's `json.dumps(status, sort_keys=True)`, which earlier tools parsed.
    fn json(&self) -> String {
        let mut fields = BTreeMap::from([
            ("kind", self.kind.to_owned()),
            ("slug", self.slug.clone()),
            ("from", self.from.clone()),
            ("state", self.state.to_owned()),
        ]);
        for (key, value) in [
            ("to", &self.to),
            ("latest", &self.latest),
            ("newer_branch", &self.newer_branch),
        ] {
            if let Some(value) = value {
                fields.insert(key, value.clone());
            }
        }
        let pairs: Vec<String> = fields
            .iter()
            .map(|(key, value)| format!("\"{key}\": {}", ascii_json(value)))
            .collect();
        format!("{{{}}}", pairs.join(", "))
    }
}

fn ascii_json(value: &str) -> String {
    let mut text = String::new();
    for ch in serde_json::to_string(value)
        .expect("a string serializes")
        .chars()
    {
        if ch.is_ascii() {
            text.push(ch);
        } else {
            for unit in ch.encode_utf16(&mut [0; 2]) {
                text.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    text
}

/// Numeric dotted versions compare as numbers; others are not compared.
fn version_key(text: &str) -> Option<Vec<&str>> {
    let parts: Vec<&str> = text.split('.').collect();
    parts
        .iter()
        .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        .then_some(parts)
}

fn number_cmp(a: &str, b: &str) -> Ordering {
    let (a, b) = (a.trim_start_matches('0'), b.trim_start_matches('0'));
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

/// Python tuple order: part by part, then the shorter key first.
fn key_cmp(a: &[&str], b: &[&str]) -> Ordering {
    a.iter()
        .zip(b)
        .map(|(a, b)| number_cmp(a, b))
        .find(|order| order.is_ne())
        .unwrap_or_else(|| a.len().cmp(&b.len()))
}

fn newer(installed: &str, latest: &str) -> Option<bool> {
    let (mut a, mut b) = (version_key(installed)?, version_key(latest)?);
    let width = a.len().max(b.len());
    a.resize(width, "0");
    b.resize(width, "0");
    Some(key_cmp(&b, &a).is_gt())
}

fn branch(version: &str) -> String {
    version.split('.').take(2).collect::<Vec<_>>().join(".")
}

/// The first version with the greatest key, as Python's `max` picks it.
fn highest<'a>(versions: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    versions
        .filter_map(|version| Some((version, version_key(version)?)))
        .reduce(|best, next| {
            if key_cmp(&next.1, &best.1).is_gt() {
                next
            } else {
                best
            }
        })
        .map(|(version, _)| version)
}

fn get_json(get: &mut Get<'_>, url: &str) -> io::Result<Value> {
    let bytes = get(url, MAX_JSON_BYTES).map_err(|error| match error.kind() {
        io::ErrorKind::FileTooLarge => io::Error::other("answer too large"),
        _ => io::Error::other("fetch failed"),
    })?;
    serde_json::from_slice(&bytes).map_err(|_| io::Error::other("answer is not JSON"))
}

fn core_status(installed: &str, get: &mut Get<'_>) -> io::Result<Status> {
    let offers = get_json(get, &format!("{API}/core/version-check/1.7/"))?;
    if !offers.is_object() && !offers.is_null() {
        return Err(io::Error::other("core answer is not an object"));
    }
    let versions: Vec<&str> = offers["offers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|offer| offer["version"].as_str())
        .collect();
    let installed_branch = branch(installed);
    let best = highest(
        versions
            .iter()
            .copied()
            .filter(|version| branch(version) == installed_branch),
    );
    let mut status = Status::new("core", "wordpress", installed);
    if let Some(best) = best.filter(|best| newer(installed, best) == Some(true)) {
        status.state = "update";
        status.to = Some(best.to_owned());
    }
    if let Some(top) = highest(versions.iter().copied())
        && branch(top) != installed_branch
        && newer(installed, top) == Some(true)
    {
        status.newer_branch = Some(top.to_owned());
    }
    Ok(status)
}

fn valid_slug(slug: &str) -> bool {
    let bytes = slug.as_bytes();
    (1..=64).contains(&bytes.len())
        && matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9')
        && bytes
            .iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

fn valid_version(version: &str) -> bool {
    let bytes = version.as_bytes();
    (1..=32).contains(&bytes.len())
        && bytes[0].is_ascii_digit()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}

fn extension_status(kind: &'static str, slug: &str, installed: &str, get: &mut Get<'_>) -> Status {
    let mut status = Status::new(kind, slug, installed);
    if !valid_slug(slug) {
        status.state = "unknown";
        return status;
    }
    let url = format!("{API}/{kind}s/info/1.2/?action={kind}_information&request%5Bslug%5D={slug}");
    let info = get_json(get, &url).unwrap_or(Value::Null);
    match info["version"].as_str() {
        Some(latest) if valid_version(latest) => match newer(installed, latest) {
            Some(true) => {
                status.state = "update";
                status.to = Some(latest.to_owned());
            }
            None if latest != installed => {
                status.state = "unknown";
                status.latest = Some(latest.to_owned());
            }
            _ => {}
        },
        _ => status.state = "unknown",
    }
    status
}

fn text(value: &Value) -> io::Result<&str> {
    value
        .as_str()
        .ok_or_else(|| io::Error::other("not an update inventory"))
}

fn statuses(inventory: &Value, get: &mut Get<'_>) -> io::Result<Vec<Status>> {
    if !inventory["core"].is_object() {
        return Err(io::Error::other("not an update inventory"));
    }
    let mut result = vec![core_status(text(&inventory["core"]["version"])?, get)?];
    for plugin in inventory["plugins"].as_array().into_iter().flatten() {
        // A single-file plugin has no folder and no WordPress.org recipe.
        match &plugin["folder"] {
            Value::Null | Value::Bool(false) => continue,
            Value::String(folder) if folder.is_empty() => continue,
            folder => {
                let version = text(&plugin["version"])?;
                result.push(extension_status("plugin", text(folder)?, version, get));
            }
        }
    }
    for theme in inventory["themes"].as_array().into_iter().flatten() {
        let (folder, version) = (text(&theme["folder"])?, text(&theme["version"])?);
        result.push(extension_status("theme", folder, version, get));
    }
    Ok(result)
}

fn write_new(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)?;
    file.write_all(data)
}

fn new_folder(path: &Path) -> io::Result<()> {
    DirBuilder::new().mode(0o700).create(path)
}

/// Download the releases into the new folder `out` and build the recipes.
fn prepare(updates: &[&Status], out: &Path, get: &mut Get<'_>) -> io::Result<Vec<PathBuf>> {
    new_folder(out)?;
    let core: Vec<&Status> = updates
        .iter()
        .copied()
        .filter(|u| u.kind == "core")
        .collect();
    let mut extensions: Vec<&Status> = updates
        .iter()
        .copied()
        .filter(|u| u.kind != "core")
        .collect();
    // Plugins come before themes, as the recipe orders them.
    extensions.sort_by_key(|update| update.kind != "plugin");
    let mut built = Vec::new();
    for (name, group) in [("core", core), ("extensions", extensions)] {
        if group.is_empty() {
            continue;
        }
        let folder = out.join(name);
        new_folder(&folder)?;
        let work = folder.join(crate::workspace::unique_name(".rustiron-watch-")?);
        new_folder(&work)?;
        let result = build_recipe(&folder, &work, &group, get);
        fs::remove_dir_all(&work)?;
        let digest = result?;
        let lines: String = group
            .iter()
            .map(|u| {
                format!(
                    "{} {} {} {}\n",
                    u.kind,
                    u.slug,
                    u.from,
                    u.to.as_deref().unwrap_or_default()
                )
            })
            .collect();
        write_new(&folder.join("components.txt"), lines.as_bytes())?;
        write_new(
            &folder.join("recipe_digest"),
            format!("{digest}\n").as_bytes(),
        )?;
        built.push(folder);
    }
    Ok(built)
}

/// Download one group into `work`, build `folder/recipe.tar`, and return the manifest digest.
fn build_recipe(
    folder: &Path,
    work: &Path,
    group: &[&Status],
    get: &mut Get<'_>,
) -> io::Result<String> {
    let mut recipe = WordPressRecipe {
        out: folder.to_owned(),
        plugin: Vec::new(),
        theme: Vec::new(),
        core: Vec::new(),
    };
    for (index, update) in group.iter().enumerate() {
        let version = update.to.as_deref().unwrap_or_default();
        let save = |suffix: &str, bytes: Vec<u8>| -> io::Result<OsString> {
            let path = work.join(format!("{index}.{suffix}"));
            write_new(&path, &bytes)?;
            Ok(path.into_os_string())
        };
        let slug = OsString::from(&update.slug);
        match update.kind {
            "core" => {
                let zip = format!("{CORE_DOWNLOADS}/wordpress-{version}.zip");
                let list = format!("{API}/core/checksums/1.0/?version={version}&locale=en_US");
                recipe.core.extend([
                    version.into(),
                    save("zip", get(&zip, MAX_ARCHIVE_BYTES)?)?,
                    save("sha1", get(&format!("{zip}.sha1"), 1024)?)?,
                    save("json", get(&list, MAX_JSON_BYTES)?)?,
                ]);
            }
            "plugin" => {
                let zip = format!("{DOWNLOADS}/plugin/{}.{version}.zip", update.slug);
                let list = format!(
                    "{DOWNLOADS}/plugin-checksums/{}/{version}.json",
                    update.slug
                );
                recipe.plugin.extend([
                    slug,
                    version.into(),
                    save("zip", get(&zip, MAX_ARCHIVE_BYTES)?)?,
                    save("json", get(&list, MAX_JSON_BYTES)?)?,
                ]);
            }
            _ => {
                let zip = format!("{DOWNLOADS}/theme/{}.{version}.zip", update.slug);
                recipe.theme.extend([
                    slug,
                    version.into(),
                    save("zip", get(&zip, MAX_ARCHIVE_BYTES)?)?,
                ]);
            }
        }
    }
    let (manifest, _) = recipe.build()?;
    Ok(hash_bytes(manifest.as_bytes()))
}

#[cfg(test)]
mod tests;
