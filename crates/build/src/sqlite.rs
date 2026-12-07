//! Verify and build the pinned, unmodified upstream SQLite amalgamation.
//!
//! The workspace links this static library (`.cargo/config.toml`), so this
//! tool must not depend on SQLite itself.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, DirBuilder},
    io::{self, Cursor, Read, Seek, Write},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use serde::Deserialize;
use serde_json::{Value, json};
use zip::ZipArchive;

use crate::{read_limited, sha256_file, sha256_hex, unique_name};

const PIN: &str = "native/sqlite.toml";
const MAX_ARCHIVE: usize = 8 * 1024 * 1024;
const MAX_MEMBER: u64 = 64 * 1024 * 1024;
/// The files a native build publishes, relative to its directory.
pub(crate) const ARTIFACTS: [&str; 3] = [
    "lib/libsqlite3.a",
    "include/sqlite3.h",
    "lib/pkgconfig/sqlite3.pc",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pin {
    pub(crate) version: String,
    archive: String,
    url: String,
    archive_sha3_256: String,
    source_sha3_256: String,
    source_id: String,
    cflags: Vec<String>,
}

impl Pin {
    pub(crate) fn load(root: &Path) -> io::Result<(Self, String)> {
        let bytes = read_limited(&root.join(PIN), 64 * 1024)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| invalid("SQLite pin is not UTF-8"))?;
        let pin: Self = toml::from_str(text).map_err(|_| invalid("invalid SQLite pin"))?;
        if !pin.archive.ends_with(".zip") || !pin.url.starts_with("https://") {
            return Err(invalid("invalid SQLite pin"));
        }
        Ok((pin, sha256_hex(&bytes)))
    }

    /// The normal project-local build directory.
    pub(crate) fn default_destination(&self, root: &Path) -> PathBuf {
        root.join("target/native")
            .join(format!("sqlite-{}", self.version))
    }

    fn download_cache(&self, root: &Path) -> PathBuf {
        root.join("target/native-download").join(&self.archive)
    }
}

pub(crate) fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}

/// SHA3-256 through the system OpenSSL, because no SHA-3 crate is locked.
/// Feeds input via memfd and enforces a 30s timeout to prevent hangs or pipe deadlocks.
fn sha3_256(data: &[u8]) -> io::Result<String> {
    use rustix::fs::{MemfdFlags, memfd_create};

    let mut input = fs::File::from(memfd_create("rustiron-sha3-in", MemfdFlags::CLOEXEC)?);
    input.write_all(data)?;
    input.rewind()?;
    let mut out = fs::File::from(memfd_create("rustiron-sha3-out", MemfdFlags::CLOEXEC)?);
    let mut child = Command::new("/usr/bin/openssl")
        .args(["dgst", "-sha3-256", "-r"])
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(input)
        .stdout(out.try_clone()?)
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut poll_ms = 2_u64;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(poll_ms));
                poll_ms = (poll_ms * 2).min(20);
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "openssl SHA3-256 timed out",
                ));
            }
        }
    };
    out.rewind()?;
    let mut stdout = Vec::new();
    out.take(4096).read_to_end(&mut stdout)?;
    let digest = String::from_utf8_lossy(&stdout)
        .split_ascii_whitespace()
        .next()
        .unwrap_or_default()
        .to_owned();
    if !status.success()
        || digest.len() != 64
        || !digest.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(io::Error::other("openssl SHA3-256 failed"));
    }
    Ok(digest.to_ascii_lowercase())
}

/// Check the archive and the amalgamation inside it, and return the source and header.
pub(crate) fn verify_archive(pin: &Pin, data: &[u8]) -> io::Result<(Vec<u8>, Vec<u8>)> {
    if data.len() > MAX_ARCHIVE || sha3_256(data)? != pin.archive_sha3_256 {
        return Err(invalid("SQLite archive checksum/size mismatch"));
    }
    let mut archive =
        ZipArchive::new(Cursor::new(data)).map_err(|_| invalid("SQLite archive is not a ZIP"))?;
    let prefix = pin.archive.trim_end_matches(".zip");
    let mut member = |name: &str| -> io::Result<Vec<u8>> {
        let file = archive
            .by_name(&format!("{prefix}/{name}"))
            .map_err(|_| invalid("SQLite archive lacks the amalgamation"))?;
        let mut bytes = Vec::new();
        file.take(MAX_MEMBER + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_MEMBER {
            return Err(invalid("SQLite archive member exceeds size limit"));
        }
        Ok(bytes)
    };
    let source = member("sqlite3.c")?;
    let header = member("sqlite3.h")?;
    if sha3_256(&source)? != pin.source_sha3_256 {
        return Err(invalid("SQLite amalgamation checksum mismatch"));
    }
    Ok((source, header))
}

/// Check a published build directory against its receipt and the current pin.
pub(crate) fn check_cache(pin_sha256: &str, destination: &Path) -> io::Result<Value> {
    let receipt: Value =
        serde_json::from_slice(&read_limited(&destination.join("receipt.json"), 64 * 1024)?)
            .map_err(|_| invalid("invalid SQLite build receipt"))?;
    if receipt["pin_sha256"] != pin_sha256 {
        return Err(invalid(
            "SQLite pin changed; explicit fresh native build required",
        ));
    }
    let artifacts = receipt["artifacts"]
        .as_object()
        .ok_or_else(|| invalid("Unexpected native artifacts"))?;
    if artifacts
        .keys()
        .map(String::as_str)
        .collect::<BTreeSet<_>>()
        != ARTIFACTS.into_iter().collect()
    {
        return Err(invalid("Unexpected native artifacts"));
    }
    for (name, checksum) in artifacts {
        if sha256_file(&destination.join(name))? != *checksum {
            return Err(invalid("SQLite native artifact checksum mismatch"));
        }
    }
    Ok(receipt)
}

/// Build into `destination` unless it already exists, then check it.
/// `fetch` allows one HTTPS download of the pinned archive.
pub(crate) fn prepare(
    root: &Path,
    fetch: bool,
    destination: &Path,
    environment: &[(&str, &str)],
) -> io::Result<Value> {
    let (pin, pin_sha256) = Pin::load(root)?;
    if destination.exists() {
        return check_cache(&pin_sha256, destination);
    }
    let cache = pin.download_cache(root);
    if !cache.exists() {
        if !fetch {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "Native SQLite missing; run rustiron-build sqlite prepare --fetch",
            ));
        }
        download(&pin, &cache)?;
    }
    let (source, header) = verify_archive(&pin, &read_limited(&cache, MAX_ARCHIVE + 1)?)?;
    let parent = destination
        .parent()
        .ok_or_else(|| invalid("native destination has no parent"))?;
    fs::create_dir_all(parent)?;
    let work = Scratch(parent.join(unique_name("sqlite-build-")?));
    DirBuilder::new().mode(0o700).create(&work.0)?;
    let receipt = compile(&work.0, &pin, &pin_sha256, &source, &header, environment)?;
    fs::write(
        work.0.join("receipt.json"),
        format!("{}\n", serde_json::to_string_pretty(&receipt)?),
    )?;
    // Publish only the checked header, static library, package file, and receipt.
    fs::remove_file(work.0.join("sqlite3.o"))?;
    fs::remove_file(work.0.join("sqlite3.c"))?;
    fs::rename(&work.0, destination)?;
    check_cache(&pin_sha256, destination)
}

/// Removes an unpublished build directory.
pub(crate) struct Scratch(pub(crate) PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}

fn download(pin: &Pin, cache: &Path) -> io::Result<()> {
    let parent = cache
        .parent()
        .ok_or_else(|| invalid("download cache has no parent"))?;
    fs::create_dir_all(parent)?;
    let partial = parent.join(unique_name(".sqlite-download-")?);
    let status = Command::new("/usr/bin/curl")
        .args([
            "--disable",
            "--fail",
            "--silent",
            "--show-error",
            "--globoff",
            "--tlsv1.2",
            "--location",
            "--max-redirs",
            "10",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--connect-timeout",
            "15",
            "--max-time",
            "60",
            "--max-filesize",
            &(MAX_ARCHIVE + 1).to_string(),
            "--output",
        ])
        .arg(&partial)
        .arg("--url")
        .arg(&pin.url)
        .env_clear()
        .env("PATH", "/usr/bin")
        .stdin(Stdio::null())
        .status();
    let result = status.and_then(|status| {
        if !status.success() {
            return Err(io::Error::other("SQLite download failed"));
        }
        verify_archive(pin, &read_limited(&partial, MAX_ARCHIVE + 1)?)?;
        fs::rename(&partial, cache)
    });
    if result.is_err() {
        fs::remove_file(&partial).ok();
    }
    result
}

fn compile(
    work: &Path,
    pin: &Pin,
    pin_sha256: &str,
    source: &[u8],
    header: &[u8],
    environment: &[(&str, &str)],
) -> io::Result<Value> {
    fs::create_dir(work.join("include"))?;
    fs::create_dir_all(work.join("lib/pkgconfig"))?;
    fs::write(work.join("sqlite3.c"), source)?;
    fs::write(work.join("include/sqlite3.h"), header)?;
    run(Command::new("/usr/bin/cc")
        .args(&pin.cflags)
        .arg("-c")
        .arg(work.join("sqlite3.c"))
        .arg("-o")
        .arg(work.join("sqlite3.o"))
        .envs(environment.iter().copied()))?;
    run(Command::new("/usr/bin/ar")
        .arg("rcs")
        .arg(work.join("lib/libsqlite3.a"))
        .arg(work.join("sqlite3.o"))
        .envs(environment.iter().copied()))?;
    fs::write(
        work.join("lib/pkgconfig/sqlite3.pc"),
        format!(
            "prefix=${{pcfiledir}}/../..\nlibdir=${{prefix}}/lib\nincludedir=${{prefix}}/include\nName: SQLite\nDescription: Rustiron pinned unmodified SQLite\nVersion: {}\nLibs: -L${{libdir}} -lsqlite3\nLibs.private: -lm -ldl -lpthread\nCflags: -I${{includedir}}\n",
            pin.version
        ),
    )?;
    let compiler = Command::new("/usr/bin/cc")
        .arg("--version")
        .stderr(Stdio::inherit())
        .output()?;
    if !compiler.status.success() {
        return Err(io::Error::other("cc --version failed"));
    }
    let compiler = String::from_utf8_lossy(&compiler.stdout)
        .lines()
        .next()
        .unwrap_or_default()
        .to_owned();
    let mut artifacts = BTreeMap::new();
    for name in ARTIFACTS {
        artifacts.insert(name, sha256_file(&work.join(name))?);
    }
    Ok(json!({
        "version": pin.version,
        "source_id": pin.source_id,
        "pin_sha256": pin_sha256,
        "archive_sha3_256": pin.archive_sha3_256,
        "source_sha3_256": pin.source_sha3_256,
        "compiler": compiler,
        "cflags": pin.cflags,
        "artifacts": artifacts,
    }))
}

fn run(command: &mut Command) -> io::Result<()> {
    if command.status()?.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{} failed",
            command.get_program().to_string_lossy()
        )))
    }
}

/// Compare the artifacts of the two builds in `output/a` and `output/b`.
pub(crate) fn compare(root: &Path, output: &Path) -> io::Result<Value> {
    let (_, pin_sha256) = Pin::load(root)?;
    let left = check_cache(&pin_sha256, &output.join("a"))?;
    let right = check_cache(&pin_sha256, &output.join("b"))?;
    let differences: Vec<&str> = ARTIFACTS
        .into_iter()
        .filter(|name| left["artifacts"][name] != right["artifacts"][name])
        .collect();
    Ok(json!({
        "status": if differences.is_empty() { "reproducible" } else { "different" },
        "differences": differences,
        "artifacts_a": left["artifacts"],
        "artifacts_b": right["artifacts"],
    }))
}

/// Build SQLite twice from the downloaded archive, without the normal build cache.
pub(crate) fn build_twice(root: &Path, output: &Path) -> io::Result<Value> {
    DirBuilder::new().mode(0o700).create(output)?;
    let epoch = git_epoch(root)?;
    let environment = [("SOURCE_DATE_EPOCH", epoch.as_str())];
    let mut receipts = serde_json::Map::new();
    for side in ["a", "b"] {
        receipts.insert(
            side.to_owned(),
            prepare(root, false, &output.join(side), &environment)?,
        );
    }
    let mut result = compare(root, output)?;
    result["source_date_epoch"] = json!(
        epoch
            .parse::<u64>()
            .map_err(|_| invalid("invalid commit time"))?
    );
    result["build_receipts"] = Value::Object(receipts);
    fs::write(
        output.join("result.json"),
        format!("{}\n", serde_json::to_string_pretty(&result)?),
    )?;
    Ok(result)
}

fn git_epoch(root: &Path) -> io::Result<String> {
    let output = Command::new("/usr/bin/git")
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "log",
            "-1",
            "--format=%ct",
        ])
        .current_dir(root)
        .stderr(Stdio::inherit())
        .output()?;
    let epoch = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if !output.status.success() || epoch.is_empty() || !epoch.bytes().all(|b| b.is_ascii_digit()) {
        return Err(io::Error::other("git commit time is unavailable"));
    }
    Ok(epoch)
}

#[cfg(test)]
pub(crate) mod tests;
