//! Compare two complete pinned release builds, each linked with its own
//! independently compiled native SQLite.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    env, fs,
    io::{self, BufRead, BufReader, Read, Seek},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use serde_json::{Map, Value, json};

use crate::{
    open_regular, sha256_file,
    sqlite::{self, invalid},
};

/// Files outside `crates/` that decide the build.
const SOURCE_FILES: [&str; 5] = [
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    ".cargo/config.toml",
    "native/sqlite.toml",
];
const SOURCE_PROFILE: &str = "rustiron-worktree-v2";
const TOOL_PROFILE: &str = "rustiron-build-tools-v1";
const VERSION_TIMEOUT: Duration = Duration::from_secs(10);
const CLEARED: [&str; 7] = [
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "RUSTC",
    "CARGO_BUILD_RUSTC",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_TARGET",
];

/// Hash every file that decides the build. Links and special files refuse.
pub(crate) fn source_inputs(root: &Path) -> io::Result<Value> {
    let mut paths: Vec<PathBuf> = SOURCE_FILES.iter().map(PathBuf::from).collect();
    let legacy = Path::new(".cargo/config");
    if root.join(legacy).symlink_metadata().is_ok() {
        paths.push(legacy.to_owned());
    }
    walk(root, Path::new("crates"), &mut paths)?;
    paths.sort();
    let mut hashes = Map::new();
    let mut verified_dirs: HashSet<PathBuf> = HashSet::new();
    for relative in paths {
        let mut parent = relative.parent();
        while let Some(directory) = parent.filter(|path| !path.as_os_str().is_empty()) {
            if verified_dirs.contains(directory) {
                break;
            }
            if !root.join(directory).symlink_metadata()?.is_dir() {
                return Err(invalid("linked or special source ancestry"));
            }
            verified_dirs.insert(directory.to_path_buf());
            parent = directory.parent();
        }
        if !root.join(&relative).symlink_metadata()?.is_file() {
            return Err(invalid(
                "source input must be a regular file without symlinks",
            ));
        }
        let key = relative
            .to_str()
            .ok_or_else(|| invalid("source path is not UTF-8"))?
            .to_owned();
        hashes.insert(key, json!(sha256_file(&root.join(&relative))?));
    }
    Ok(json!({"profile": SOURCE_PROFILE, "sha256": hashes}))
}

fn walk(root: &Path, relative: &Path, paths: &mut Vec<PathBuf>) -> io::Result<()> {
    if !root.join(relative).symlink_metadata()?.is_dir() {
        return Err(invalid(
            "crate input tree must be a directory without symlinks",
        ));
    }
    for entry in fs::read_dir(root.join(relative))? {
        let entry = entry?;
        let path = relative.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            walk(root, &path, paths)?;
        } else if entry.file_type()?.is_symlink()
            && root.join(&path).metadata().is_ok_and(|meta| meta.is_dir())
        {
            return Err(invalid("linked or special source directory"));
        } else {
            paths.push(path);
        }
    }
    Ok(())
}

/// The resolved path, bytes, and version of one build tool.
pub(crate) fn tool_identity(requested: &Path, version_arguments: &[&str]) -> io::Result<Value> {
    let requested = std::path::absolute(requested)?;
    let path = requested.canonicalize()?;
    let meta = path.metadata()?;
    if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
        return Err(invalid("build tool must be a regular executable"));
    }
    let checksum = sha256_file(&path)?;
    let version = capture(
        Command::new(&requested)
            .args(version_arguments)
            .env("LC_ALL", "C"),
    )?;
    let version = version.trim();
    if version.is_empty() {
        return Err(invalid("build tool returned no version"));
    }
    Ok(json!({
        "requested_path": requested.to_str().ok_or_else(|| invalid("tool path is not UTF-8"))?,
        "path": path.to_str().ok_or_else(|| invalid("tool path is not UTF-8"))?,
        "sha256": checksum,
        "version": version,
    }))
}

/// Run a short probe and return its standard output; refuse failure or a hang.
/// Uses an in-memory file for stdout so large probe output cannot fill a pipe and deadlock.
fn capture(command: &mut Command) -> io::Result<String> {
    use rustix::fs::{MemfdFlags, memfd_create};

    let mut out = fs::File::from(memfd_create("rustiron-build-probe", MemfdFlags::CLOEXEC)?);
    let mut child = command
        .stdin(Stdio::null())
        .stdout(out.try_clone()?)
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + VERSION_TIMEOUT;
    let mut poll_ms = 2_u64;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(poll_ms));
                poll_ms = (poll_ms * 2).min(10);
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "tool probe timed out",
                ));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
        }
    };
    if !status.success() {
        return Err(io::Error::other("tool probe failed"));
    }
    out.rewind()?;
    const MAX_PROBE_BYTES: usize = 1024 * 1024;
    let mut bytes = Vec::new();
    out.take(MAX_PROBE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_PROBE_BYTES {
        return Err(invalid("tool output exceeds 1 MiB"));
    }
    String::from_utf8(bytes).map_err(|_| invalid("tool output is not UTF-8"))
}

fn tool_inputs(toolchain: &str) -> io::Result<Value> {
    let mut tools = Map::new();
    for (name, arguments) in [("cargo", &["--version"][..]), ("rustc", &["-vV"])] {
        let path = capture(Command::new("rustup").args(["which", "--toolchain", toolchain, name]))?;
        tools.insert(
            name.to_owned(),
            tool_identity(Path::new(path.trim()), arguments)?,
        );
    }
    tools.insert(
        "cc".into(),
        tool_identity(Path::new("/usr/bin/cc"), &["--version"])?,
    );
    tools.insert(
        "ar".into(),
        tool_identity(Path::new("/usr/bin/ar"), &["--version"])?,
    );
    Ok(json!({"profile": TOOL_PROFILE, "tools": tools}))
}

fn build_inputs(root: &Path, toolchain: &str, host: Option<&str>) -> io::Result<Value> {
    let sources = source_inputs(root)?;
    let tools = tool_inputs(toolchain)?;
    let host = match host {
        Some(host) => host.to_owned(),
        None => tools["tools"]["rustc"]["version"]
            .as_str()
            .and_then(|version| version.lines().find_map(|line| line.strip_prefix("host: ")))
            .ok_or_else(|| invalid("rustc names no host"))?
            .to_owned(),
    };
    Ok(json!({
        "cargo_lock_sha256": sources["sha256"]["Cargo.lock"],
        "toolchain": toolchain,
        "host": host,
        "source_inputs": sources,
        "build_tools": tools,
    }))
}

fn require_unchanged_inputs(root: &Path, expected: &Value) -> io::Result<()> {
    let current = build_inputs(
        root,
        expected["toolchain"].as_str().unwrap_or_default(),
        expected["host"].as_str(),
    )?;
    if current != *expected {
        return Err(invalid(
            "local project inputs changed during verification or build",
        ));
    }
    Ok(())
}

/// Every local package must sit in the fingerprinted `crates/` tree.
pub(crate) fn validate_source_layout(root: &Path, metadata: &Value) -> io::Result<()> {
    let crates = root.join("crates").canonicalize()?;
    for package in packages(metadata)? {
        if package["source"].is_null() {
            let manifest = Path::new(
                package["manifest_path"]
                    .as_str()
                    .ok_or_else(|| invalid("invalid Cargo metadata"))?,
            )
            .canonicalize()?;
            if !manifest.starts_with(&crates) {
                return Err(invalid(
                    "local packages outside the fingerprinted crate tree are unsupported",
                ));
            }
        }
    }
    Ok(())
}

fn packages(metadata: &Value) -> io::Result<&Vec<Value>> {
    metadata["packages"]
        .as_array()
        .ok_or_else(|| invalid("invalid Cargo metadata"))
}

/// The sorted names of the workspace's binary targets.
pub(crate) fn expected_binaries(metadata: &Value) -> io::Result<Vec<String>> {
    let members: BTreeSet<&str> = metadata["workspace_members"]
        .as_array()
        .ok_or_else(|| invalid("invalid Cargo metadata"))?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let mut names = Vec::new();
    for package in packages(metadata)? {
        if !package["id"]
            .as_str()
            .is_some_and(|id| members.contains(id))
        {
            continue;
        }
        for target in package["targets"].as_array().into_iter().flatten() {
            if !target["kind"]
                .as_array()
                .is_some_and(|kinds| kinds.iter().any(|kind| kind == "bin"))
            {
                continue;
            }
            let name = target["name"].as_str().unwrap_or_default();
            let conditional = target["required-features"]
                .as_array()
                .is_some_and(|features| !features.is_empty());
            if conditional
                || name.is_empty()
                || matches!(name, "." | "..")
                || name.contains(['/', '\\'])
                || name.chars().any(|ch| ch.is_ascii_control())
            {
                return Err(invalid("unsupported binary target"));
            }
            names.push(name.to_owned());
        }
    }
    names.sort();
    let unique = names.iter().collect::<BTreeSet<_>>().len();
    if names.is_empty() || unique != names.len() {
        return Err(invalid("empty or ambiguous binary inventory"));
    }
    Ok(names)
}

/// Hash exactly the expected executables in a release directory.
pub(crate) fn binary_hashes(
    directory: &Path,
    expected: &[String],
) -> io::Result<BTreeMap<String, String>> {
    let mut executable = BTreeSet::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let meta = entry.path().symlink_metadata()?;
        if meta.file_type().is_symlink() {
            return Err(invalid("symlink in binary output"));
        }
        if meta.is_file() && meta.permissions().mode() & 0o111 != 0 {
            executable.insert(
                entry
                    .file_name()
                    .into_string()
                    .map_err(|_| invalid("binary name is not UTF-8"))?,
            );
        }
    }
    if executable.iter().ne(expected.iter()) {
        return Err(invalid("binary inventory differs from workspace metadata"));
    }
    expected
        .iter()
        .map(|name| Ok((name.clone(), sha256_file(&directory.join(name))?)))
        .collect()
}

pub(crate) fn compare_binaries(
    left: &Path,
    right: &Path,
    expected: &[String],
) -> io::Result<Value> {
    let hashes_a = binary_hashes(left, expected)?;
    let hashes_b = binary_hashes(right, expected)?;
    let differences: Vec<&String> = expected
        .iter()
        .filter(|name| hashes_a[*name] != hashes_b[*name])
        .collect();
    Ok(json!({
        "status": if differences.is_empty() { "reproducible" } else { "different" },
        "differences": differences,
        "binaries_a": hashes_a,
        "binaries_b": hashes_b,
    }))
}

/// The one SQLite build-script record must link the static library from `native/lib`.
pub(crate) fn verify_sqlite_linkage(
    log: &Path,
    binding: &str,
    native: &Path,
) -> io::Result<String> {
    let mut records = Vec::new();
    for line in BufReader::new(open_regular(log)?).lines() {
        let event: Value =
            serde_json::from_str(&line?).map_err(|_| invalid("invalid Cargo event"))?;
        if !event.is_object() {
            return Err(invalid("invalid Cargo event"));
        }
        if event["reason"] == "build-script-executed" && event["package_id"] == binding {
            records.push(event);
        }
    }
    let [record] = records.as_slice() else {
        return Err(invalid("expected one SQLite build-script record"));
    };
    let strings = |key: &str| -> io::Result<Vec<&str>> {
        record[key]
            .as_array()
            .and_then(|list| list.iter().map(Value::as_str).collect())
            .ok_or_else(|| invalid("invalid SQLite build-script record"))
    };
    let linked = strings("linked_libs")?;
    let paths = strings("linked_paths")?;
    let libraries: Vec<&str> = linked
        .into_iter()
        .filter(|entry| matches!(*entry, "static=sqlite3" | "sqlite3" | "dylib=sqlite3"))
        .collect();
    let expected = native.join("lib").canonicalize()?;
    let matches = match paths.as_slice() {
        [path] => path
            .strip_prefix("native=")
            .and_then(|path| Path::new(path).canonicalize().ok())
            .is_some_and(|path| path == expected),
        _ => false,
    };
    if libraries != ["static=sqlite3"] || !matches {
        return Err(invalid(
            "SQLite linkage differs from the private native output",
        ));
    }
    expected
        .into_os_string()
        .into_string()
        .map_err(|_| invalid("native path is not UTF-8"))
}

pub(crate) fn binding_package(metadata: &Value) -> io::Result<String> {
    let bindings: Vec<&str> = packages(metadata)?
        .iter()
        .filter(|package| package["name"] == "libsqlite3-sys")
        .filter_map(|package| package["id"].as_str())
        .collect();
    match bindings.as_slice() {
        [binding] => Ok((*binding).to_owned()),
        _ => Err(invalid("expected one SQLite binding")),
    }
}

/// The recorded inputs in `result.json` must equal the current ones.
pub(crate) fn verify_build_inputs(
    root: &Path,
    output: &Path,
    toolchain: &str,
    host: &str,
) -> io::Result<Value> {
    let recorded: Value =
        serde_json::from_slice(&crate::read_limited(&output.join("result.json"), 16 << 20)?)
            .map_err(|_| invalid("invalid result.json"))?;
    let expected = build_inputs(root, toolchain, Some(host))?;
    let matches = expected
        .as_object()
        .is_some_and(|fields| fields.iter().all(|(name, value)| recorded[name] == *value));
    if !recorded.is_object() || !matches {
        return Err(invalid("recorded build inputs differ from current pins"));
    }
    Ok(expected)
}

fn check(root: &Path, output: &Path, metadata: &Value, host: &str) -> io::Result<Value> {
    let expected = expected_binaries(metadata)?;
    let binding = binding_package(metadata)?;
    let native = sqlite::compare(root, &output.join("native"))?;
    let mut links = Map::new();
    for side in ["a", "b"] {
        links.insert(
            side.to_owned(),
            json!(verify_sqlite_linkage(
                &output.join(format!("cargo-{side}.jsonl")),
                &binding,
                &output.join("native").join(side),
            )?),
        );
    }
    let mut result = compare_binaries(
        &output.join("target-a").join(host).join("release"),
        &output.join("target-b").join(host).join("release"),
        &expected,
    )?;
    let mut differences: Vec<Value> = result["differences"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    differences.extend(
        native["differences"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(|name| json!(format!("native/{name}"))),
    );
    result["status"] = json!(if differences.is_empty() {
        "reproducible"
    } else {
        "different"
    });
    result["differences"] = Value::Array(differences);
    result["native"] = native;
    result["sqlite_link_paths"] = Value::Object(links);
    result["expected_binaries"] = json!(expected);
    Ok(result)
}

/// The inherited environment without compiler selections or wrappers, with
/// the recorded `cargo` and `rustc` paths.
pub(crate) fn tool_environment(toolchain: &str, tools: &Value) -> Vec<(String, String)> {
    let mut environment: BTreeMap<String, String> = env::vars()
        .filter(|(name, _)| !CLEARED.contains(&name.as_str()))
        .collect();
    for (name, value) in [
        (
            "RUSTC",
            tools["tools"]["rustc"]["path"].as_str().unwrap_or_default(),
        ),
        (
            "CARGO",
            tools["tools"]["cargo"]["path"].as_str().unwrap_or_default(),
        ),
        ("RUSTC_WRAPPER", ""),
        ("RUSTC_WORKSPACE_WRAPPER", ""),
        ("RUSTUP_TOOLCHAIN", toolchain),
    ] {
        environment.insert(name.to_owned(), value.to_owned());
    }
    environment.into_iter().collect()
}

fn compile_side(
    root: &Path,
    output: &Path,
    side: &str,
    toolchain: &str,
    host: &str,
    epoch: u64,
    tools: &Value,
) -> io::Result<Value> {
    let target = output.join(format!("target-{side}"));
    let native = output.join("native").join(side);
    let mut environment = tool_environment(toolchain, tools);
    let home = environment
        .iter()
        .find(|(name, _)| name == "CARGO_HOME")
        .map(|(_, value)| PathBuf::from(value))
        .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(".cargo")))
        .ok_or_else(|| invalid("no Cargo home"))?;
    let registry = home.canonicalize()?;
    let text = |path: &Path| {
        path.to_str()
            .map(str::to_owned)
            .ok_or_else(|| invalid("build path is not UTF-8"))
    };
    let flags = vec![
        format!("--remap-path-prefix={}=/rustiron", text(root)?),
        format!("--remap-path-prefix={}=/cargo", text(&registry)?),
        format!("--remap-path-prefix={}=/target", text(&target)?),
        format!("--remap-path-prefix={}=/sqlite", text(&native)?),
    ];
    environment.retain(|(name, _)| {
        !matches!(
            name.as_str(),
            "SOURCE_DATE_EPOCH" | "CARGO_INCREMENTAL" | "CARGO_TARGET_DIR"
        )
    });
    environment.extend([
        ("SOURCE_DATE_EPOCH".into(), epoch.to_string()),
        ("CARGO_INCREMENTAL".into(), "0".into()),
        ("CARGO_TARGET_DIR".into(), text(&target)?),
        ("CARGO_ENCODED_RUSTFLAGS".into(), flags.join("\x1f")),
    ]);
    let cargo = tools["tools"]["cargo"]["path"]
        .as_str()
        .ok_or_else(|| invalid("no recorded cargo"))?;
    let command = vec![
        cargo.to_owned(),
        "--config".into(),
        format!(
            "env.SQLITE3_LIB_DIR.value={}",
            serde_json::to_string(&text(&native.join("lib"))?)?
        ),
        "--config".into(),
        format!(
            "env.SQLITE3_INCLUDE_DIR.value={}",
            serde_json::to_string(&text(&native.join("include"))?)?
        ),
        "build".into(),
        "--release".into(),
        "--locked".into(),
        "--offline".into(),
        "--workspace".into(),
        "--bins".into(),
        "--target".into(),
        host.to_owned(),
        "--message-format=json-render-diagnostics".into(),
    ];
    let log = fs::File::create_new(output.join(format!("cargo-{side}.jsonl")))?;
    let status = Command::new(&command[0])
        .args(&command[1..])
        .current_dir(root)
        .env_clear()
        .envs(environment.iter().map(|(name, value)| (name, value)))
        .stdin(Stdio::null())
        .stdout(log)
        .status()?;
    if !status.success() {
        return Err(io::Error::other(format!("cargo build {side} failed")));
    }
    Ok(json!({
        "command": command,
        "rustflags": flags,
        "native_directory": text(&native)?,
        "rustc": tools["tools"]["rustc"]["path"],
    }))
}

fn write_json(path: &Path, value: &Value) -> io::Result<()> {
    fs::write(path, format!("{}\n", serde_json::to_string_pretty(value)?))
}

fn build(
    root: &Path,
    output: &Path,
    metadata: &Value,
    toolchain: &str,
    host: &str,
    inputs: &Value,
) -> io::Result<Value> {
    fs::DirBuilder::new().mode(0o700).create(output)?;
    let output = &output.canonicalize()?;
    validate_source_layout(root, metadata)?;
    expected_binaries(metadata)?;
    binding_package(metadata)?;
    let native = sqlite::build_twice(root, &output.join("native"))?;
    require_unchanged_inputs(root, inputs)?;
    let epoch = native["source_date_epoch"]
        .as_u64()
        .ok_or_else(|| invalid("no native build time"))?;
    let mut commands = Map::new();
    let differences = native["differences"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let mut result = if differences.is_empty() {
        for side in ["a", "b"] {
            commands.insert(
                side.to_owned(),
                compile_side(
                    root,
                    output,
                    side,
                    toolchain,
                    host,
                    epoch,
                    &inputs["build_tools"],
                )?,
            );
            require_unchanged_inputs(root, inputs)?;
        }
        let result = check(root, output, metadata, host)?;
        require_unchanged_inputs(root, inputs)?;
        for side in ["a", "b"] {
            let lines: String = result[format!("binaries_{side}")]
                .as_object()
                .into_iter()
                .flatten()
                .map(|(name, digest)| format!("{}  {name}\n", digest.as_str().unwrap_or_default()))
                .collect();
            fs::write(output.join(format!("sha256-{side}.txt")), lines)?;
        }
        result
    } else {
        json!({
            "status": "different",
            "differences": differences
                .iter()
                .filter_map(Value::as_str)
                .map(|name| format!("native/{name}"))
                .collect::<Vec<_>>(),
        })
    };
    result["commands"] = Value::Object(commands);
    result["source_date_epoch"] = json!(epoch);
    for (name, value) in inputs.as_object().into_iter().flatten() {
        result[name] = value.clone();
    }
    write_json(&output.join("result.json"), &result)?;
    Ok(result)
}

/// `rustiron-build repro build|check OUTPUT`.
pub(crate) fn run(root: &Path, build_new: bool, output: &Path) -> io::Result<Value> {
    let toolchain: toml::Table = toml::from_str(
        std::str::from_utf8(&crate::read_limited(
            &root.join("rust-toolchain.toml"),
            64 * 1024,
        )?)
        .map_err(|_| invalid("rust-toolchain.toml is not UTF-8"))?,
    )
    .map_err(|_| invalid("invalid rust-toolchain.toml"))?;
    let toolchain = toolchain
        .get("toolchain")
        .and_then(|table| table.get("channel"))
        .and_then(toml::Value::as_str)
        .ok_or_else(|| invalid("rust-toolchain.toml names no channel"))?
        .to_owned();
    let inputs = build_inputs(root, &toolchain, None)?;
    let host = inputs["host"]
        .as_str()
        .ok_or_else(|| invalid("no host"))?
        .to_owned();
    let cargo = inputs["build_tools"]["tools"]["cargo"]["path"]
        .as_str()
        .ok_or_else(|| invalid("no recorded cargo"))?;
    let metadata = Command::new(cargo)
        .args(["metadata", "--locked", "--offline", "--format-version", "1"])
        .current_dir(root)
        .env_clear()
        .envs(tool_environment(&toolchain, &inputs["build_tools"]))
        .stdin(Stdio::null())
        .stderr(Stdio::inherit())
        .output()?;
    if !metadata.status.success() {
        return Err(io::Error::other("cargo metadata failed"));
    }
    let metadata: Value =
        serde_json::from_slice(&metadata.stdout).map_err(|_| invalid("invalid Cargo metadata"))?;
    require_unchanged_inputs(root, &inputs)?;
    validate_source_layout(root, &metadata)?;
    if build_new {
        build(root, output, &metadata, &toolchain, &host, &inputs)
    } else {
        let inputs = verify_build_inputs(root, output, &toolchain, &host)?;
        let mut result = check(root, output, &metadata, &host)?;
        require_unchanged_inputs(root, &inputs)?;
        for (name, value) in inputs.as_object().into_iter().flatten() {
            result[name] = value.clone();
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests;
