//! Package reviewed EmDash builds and bind a prepared upgrade to its inputs.

use std::{io, path::PathBuf, process::ExitCode};

use clap::{Args, Subcommand};
use rustiron_contracts::approval::{AppRuntime, valid_release_id};
use serde_json::{Value, json};

use crate::{
    app_pack::{Bundle, Snapshot, publish_bundle},
    command::{read_bounded, regular_file},
    update::hash_bytes,
};

const SCHEMA: &str = "rustiron-emdash-recipe/1";
const VERSION: &str = "1.6.0";
const STARTER_COMMIT: &str = "bbe73edfcf5f8045dd6362568ff9840acebf7e82";
const LICENSE_SHA256: &str = "d5ab82c0225b0def1fa140af22ff2f3bed9791a527545be1b04ab4337dc88675";
const EMDASH_INTEGRITY: &str = "sha512-AbHLzp8gbH9H7oJAjeDB3ULth3/BjC04tFuB70EjuF7KXgFI7IF93UeyCvkojlHO/0I8tqgbjH+35Fg/9zYNeQ==";
const UPGRADER_INTEGRITY: &str = "sha512-pABX/EOVtp6q6uqrCkhKIZ0I0yw2uPGm0WcTe5u53BAbC2va7xNSdT41t2dyD+gGjiC64Q/p66ArteuV81UGcg==";
const LOCKFILES: [&str; 3] = ["package-lock.json", "bun.lock", "pnpm-lock.yaml"];

#[derive(Args)]
pub(crate) struct EmdashRecipe {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Package a reviewed EmDash Starter release.
    PackageRelease {
        #[command(flatten)]
        inputs: Inputs,
        #[arg(long, default_value = VERSION)]
        emdash_version: String,
        #[arg(long)]
        migration_entrypoint: Option<String>,
        #[arg(long)]
        require_upstream_license: bool,
    },
    /// Bind a candidate and migration entrypoint to prior release metadata.
    PrepareUpgrade {
        #[command(flatten)]
        inputs: Inputs,
        #[arg(long)]
        baseline_meta: PathBuf,
        #[arg(long)]
        migration_entrypoint: String,
        #[arg(long)]
        to_version: String,
        #[arg(long)]
        allow_same_version: bool,
    },
}

#[derive(Args)]
struct Inputs {
    #[arg(long)]
    src: PathBuf,
    #[arg(long)]
    out: PathBuf,
    #[arg(long)]
    release_id: String,
    #[arg(long)]
    entrypoint: String,
}

impl EmdashRecipe {
    pub(crate) fn run(&self) -> ExitCode {
        match self
            .prepare()
            .and_then(|meta| serde_json::to_string_pretty(&meta).map_err(io::Error::other))
        {
            Ok(json) => {
                println!("{json}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("REFUSED: {error}");
                ExitCode::FAILURE
            }
        }
    }

    fn prepare(&self) -> io::Result<Value> {
        match &self.command {
            Command::PackageRelease {
                inputs,
                emdash_version,
                migration_entrypoint,
                require_upstream_license,
            } => inputs.package(
                emdash_version,
                migration_entrypoint.as_deref(),
                *require_upstream_license,
                None,
            ),
            Command::PrepareUpgrade {
                inputs,
                baseline_meta,
                migration_entrypoint,
                to_version,
                allow_same_version,
            } => {
                let (file, _) = regular_file(baseline_meta)?;
                let bytes = read_bounded(file, 1024 * 1024)?;
                let baseline = json_object(&bytes, "baseline release-meta.json")?;
                if baseline["schema"] != SCHEMA {
                    return Err(io::Error::other("baseline metadata schema mismatch"));
                }
                let from = baseline["emdash_version"]
                    .as_str()
                    .filter(|version| valid_version(version))
                    .ok_or_else(|| io::Error::other("baseline emdash_version invalid"))?;
                if to_version == from && !allow_same_version {
                    return Err(io::Error::other(
                        "upgrade target version equals baseline version",
                    ));
                }
                inputs.package(
                    to_version,
                    Some(migration_entrypoint),
                    false,
                    Some(Upgrade {
                        from,
                        lock_digest: &baseline["lockfile_sha256"],
                    }),
                )
            }
        }
    }
}

impl Inputs {
    fn package(
        &self,
        version: &str,
        migration: Option<&str>,
        pinned_license: bool,
        upgrade: Option<Upgrade<'_>>,
    ) -> io::Result<Value> {
        if !valid_release_id(&self.release_id) {
            return Err(io::Error::other("invalid release_id"));
        }
        if !valid_version(version) {
            return Err(io::Error::other("invalid emdash version"));
        }
        let mut snapshot = Snapshot::default();
        snapshot.add_tree(&self.src, "")?;
        snapshot.require_entrypoint("server", &self.entrypoint)?;
        if let Some(path) = migration {
            snapshot.require_entrypoint("migration", path)?;
        }
        let checked = verify_source(&snapshot, version, pinned_license)?;
        let name = if upgrade.is_some() {
            "upgrade-meta.json"
        } else {
            "release-meta.json"
        };
        publish_bundle(&self.out, &snapshot, name, |bundle| {
            self.metadata(bundle, version, migration, &checked, upgrade)
        })
    }

    fn metadata(
        &self,
        bundle: Bundle,
        version: &str,
        migration: Option<&str>,
        checked: &CheckedSource,
        upgrade: Option<Upgrade<'_>>,
    ) -> io::Result<Value> {
        let mut metadata = serde_json::to_value(&bundle).map_err(io::Error::other)?;
        metadata["schema"] = json!(SCHEMA);
        metadata["release_id"] = json!(self.release_id);
        metadata["runtime"] = json!(AppRuntime::Node22V1);
        metadata["entrypoint"] = json!(self.entrypoint);
        metadata["migration_entrypoint"] = json!(migration);
        metadata["lockfile"] = json!(checked.lockfile);
        metadata["license_sha256"] = json!(checked.license_digest);
        if let Some(upgrade) = upgrade {
            let entrypoint = migration
                .ok_or_else(|| io::Error::other("upgrade migration entrypoint missing"))?;
            let fingerprint = hash_bytes(
                format!(
                    "{version}\0{}\0{}\0{entrypoint}",
                    checked.lock_digest, bundle.manifest_sha256
                )
                .as_bytes(),
            );
            metadata["kind"] = json!("upgrade");
            metadata["upgrader"] = json!("upgrade-emdash@0.1.0");
            metadata["upgrader_integrity"] = json!(UPGRADER_INTEGRITY);
            metadata["from_emdash_version"] = json!(upgrade.from);
            metadata["to_emdash_version"] = json!(version);
            metadata["from_lockfile_sha256"] = upgrade.lock_digest.clone();
            metadata["to_lockfile_sha256"] = json!(checked.lock_digest);
            metadata["requires_capture"] = json!(true);
            metadata["target_fingerprint"] = json!(fingerprint);
        } else {
            metadata["kind"] = json!("release");
            metadata["emdash_version"] = json!(version);
            metadata["starter"] = json!("templates/starter");
            metadata["pinned_commit"] = json!((version == VERSION).then_some(STARTER_COMMIT));
            metadata["lockfile_sha256"] = json!(checked.lock_digest);
            metadata["recommended_env_keys"] = json!(["EMDASH_ENCRYPTION_KEY", "EMDASH_SITE_URL"]);
            metadata["recommended_websocket"] = json!("/_emdash/api/content/");
        }
        Ok(metadata)
    }
}

struct Upgrade<'a> {
    from: &'a str,
    lock_digest: &'a Value,
}

struct CheckedSource {
    lockfile: &'static str,
    lock_digest: String,
    license_digest: String,
}

fn verify_source(
    snapshot: &Snapshot,
    version: &str,
    pinned_license: bool,
) -> io::Result<CheckedSource> {
    let files = &snapshot.files;
    let package = files
        .get("package.json")
        .ok_or_else(|| io::Error::other("package.json missing"))?;
    if json_object(package, "package.json")?["dependencies"]["emdash"] != version {
        return Err(io::Error::other(format!(
            "package.json dependencies.emdash must be exact {version:?}"
        )));
    }
    let lockfile = LOCKFILES
        .into_iter()
        .find(|name| files.contains_key(*name))
        .ok_or_else(|| {
            io::Error::other(
                "no lockfile found (expected package-lock.json, bun.lock, or pnpm-lock.yaml)",
            )
        })?;
    let lock = &files[lockfile];
    if lockfile == "package-lock.json" && version == VERSION {
        let document: Value = serde_json::from_slice(lock)
            .map_err(|_| io::Error::other("package-lock.json unreadable"))?;
        if let Some(package) = document["packages"].get("node_modules/emdash") {
            if package["version"] != version {
                return Err(io::Error::other("lockfile emdash version mismatch"));
            }
            if !package["integrity"].is_null() && package["integrity"] != EMDASH_INTEGRITY {
                return Err(io::Error::other(
                    "lockfile emdash integrity hash mismatch against D-096 pin",
                ));
            }
        }
    }
    let license = files
        .get("LICENSE")
        .ok_or_else(|| io::Error::other("MIT LICENSE notice missing"))?;
    let license_digest = hash_bytes(license);
    if pinned_license && license_digest != LICENSE_SHA256 {
        return Err(io::Error::other(
            "LICENSE SHA-256 does not match D-096 pinned MIT notice",
        ));
    }
    let text = std::str::from_utf8(license).map_err(|_| io::Error::other("LICENSE not UTF-8"))?;
    if !text.contains("MIT License")
        && !text.contains("Permission is hereby granted, free of charge")
    {
        return Err(io::Error::other(
            "LICENSE does not contain MIT permission notice",
        ));
    }
    Ok(CheckedSource {
        lockfile,
        lock_digest: hash_bytes(lock),
        license_digest,
    })
}

fn json_object(bytes: &[u8], label: &str) -> io::Result<Value> {
    let json: Value = serde_json::from_slice(bytes)
        .map_err(|_| io::Error::other(format!("{label} unreadable")))?;
    if !json.is_object() {
        return Err(io::Error::other(format!("{label} must be a JSON object")));
    }
    Ok(json)
}

fn valid_version(version: &str) -> bool {
    let core = if let Some((core, suffix)) = version.split_once('-') {
        if suffix.is_empty()
            || !suffix
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(&byte))
        {
            return false;
        }
        core
    } else {
        version
    };
    core.split('.').count() == 3
        && core
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|digit| digit.is_ascii_digit()))
}
