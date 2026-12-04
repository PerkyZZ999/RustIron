//! Package prebuilt app releases and prepare their offline deployment arguments.

mod output;
mod plan;
mod presets;
mod source;

pub(crate) use output::publish_bundle;
pub(crate) use output::{publish_directory, write_member};
pub(crate) use plan::Bundle;
pub(crate) use source::{Snapshot, verify_same};

use std::{io, path::PathBuf, process::ExitCode};

use clap::{Args, Subcommand};
use rustiron_contracts::{
    Id,
    approval::{
        AppDatabase, AppRuntime, AppTopology, SiteId, valid_entrypoint, valid_health_path,
        valid_release_id,
    },
};

#[derive(Args)]
pub(crate) struct AppPack {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// List the built-in framework presets.
    Presets {
        #[arg(long)]
        json: bool,
    },
    /// Pack prebuilt input trees into one deterministic release.
    Pack(Box<Options>),
}

#[derive(Args)]
struct Options {
    #[arg(long, value_parser = presets::lookup)]
    preset: Option<&'static presets::Preset>,
    #[arg(long)]
    site_id: String,
    #[arg(long)]
    release_id: String,
    #[arg(long)]
    out: PathBuf,
    #[arg(long, value_parser = topology)]
    topology: Option<AppTopology>,
    #[arg(long, value_parser = runtime)]
    runtime: Option<AppRuntime>,
    #[arg(long, value_parser = database)]
    database: Option<AppDatabase>,
    #[arg(long)]
    frontend_dist: Option<PathBuf>,
    #[arg(long)]
    backend_dist: Option<PathBuf>,
    #[arg(long)]
    frontend_dir: Option<String>,
    #[arg(long)]
    backend_prefix: Option<String>,
    #[arg(long)]
    entrypoint: Option<String>,
    #[arg(long, value_parser = process_runtime)]
    frontend_runtime: Option<AppRuntime>,
    #[arg(long)]
    frontend_entrypoint: Option<String>,
    #[arg(long)]
    worker_entrypoint: Option<String>,
    #[arg(long)]
    migration_entrypoint: Option<String>,
    #[arg(long)]
    capture_operation_id: Option<String>,
    #[arg(long)]
    health_path: Option<String>,
    #[arg(long)]
    blue_green_cutover: bool,
    #[arg(long)]
    no_blue_green_cutover: bool,
    #[arg(long)]
    json: bool,
}

impl AppPack {
    pub(crate) fn run(&self) -> ExitCode {
        let result = match &self.command {
            Command::Presets { json } => presets::print(*json),
            Command::Pack(args) => pack_release(args),
        };
        match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("REFUSED: {error}");
                ExitCode::FAILURE
            }
        }
    }
}

fn pack_release(args: &Options) -> io::Result<()> {
    let release = Release::resolve(args)?;
    let snapshot = source::collect(&release)?;
    let metadata = output::publish(&release, &snapshot)?;
    metadata.print(args.json)
}

struct Release<'a> {
    args: &'a Options,
    topology: AppTopology,
    runtime: AppRuntime,
    database: AppDatabase,
    frontend_dir: Option<&'a str>,
    entrypoint: &'a str,
    frontend_runtime: Option<AppRuntime>,
    frontend_entrypoint: Option<&'a str>,
    health_path: &'a str,
    blue_green: bool,
}

impl<'a> Release<'a> {
    fn resolve(args: &'a Options) -> io::Result<Self> {
        let preset = args.preset;
        let (Some(topology), Some(runtime)) = (
            args.topology
                .or_else(|| preset.map(|preset| preset.topology)),
            args.runtime.or_else(|| preset.map(|preset| preset.runtime)),
        ) else {
            return Err(io::Error::other(
                "pass --preset NAME or both --topology and --runtime",
            ));
        };
        let release = Self {
            args,
            topology,
            runtime,
            database: args
                .database
                .or_else(|| preset.map(|preset| preset.database))
                .unwrap_or(AppDatabase::None),
            frontend_dir: nonempty(args.frontend_dir.as_deref())
                .or_else(|| preset.and_then(|preset| preset.frontend_dir)),
            entrypoint: args
                .entrypoint
                .as_deref()
                .unwrap_or_else(|| preset.map_or("", |preset| preset.entrypoint)),
            frontend_runtime: args
                .frontend_runtime
                .or_else(|| preset.and_then(|preset| preset.frontend_runtime)),
            frontend_entrypoint: nonempty(args.frontend_entrypoint.as_deref())
                .or_else(|| preset.and_then(|preset| preset.frontend_entrypoint)),
            health_path: nonempty(args.health_path.as_deref())
                .unwrap_or_else(|| preset.map_or("/", |preset| preset.health_path)),
            blue_green: !args.no_blue_green_cutover
                && (args.blue_green_cutover || preset.is_some_and(|preset| preset.blue_green)),
        };
        release.validate()?;
        Ok(release)
    }

    fn validate(&self) -> io::Result<()> {
        if SiteId::try_from(self.args.site_id.clone()).is_err() {
            return Err(io::Error::other(
                "invalid --site-id (expected lowercase ASCII letter + up to 19 alphanumerics)",
            ));
        }
        if !valid_release_id(&self.args.release_id) {
            return Err(io::Error::other(
                "invalid --release-id (expected [a-z0-9][a-z0-9._-]{0,63}, no '..')",
            ));
        }
        if !valid_health_path(self.health_path) {
            return Err(io::Error::other("invalid --health-path"));
        }
        if !self
            .args
            .migration_entrypoint
            .as_deref()
            .unwrap_or("")
            .is_empty()
            && nonempty(self.args.capture_operation_id.as_deref()).is_none()
        {
            return Err(io::Error::other(
                "--migration-entrypoint requires --capture-operation-id for rollback safety",
            ));
        }
        if let Some(id) = nonempty(self.args.capture_operation_id.as_deref())
            && Id::try_from(id.to_owned()).is_err()
        {
            return Err(io::Error::other("invalid --capture-operation-id"));
        }
        if self.topology == AppTopology::StaticSpa {
            if self.runtime != AppRuntime::StaticV1 {
                return Err(io::Error::other("static_spa requires --runtime static_v1"));
            }
            if self.blue_green {
                return Err(io::Error::other(
                    "static_spa does not use --blue-green-cutover",
                ));
            }
            if self.args.migration_entrypoint.is_some() {
                return Err(io::Error::other("static_spa does not run migrations"));
            }
            if self.health_path != "/" {
                return Err(io::Error::other("static_spa requires --health-path /"));
            }
        } else if !self.runtime.is_process_runtime() {
            return Err(io::Error::other(format!(
                "{} requires --runtime bun_1_v1 or node_22_v1",
                self.topology.as_str()
            )));
        }
        if self.topology == AppTopology::FullstackDualSsr && self.frontend_runtime.is_none() {
            return Err(io::Error::other(
                "fullstack_dual_ssr requires --frontend-runtime bun_1_v1 or node_22_v1",
            ));
        }
        Ok(())
    }

    fn frontend_prefix(&self) -> io::Result<&str> {
        let prefix = self.frontend_dir.unwrap_or("frontend");
        if !valid_entrypoint(prefix) {
            return Err(io::Error::other(format!(
                "invalid --frontend-dir: {prefix}"
            )));
        }
        Ok(prefix)
    }
}

fn nonempty(value: Option<&str>) -> Option<&str> {
    value.filter(|value| !value.is_empty())
}

fn topology(value: &str) -> Result<AppTopology, String> {
    serde_json::from_value(serde_json::Value::String(value.into()))
        .map_err(|error| error.to_string())
}

fn runtime(value: &str) -> Result<AppRuntime, String> {
    serde_json::from_value(serde_json::Value::String(value.into()))
        .map_err(|error| error.to_string())
}

fn database(value: &str) -> Result<AppDatabase, String> {
    serde_json::from_value(serde_json::Value::String(value.into()))
        .map_err(|error| error.to_string())
}

fn process_runtime(value: &str) -> Result<AppRuntime, String> {
    let value = runtime(value)?;
    if value.is_process_runtime() {
        Ok(value)
    } else {
        Err("expected bun_1_v1 or node_22_v1".into())
    }
}
