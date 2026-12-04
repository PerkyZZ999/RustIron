//! One-command updater status and signed release selection.

mod application;
mod archive;
mod bundle;
mod console;
mod index;
mod installed;
mod journal;
pub(crate) mod output;
mod plan;
mod release_bundle;
mod retained;
mod rollback;
mod status;
pub(crate) mod transport;
mod version;

pub(crate) use release_bundle::ReleaseBundle;

use std::{
    io::{self, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::{Args, Subcommand};

use self::{
    index::{Channel, Index},
    installed::InstalledVersion,
    status::Status,
};
use crate::{release::DetachedTrust, workspace};

#[derive(Args)]
pub(crate) struct Updater {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Show installed release, journal schema, signatures, and retained rollback points.
    Status(DisplayArgs),
    /// Check a signed releases.json index against installed status.
    Check(Check),
    /// Verify a signed release bundle offline.
    Verify(Verify),
    /// Plan a signed update without replacing host files or restarting units.
    Plan(plan::Plan),
    /// Apply a signed bundle and any explicitly approved journal migration.
    Apply(plan::Plan),
    /// Check or restore a completed release update.
    Rollback(rollback::Rollback),
}

#[derive(Args)]
struct DisplayArgs {
    /// Inspect a host rooted at this path.
    #[arg(long, default_value = "/")]
    root: PathBuf,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct Check {
    #[arg(long)]
    manifest_file: Option<PathBuf>,
    #[arg(long)]
    manifest_url: Option<String>,
    #[arg(long)]
    sig_file: Option<PathBuf>,
    #[arg(long, value_enum, default_value = "stable")]
    channel: Channel,
    #[arg(long)]
    write_result: Option<PathBuf>,
    #[command(flatten)]
    trust: DetachedTrust,
    #[command(flatten)]
    display: DisplayArgs,
}

#[derive(Args)]
struct Verify {
    #[arg(long)]
    bundle: PathBuf,
    #[arg(long)]
    sig: Option<PathBuf>,
    #[arg(long)]
    expected_sha256: Option<String>,
    #[command(flatten)]
    trust: DetachedTrust,
}

impl Verify {
    fn run(&self) -> io::Result<()> {
        let result = workspace::run(Path::new("/tmp"), |workspace| {
            let verified = bundle::Verified::read(
                workspace,
                bundle::Input::Local {
                    path: &self.bundle,
                    signature: self.sig.as_deref(),
                    expected: self.expected_sha256.as_deref(),
                },
                &self.trust,
            )?;
            output::json(&serde_json::json!({
                "verified": true, "bundle_sha256": verified.digest, "metadata": verified.metadata,
            }))
        })?;
        io::stdout().lock().write_all(&result)
    }
}

impl Updater {
    pub(crate) fn run(self) -> ExitCode {
        let result = match self.command {
            Command::Status(args) => {
                let status = Status::read(&args.root);
                if args.json {
                    output::json(&status).and_then(|bytes| io::stdout().lock().write_all(&bytes))
                } else {
                    status.print();
                    Ok(())
                }
            }
            Command::Check(check) => check.run(),
            Command::Verify(verify) => verify.run(),
            Command::Plan(plan) => plan.run(false),
            Command::Apply(plan) => plan.run(true),
            Command::Rollback(rollback) => rollback.run(),
        };
        match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("REFUSED {error}");
                ExitCode::FAILURE
            }
        }
    }
}

impl Check {
    fn run(&self) -> io::Result<()> {
        let index = Index::load(
            self.manifest_file.as_deref(),
            self.manifest_url.as_deref(),
            self.sig_file.as_deref(),
            &self.trust,
        )?;
        let installed = InstalledVersion::read(&self.display.root);
        let facts = installed.facts();
        let result = index.check(facts, self.channel)?;
        let bytes = output::json(&result)?;
        if let Some(path) = &self.write_result {
            output::write_result(path, &bytes)?;
        }
        if self.display.json {
            return io::stdout().lock().write_all(&bytes);
        }
        let state = if result["update_available"] == true {
            "UPDATE AVAILABLE"
        } else {
            "UP TO DATE"
        };
        println!(
            "{state} (channel={}): installed={} latest={}",
            result["channel"].as_str().unwrap_or_default(),
            facts.version.unwrap_or("none"),
            result["latest_version"].as_str().unwrap_or("None"),
        );
        if result["journal_migration_required"] == true {
            println!(
                "NOTICE: journal schema migration required (--migrate-journal after Runbook 16 review)"
            );
        }
        Ok(())
    }
}
