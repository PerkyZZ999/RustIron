//! Assemble a signed bundle into a private install root and report its effects.

use std::{
    fs::DirBuilder,
    io::{self, Write},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};

use clap::Args;
use serde_json::{Value, json};

use super::{
    DisplayArgs,
    application::Application,
    bundle::{self, Verified},
    index::{Channel, Index},
    installed::{InstalledVersion, ReleaseFacts},
    output,
    version::Version,
};
use crate::{assemble, jobs, release::DetachedTrust, update, workspace};

const JOB_PROFILE: &str = "packaging/profiles/alma10-epel-el10_3-job-tools.toml";
pub(super) const CONSOLE: &str = "/opt/rustiron/console";

#[derive(Args)]
pub(super) struct Plan {
    #[arg(long)]
    bundle: Option<PathBuf>,
    #[arg(long)]
    sig: Option<PathBuf>,
    #[arg(long)]
    expected_sha256: Option<String>,
    #[arg(long)]
    manifest_file: Option<PathBuf>,
    #[arg(long)]
    manifest_url: Option<String>,
    #[arg(long, value_enum, default_value = "stable")]
    channel: Channel,
    #[arg(long, default_value = JOB_PROFILE)]
    job_profile: PathBuf,
    #[arg(long, default_value = CONSOLE)]
    console_dir: PathBuf,
    #[arg(long)]
    skip_console: bool,
    /// Acknowledge a journal migration when applying this plan.
    #[arg(long)]
    migrate_journal: bool,
    #[arg(long)]
    allow_downgrade: bool,
    #[command(flatten)]
    trust: DetachedTrust,
    #[command(flatten)]
    display: DisplayArgs,
}

impl Plan {
    pub(super) fn run(&self, apply: bool) -> io::Result<()> {
        if !rustix::process::getuid().is_root()
            || !rustix::process::geteuid().is_root()
            || !rustix::process::getegid().is_root()
        {
            return Err(io::Error::other("root:root is required for a host update"));
        }
        if apply && self.display.root != Path::new("/") {
            return Err(io::Error::other(
                "application requires the running host root /",
            ));
        }
        rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
        let installed = InstalledVersion::read(&self.display.root);
        let facts = installed.facts();
        let report = workspace::run(Path::new("/var/lib"), |workspace| {
            let bundle = self.load_bundle(workspace, facts)?;
            self.process_bundle(workspace, &bundle, facts, apply)
        })?;
        if self.display.json {
            io::stdout().lock().write_all(&output::json(&report)?)?;
        }
        Ok(())
    }

    fn load_bundle(&self, workspace: &Path, installed: ReleaseFacts<'_>) -> io::Result<Verified> {
        if let Some(path) = &self.bundle {
            return Verified::read(
                workspace,
                bundle::Input::Local {
                    path,
                    signature: self.sig.as_deref(),
                    expected: self.expected_sha256.as_deref(),
                },
                &self.trust,
            );
        }
        if self.manifest_file.is_none() && self.manifest_url.is_none() {
            return Err(io::Error::other(
                "provide --bundle, --manifest-file, or --manifest-url",
            ));
        }
        let index = Index::load(
            self.manifest_file.as_deref(),
            self.manifest_url.as_deref(),
            None,
            &self.trust,
        )?;
        let selected = index.check(installed, self.channel)?;
        let release = &selected["release"];
        if release.is_null() {
            return Err(io::Error::other(
                "no release found for the selected channel",
            ));
        }
        let field = |name| {
            release[name]
                .as_str()
                .ok_or_else(|| io::Error::other(format!("release index is missing {name}")))
        };
        let bundle = Verified::read(
            workspace,
            bundle::Input::Remote {
                url: field("bundle_url")?,
                signature_url: field("sig_url")?,
                expected: field("bundle_sha256")?,
            },
            &self.trust,
        )?;
        if bundle.metadata["version"] != release["version"]
            || bundle.metadata["channel"] != release["channel"]
        {
            return Err(io::Error::other(
                "the bundle did not match its verified release index entry",
            ));
        }
        Ok(bundle)
    }

    fn process_bundle(
        &self,
        workspace: &Path,
        bundle: &Verified,
        installed: ReleaseFacts<'_>,
        apply: bool,
    ) -> io::Result<Value> {
        let meta = &bundle.metadata;
        check_version(meta, installed.version, self.allow_downgrade)?;
        let will_update_console =
            bundle.console.is_some() && !self.skip_console && self.console_dir.is_dir();
        let migration = installed
            .journal_schema_version
            .zip(meta["journal_schema_version"].as_u64())
            .is_some_and(|(before, after)| before < after);

        let job_root = workspace.join("jobs");
        DirBuilder::new().mode(0o700).create(&job_root)?;
        jobs::stage(&job_root, &self.job_profile)?;
        let install = assemble::build(&bundle.management, &job_root, &self.job_profile, workspace)?;
        if apply {
            let mut effects = Application::new(
                bundle,
                self.allow_downgrade,
                self.migrate_journal,
                (!self.skip_console).then_some(self.console_dir.as_path()),
                workspace,
            )?;
            let folder = update::apply_release(
                &install,
                &bundle.management,
                &job_root,
                &self.job_profile,
                self.trust.staged_options(),
                &mut effects,
            )?;
            return Ok(json!({
                "mode": "apply",
                "version": meta["version"],
                "git_commit": meta["git_commit"],
                "update_folder": format!("/{folder}"),
                "journal_migration_required": effects.migration_needed(),
                "console": effects.console_result,
            }));
        }
        let (mut stdout, mut stderr) = (io::stdout(), io::stderr());
        let output: &mut dyn Write = if self.display.json {
            &mut stderr
        } else {
            &mut stdout
        };
        update::preview(
            &install,
            &bundle.management,
            &job_root,
            &self.job_profile,
            self.trust.staged_options(),
            output,
        )?;

        let console = if will_update_console {
            json!({
                "planned": true,
                "console_dir": self.console_dir,
                "console_archive_sha256": meta["console_archive_sha256"],
            })
        } else {
            Value::Null
        };
        Ok(json!({
            "mode": "plan",
            "version": meta["version"],
            "git_commit": meta["git_commit"],
            "update_folder": null,
            "journal_migration_required": migration,
            "console": console,
        }))
    }
}

pub(super) fn check_version(
    meta: &Value,
    installed_version: Option<&str>,
    allow_downgrade: bool,
) -> io::Result<()> {
    let version = meta["version"].as_str().unwrap_or_default();
    if !allow_downgrade
        && let Some(current) = installed_version
        && Version::parse(version)? < Version::parse(current)?
    {
        return Err(io::Error::other(format!(
            "refusing downgrade from {current} to {version} (pass --allow-downgrade or use rollback)"
        )));
    }
    Ok(())
}
