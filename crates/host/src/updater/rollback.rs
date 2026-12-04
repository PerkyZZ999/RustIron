//! Restore a verified release update with the existing product transaction.

use std::{
    io::{self, Write},
    path::{Path, PathBuf},
};

use clap::Args;
use serde_json::json;

use super::{
    DisplayArgs, application::VERSION_BEFORE, console, installed::VERSION_RECORD, journal, output,
    plan::CONSOLE, retained,
};
use crate::{
    target::Target,
    update::{self, ReleaseEffects},
    workspace,
};

#[derive(Args)]
pub(super) struct Rollback {
    #[arg(long)]
    update_dir: PathBuf,
    #[arg(long, default_value = CONSOLE)]
    console_dir: PathBuf,
    /// Confirm the old payload's schema for an update without recorded schema evidence.
    #[arg(long)]
    legacy_journal_schema: Option<u64>,
    /// Restore the verified rollback point. The default is a read-only preview.
    #[arg(long)]
    apply: bool,
    #[command(flatten)]
    display: DisplayArgs,
}

impl Rollback {
    pub(super) fn run(&self) -> io::Result<()> {
        if !rustix::process::getuid().is_root()
            || !rustix::process::geteuid().is_root()
            || !rustix::process::getegid().is_root()
        {
            return Err(io::Error::other(
                "root:root is required for a host rollback",
            ));
        }
        if self.display.root != Path::new("/") {
            return Err(io::Error::other(
                "rollback requires the running host root /",
            ));
        }
        rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
        let folder = update::rollback_folder(&self.update_dir)?;
        let (mut stdout, mut stderr) = (io::stdout(), io::stderr());
        let progress: &mut dyn Write = if self.display.json && !self.apply {
            &mut stderr
        } else {
            &mut stdout
        };
        let console = workspace::run(Path::new("/var/lib"), |scratch| {
            let mut effects = Effects {
                selected: &folder,
                destination: &self.console_dir,
                scratch,
                legacy_schema: self.legacy_journal_schema,
                release: None,
                console: None,
                mark: None,
            };
            update::rollback_release(&self.update_dir, self.apply, progress, &mut effects)?;
            Ok(effects.console.is_some())
        })?;
        if self.display.json {
            let summary = json!({
                "mode": "rollback",
                "applied": self.apply,
                "update_dir": self.update_dir,
                "console_backup_present": console,
                "console_restored": self.apply && console,
            });
            stdout.write_all(&output::json(&summary)?)
        } else if console {
            writeln!(
                stdout,
                "Console backup {}",
                if self.apply { "restored" } else { "verified" }
            )
        } else {
            Ok(())
        }
    }
}

struct Effects<'a> {
    selected: &'a str,
    destination: &'a Path,
    scratch: &'a Path,
    legacy_schema: Option<u64>,
    release: Option<retained::Release>,
    console: Option<console::Swap<'a>>,
    mark: Option<Vec<u8>>,
}

impl ReleaseEffects for Effects<'_> {
    fn preflight(&mut self, target: &Target) -> io::Result<()> {
        self.release = Some(retained::Release::read(
            target,
            self.selected,
            self.legacy_schema,
        )?);
        self.mark = journal::admission_mark()?;
        if let Some(console) = retained::Console::read(target, self.selected, self.destination)? {
            let swap =
                console::Swap::prepare(target, console.archive, self.destination, self.scratch)?
                    .ok_or_else(|| io::Error::other("the installed Console is missing"))?;
            if console
                .deployed_inode
                .is_some_and(|inode| inode != swap.installed_inode())
            {
                return Err(io::Error::other(
                    "the installed Console is not the tree this update deployed",
                ));
            }
            self.console = Some(swap);
        }
        Ok(())
    }

    fn preserve(&mut self, target: &Target, folder: &str) -> io::Result<()> {
        let release = self.release()?;
        if journal::schema()? != release.journal || journal::admission_mark()? != self.mark {
            return Err(io::Error::other(
                "journal or admission state changed before rollback",
            ));
        }
        if let Some(version) = &release.current_version {
            target.write_new(&format!("{folder}/{VERSION_BEFORE}"), version, 0o400)?;
        }
        let record = output::json(&json!({
            "schema": "rustiron-release-rollback/1",
            "restored_from": format!("/{}", self.selected),
            "previous_version_sha256": release.current_version.as_deref().map(update::hash_bytes),
            "restored_version_sha256": release.previous_version.as_deref().map(update::hash_bytes),
            "journal_schema_version": release.journal,
        }))?;
        target.write_new(&format!("{folder}/release-rollback.json"), &record, 0o400)
    }

    fn finish(&mut self, target: &Target, folder: &str, active: &[&str]) -> io::Result<()> {
        update::restart_units(active)?;
        if let Some(console) = &self.console {
            console.apply(target, folder)?;
        }
        let release = self.release()?;
        if let Some(previous) = &release.previous_version {
            update::replace_bytes(target, VERSION_RECORD, previous, 0o600)?;
        } else if release.current_version.is_some() {
            update::unlink(target, VERSION_RECORD)?;
        }
        Ok(())
    }
}

impl Effects<'_> {
    fn release(&self) -> io::Result<&retained::Release> {
        self.release
            .as_ref()
            .ok_or_else(|| io::Error::other("rollback is missing checked release records"))
    }
}
