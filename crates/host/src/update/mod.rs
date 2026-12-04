//! Plan and apply verified product updates and retained rollbacks.

mod files;

pub(crate) use files::{lock, refuse_pending, replace_bytes, unlink};
mod host;
mod plan;
mod record;
mod transaction;
mod units;

pub(crate) use record::{hash_bytes, is_digest, metadata, rollback_folder, trusted_file};

use std::{
    io::{self, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::Args;

use crate::{
    offline::OfflineRoot,
    prerequisites,
    release::{ReleaseOptions, ReleaseTrust},
    target::Target,
    usage_error,
};

#[derive(Args)]
pub(crate) struct Update {
    install_root: Option<PathBuf>,
    management_root: Option<PathBuf>,
    host_job_root: Option<PathBuf>,
    job_profile: Option<PathBuf>,
    /// Check restoration of a retained update folder.
    #[arg(long, value_name = "UPDATE_DIR")]
    rollback: Option<PathBuf>,
    /// Apply the verified plan. With no flag, report the plan only.
    #[arg(long)]
    apply: bool,
    /// Leave the stopped units stopped for a journal migration.
    #[arg(long)]
    leave_stopped: bool,
    #[command(flatten)]
    release: ReleaseOptions,
}

/// Additional release operations that share the product transaction's pending marker.
pub(crate) trait ReleaseEffects {
    fn preflight(&mut self, target: &Target) -> io::Result<()>;
    fn preserve(&mut self, target: &Target, folder: &str) -> io::Result<()>;
    fn finish(&mut self, target: &Target, folder: &str, active: &[&str]) -> io::Result<()>;
}

pub(crate) fn restart_units(active: &[&str]) -> io::Result<()> {
    host::start(active)
}

enum Input<'a> {
    Incoming([&'a PathBuf; 4]),
    Rollback(&'a PathBuf),
}

impl Update {
    pub(crate) fn run(&self) -> ExitCode {
        let input = self.input();
        match self.inspect(input, &mut io::stdout(), None) {
            Ok(_) => ExitCode::SUCCESS,
            Err(error) => {
                for problem in error.to_string().lines() {
                    if problem.starts_with("FAILED ") {
                        eprintln!("{problem}");
                    } else {
                        eprintln!("REFUSED {problem}");
                    }
                }
                ExitCode::FAILURE
            }
        }
    }

    fn input(&self) -> Input<'_> {
        let roots = [
            &self.install_root,
            &self.management_root,
            &self.host_job_root,
            &self.job_profile,
        ];
        if let Some(folder) = &self.rollback {
            if roots.iter().any(|root| root.is_some()) || self.release.specified() {
                usage_error("--rollback takes no install root or release-signature options");
            }
            return Input::Rollback(folder);
        }
        match roots.map(Option::as_ref) {
            [Some(install), Some(management), Some(jobs), Some(profile)] => {
                Input::Incoming([install, management, jobs, profile])
            }
            _ => usage_error(
                "the install root, management root, host job root, and job profile are required",
            ),
        }
    }

    fn inspect(
        &self,
        input: Input<'_>,
        output: &mut dyn Write,
        effects: Option<&mut dyn ReleaseEffects>,
    ) -> io::Result<Option<String>> {
        let target = Target::open()?;
        let _lock = if self.apply {
            Some(files::lock(&target)?)
        } else {
            None
        };
        files::refuse_pending(&target)?;
        let current = record::Record::installed(&target)?;
        let (source, changes) = match input {
            Input::Incoming([install, management, jobs, profile]) => {
                let incoming =
                    OfflineRoot::verify(install, management, jobs, profile, &self.release)?;
                prerequisites::verify_update_stack()?;
                let changes = plan::update(&target, &current, &incoming.files)?;
                report_release(&incoming.release, output)?;
                (transaction::Source::Incoming(incoming), changes)
            }
            Input::Rollback(path) => {
                let folder = record::rollback_folder(path)?;
                let plan::Rollback {
                    previous,
                    changes,
                    cleanup,
                } = plan::rollback(&target, &current, &folder)?;
                (
                    transaction::Source::Retained {
                        folder,
                        previous,
                        cleanup,
                    },
                    changes,
                )
            }
        };
        let mode = source.mode();
        let mut effects = effects;
        if let Some(effects) = effects.as_deref_mut() {
            effects.preflight(&target)?;
        }
        let count = changes.report(&current, |name| source.expected(name), output)?;
        if count == 0 && effects.is_none() {
            writeln!(
                output,
                "PASS nothing to change; the installed payload matches"
            )?;
            return Ok(None);
        }
        units::refuse_busy()?;
        let active = units::active()?;
        let stopping = if active.is_empty() {
            "no unit".to_owned()
        } else {
            format!("['{}']", active.join("', '"))
        };
        writeln!(
            output,
            "PASS {mode} checks: {count} file(s); would stop {stopping}"
        )?;
        if self.apply {
            let folder = transaction::execute(
                &target,
                &current,
                &changes,
                &source,
                &active,
                match effects {
                    Some(effects) => transaction::Completion::Release(effects),
                    None => transaction::Completion::Core {
                        leave_stopped: self.leave_stopped,
                    },
                },
            )?;
            writeln!(output, "PASS {mode} applied; kept copies in /{folder}")?;
            Ok(Some(folder))
        } else {
            writeln!(output, "PLAN ONLY: run again with --apply")?;
            Ok(None)
        }
    }
}

pub(crate) fn preview(
    install: &Path,
    management: &Path,
    jobs: &Path,
    profile: &Path,
    release: ReleaseOptions,
    output: &mut dyn Write,
) -> io::Result<()> {
    let update = incoming(install, management, jobs, profile, release, false);
    update.inspect(update.input(), output, None).map(drop)
}

pub(crate) fn apply_release(
    install: &Path,
    management: &Path,
    jobs: &Path,
    profile: &Path,
    release: ReleaseOptions,
    effects: &mut dyn ReleaseEffects,
) -> io::Result<String> {
    let update = incoming(install, management, jobs, profile, release, true);
    update
        .inspect(update.input(), &mut io::stdout(), Some(effects))?
        .ok_or_else(|| {
            io::Error::other("release transaction did not produce a retained update folder")
        })
}

pub(crate) fn rollback_release(
    path: &Path,
    apply: bool,
    output: &mut dyn Write,
    effects: &mut dyn ReleaseEffects,
) -> io::Result<()> {
    let update = Update {
        install_root: None,
        management_root: None,
        host_job_root: None,
        job_profile: None,
        rollback: Some(path.to_owned()),
        apply,
        leave_stopped: false,
        release: ReleaseOptions::default(),
    };
    update
        .inspect(update.input(), output, Some(effects))
        .map(drop)
}

fn incoming(
    install: &Path,
    management: &Path,
    jobs: &Path,
    profile: &Path,
    release: ReleaseOptions,
    apply: bool,
) -> Update {
    Update {
        install_root: Some(install.to_owned()),
        management_root: Some(management.to_owned()),
        host_job_root: Some(jobs.to_owned()),
        job_profile: Some(profile.to_owned()),
        rollback: None,
        apply,
        leave_stopped: false,
        release,
    }
}

fn report_release(release: &ReleaseTrust<'_>, output: &mut dyn Write) -> io::Result<()> {
    match release {
        ReleaseTrust::Signed {
            namespace,
            signer_id,
            ..
        } => {
            writeln!(
                output,
                "PASS release signature verified (namespace={namespace}, signer={signer_id})"
            )
        }
        ReleaseTrust::UnsignedLab { .. } => {
            writeln!(
                output,
                "WARN unsigned lab update explicitly requested (--allow-unsigned-lab)"
            )
        }
    }
}
