//! Build and audit an offline public filesystem snapshot.

mod audit;
mod copy;
mod policy;
mod render;
mod tree;

use std::{
    collections::BTreeSet,
    fs::{self, Metadata, Permissions},
    io::{self, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{ExitCode, Stdio},
};

use clap::{ArgGroup, Args};
use rustix::fs::{self as sys, CWD, Mode, OFlags, RenameFlags};
use serde_json::{Value, json};

use self::{policy::Policy, tree::Tree};
use crate::{
    command::{HOST_TIMEOUT, fixed_command, query_piped, read_bounded, regular_file, wait},
    workspace,
};

const MAX_DEPTH: usize = 128;

#[derive(Args)]
#[command(group(ArgGroup::new("operation").required(true).args(["out", "audit_only"])))]
pub(crate) struct ExportPublic {
    /// Internal source checkout and its private export policy.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Destination outside the source checkout.
    #[arg(long)]
    out: Option<PathBuf>,
    /// Audit a public tree using the source checkout's private policy.
    #[arg(long)]
    audit_only: Option<PathBuf>,
    /// Replace an existing scratch directory after the new export passes audit.
    #[arg(long, requires = "out")]
    clean: bool,
    /// Initialize and stage a new local Git repository.
    #[arg(long, requires = "out")]
    init_git: bool,
}

impl ExportPublic {
    pub(crate) fn run(self) -> ExitCode {
        let result = self.execute().and_then(|value| {
            let mut stdout = io::stdout().lock();
            serde_json::to_writer_pretty(&mut stdout, &value).map_err(io::Error::other)?;
            writeln!(stdout)
        });
        match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("REFUSED {error}");
                ExitCode::FAILURE
            }
        }
    }

    fn execute(&self) -> io::Result<Value> {
        let repo = self.repo.canonicalize()?;
        let source = Tree::open(&repo)?;
        let policy = Policy::load(&source)?;
        if let Some(path) = &self.audit_only {
            return audit::run(path, &policy);
        }
        let output = self
            .out
            .as_ref()
            .ok_or_else(|| io::Error::other("export requires --out"))?;
        let display = output
            .to_str()
            .ok_or_else(|| io::Error::other("output directory must be UTF-8"))?;
        let (parent, target) = destination(&repo, output)?;
        let existing = inspect_target(&target, self.clean)?;
        let tracked = tracked_files(&repo)?;
        workspace::run(&parent, |work| {
            let stage = work.join("snapshot");
            fs::create_dir(&stage)?;
            fs::set_permissions(&stage, Permissions::from_mode(0o755))?;
            let mut report = copy::run(&source, &stage, &policy, &tracked)?;
            report["out_dir"] = json!(display);
            report["audit"] = audit::run(&stage, &policy)?;
            if self.init_git {
                initialize_git(&stage)?;
                report["git_initialized"] = json!(true);
            }
            publish(&stage, &target, existing.as_ref())?;
            Ok(report)
        })
    }
}

fn destination(repo: &Path, output: &Path) -> io::Result<(PathBuf, PathBuf)> {
    if output
        .components()
        .any(|part| part == std::path::Component::ParentDir)
    {
        return Err(io::Error::other(
            "export output path must not contain parent traversal",
        ));
    }
    let output = std::path::absolute(output)?;
    let filename = output
        .file_name()
        .ok_or_else(|| io::Error::other("output directory has no name"))?;
    let parent = output
        .parent()
        .ok_or_else(|| io::Error::other("output directory has no parent"))?;
    // Check the nearest existing ancestor before creating any output parents.
    let mut existing = parent;
    while !existing.try_exists()? {
        existing = existing
            .parent()
            .ok_or_else(|| io::Error::other("output parent does not exist"))?;
    }
    let resolved = existing
        .canonicalize()?
        .join(output.strip_prefix(existing).map_err(io::Error::other)?);
    if resolved.starts_with(repo) || repo.starts_with(&resolved) {
        return Err(io::Error::other(
            "output directory must be separate from the source repository",
        ));
    }
    fs::create_dir_all(parent)?;
    let parent = parent.canonicalize()?;
    let target = parent.join(filename);
    Ok((parent, target))
}

fn inspect_target(target: &Path, clean: bool) -> io::Result<Option<Metadata>> {
    let existing = match target.symlink_metadata() {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !clean {
        return Err(io::Error::other(
            "output already exists (pass --clean for a scratch directory)",
        ));
    }
    if !existing.is_dir() {
        return Err(io::Error::other(
            "existing export destination must be a real directory",
        ));
    }
    match target.join(".git").symlink_metadata() {
        Ok(metadata) if metadata.is_dir() => {
            let head = regular_file(&target.join(".git/HEAD"))
                .and_then(|(file, _)| read_bounded(file, 4096))
                .and_then(|bytes| String::from_utf8(bytes).map_err(io::Error::other))?;
            if git(target, &["show-ref", "--head", "--quiet"])? != Some(1)
                || git(target, &["config", "--local", "--get-regexp", r"^remote\."])? != Some(1)
                || !head.starts_with("ref: refs/heads/")
            {
                return Err(io::Error::other(
                    "refusing to replace a Git repository with history or remotes",
                ));
            }
        }
        Ok(_) => return Err(io::Error::other("refusing to replace a Git worktree")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }
    Ok(Some(existing))
}

fn publish(stage: &Path, target: &Path, existing: Option<&Metadata>) -> io::Result<()> {
    let flags = if let Some(prior) = existing {
        let current = inspect_target(target, true)?
            .ok_or_else(|| io::Error::other("export destination disappeared during staging"))?;
        if (prior.dev(), prior.ino()) != (current.dev(), current.ino()) {
            return Err(io::Error::other(
                "export destination changed during staging",
            ));
        }
        RenameFlags::EXCHANGE
    } else {
        RenameFlags::NOREPLACE
    };
    sys::renameat_with(CWD, stage, CWD, target, flags)?;
    let parent = target
        .parent()
        .ok_or_else(|| io::Error::other("export destination lacks a parent"))?;
    let directory = sys::open(
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    sys::fsync(directory)?;
    Ok(())
}

/// The paths that Git tracks in the source checkout, from its index.
fn tracked_files(repo: &Path) -> io::Result<BTreeSet<String>> {
    let repo = repo
        .to_str()
        .ok_or_else(|| io::Error::other("source checkout path must be UTF-8"))?;
    let listing = query_piped(
        "/usr/bin/git",
        &[
            "-C",
            repo,
            "-c",
            "core.hooksPath=/dev/null",
            "ls-files",
            "-z",
        ],
        HOST_TIMEOUT,
        64 * 1024 * 1024,
    )
    .map_err(|error| io::Error::other(format!("list tracked files: {error}")))?;
    listing
        .split(|byte| *byte == 0)
        .filter(|path| !path.is_empty())
        .map(|path| {
            String::from_utf8(path.to_vec())
                .map_err(|_| io::Error::other("tracked path is not UTF-8"))
        })
        .collect()
}

fn initialize_git(destination: &Path) -> io::Result<()> {
    for args in [
        &["init", "-b", "main", "--template="][..],
        &["add", "--", "."],
        &["diff", "--cached", "--check"],
    ] {
        if git(destination, args)? != Some(0) {
            return Err(io::Error::other(format!("local git {} failed", args[0])));
        }
    }
    Ok(())
}

fn git(destination: &Path, args: &[&str]) -> io::Result<Option<i32>> {
    let mut child = fixed_command("/usr/bin/git")
        .args(["-c", "core.hooksPath=/dev/null"])
        .args(args)
        .env("GIT_ALLOW_PROTOCOL", "")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .current_dir(destination)
        .stderr(Stdio::inherit())
        .spawn()?;
    Ok(wait(&mut child, HOST_TIMEOUT)?.code())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracked_files_come_from_the_git_index() {
        let repo = std::env::temp_dir().join(workspace::unique_name("tracked-").unwrap());
        fs::create_dir(&repo).unwrap();
        fs::write(repo.join("kept.rs"), "").unwrap();
        fs::write(repo.join("stray.profraw"), "").unwrap();
        for args in [&["init", "-q"][..], &["add", "kept.rs"]] {
            assert_eq!(git(&repo, args).unwrap(), Some(0));
        }
        assert_eq!(
            tracked_files(&repo).unwrap(),
            BTreeSet::from(["kept.rs".to_owned()])
        );
        fs::remove_dir_all(repo).unwrap();
    }
}
