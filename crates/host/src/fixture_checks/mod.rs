//! Developer checks that run the public fixture binaries in a private workspace.

mod canonical;
mod journal;
mod local_cli;
mod readonly;
mod review;

use std::{
    fs::{self, File},
    io::{self, Seek},
    path::{Path, PathBuf},
    process::{Command, ExitCode, Output, Stdio},
    time::Duration,
};

use clap::Args;
use rustix::fs::{MemfdFlags, memfd_create};
use serde_json::Value;

use crate::{
    command::{read_bounded, wait},
    workspace,
};

pub(crate) use canonical::CheckCanonicalVectors;
pub(crate) use journal::CheckJournal;
pub(crate) use local_cli::CheckLocalCli;
pub(crate) use readonly::CheckReadonlyAcceptance;
pub(crate) use review::CheckReview;

const OUTPUT_LIMIT: usize = 1024 * 1024;

#[derive(Args)]
struct Options {
    /// Source checkout containing the fixture and its Cargo workspace.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Use an existing binary instead of running Cargo first.
    #[arg(long)]
    no_build: bool,
    /// Override the path to the fixture binary.
    #[arg(long)]
    binary: Option<PathBuf>,
}

impl Options {
    fn run(
        &self,
        build_args: &[&str],
        default_binary: &str,
        check: impl FnOnce(&Path, &Path) -> io::Result<Value>,
    ) -> ExitCode {
        match self.check(build_args, default_binary, check) {
            Ok(receipt) => {
                println!("{receipt:#}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("fixture check: {error}");
                ExitCode::FAILURE
            }
        }
    }

    fn check(
        &self,
        build_args: &[&str],
        default_binary: &str,
        check: impl FnOnce(&Path, &Path) -> io::Result<Value>,
    ) -> io::Result<Value> {
        if !self.no_build {
            let status = Command::new("cargo")
                .args(["build", "--locked"])
                .args(build_args)
                .current_dir(&self.repo)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .status()?;
            require(status.success(), || {
                format!("fixture build returned {status}")
            })?;
        }
        let binary = match &self.binary {
            Some(path) => path.clone(),
            None => self.repo.join(default_binary),
        };
        let binary = fs::canonicalize(&binary).map_err(|error| {
            io::Error::new(error.kind(), format!("{}: {error}", binary.display()))
        })?;
        workspace::run(&std::env::temp_dir(), |directory| check(&binary, directory))
    }
}

fn output_file() -> io::Result<File> {
    Ok(memfd_create("rustiron-fixture-output", MemfdFlags::CLOEXEC)?.into())
}

fn read_output(mut file: File) -> io::Result<Vec<u8>> {
    file.rewind()?;
    read_bounded(file, OUTPUT_LIMIT)
}

fn execute(command: &mut Command, timeout: Duration) -> io::Result<Output> {
    capture(command.stdin(Stdio::null()), timeout)
}

fn capture(command: &mut Command, timeout: Duration) -> io::Result<Output> {
    let stdout = output_file()?;
    let stderr = output_file()?;
    let mut child = command
        .stdout(stdout.try_clone()?)
        .stderr(stderr.try_clone()?)
        .spawn()?;
    let status = wait(&mut child, timeout)?;
    Ok(Output {
        status,
        stdout: read_output(stdout)?,
        stderr: read_output(stderr)?,
    })
}

fn expect_exit(output: &Output, code: i32, case: &str) -> io::Result<()> {
    require(output.status.code() == Some(code), || {
        format!("{case}: expected exit {code}, received {}", output.status)
    })
}

fn expect_output(output: Output, code: i32, case: &str) -> io::Result<Vec<u8>> {
    expect_exit(&output, code, case)?;
    require(output.stderr.is_empty(), || {
        format!("{case}: unexpected standard error")
    })?;
    Ok(output.stdout)
}

fn require(condition: bool, message: impl FnOnce() -> String) -> io::Result<()> {
    if condition {
        Ok(())
    } else {
        Err(io::Error::other(message()))
    }
}

fn contains(bytes: &[u8], pattern: &[u8]) -> bool {
    bytes.windows(pattern.len()).any(|window| window == pattern)
}
