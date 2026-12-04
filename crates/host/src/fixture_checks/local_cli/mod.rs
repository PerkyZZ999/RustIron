//! Same-user smoke check of real CLI and coordinator processes.

mod daemon;
mod inventory;
mod socket;

use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs::{self, File},
    io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::{Command, ExitCode, Output, Stdio},
    time::{Duration, Instant},
};

use clap::Args;
use rustiron_host::staged_payload::sha256;
use rustix::process::{geteuid, getuid};
use serde_json::{Value, json};

use super::{contains, execute, expect_exit, expect_output, require};
use crate::workspace;

const CLI_TIMEOUT: Duration = Duration::from_secs(8);
const CLI_BINARY: &str = "target/debug/rustiron";
const CONTROL_BINARY: &str = "target/debug/rustiron-control";
const DOCTOR_REQUEST: &str = "crates/contracts/tests/fixtures/doctor-request.json";
pub(super) const FIXTURE_FILES: [&str; 3] = [CLI_BINARY, CONTROL_BINARY, DOCTOR_REQUEST];

#[derive(Args)]
pub(crate) struct CheckLocalCli {
    /// Source checkout containing the CLI, coordinator and doctor request fixture.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Use prebuilt debug binaries from this checkout.
    #[arg(long)]
    no_build: bool,
}

impl CheckLocalCli {
    pub(crate) fn run(&self) -> ExitCode {
        match self.check() {
            Ok(receipt) => {
                println!("{receipt:#}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("local CLI check: {error}");
                ExitCode::FAILURE
            }
        }
    }

    fn check(&self) -> io::Result<Value> {
        let uid = ordinary_uid()?;
        let repo = prepare_checkout(&self.repo, self.no_build)?;
        let binaries = Binaries::from_repo(&repo);
        let before = sampled_files();
        let started = Instant::now();
        let mut cases = Vec::new();
        let (report, human) = workspace::run(Path::new("/tmp"), |directory| {
            let observed = doctor_cases(&repo, &binaries, directory, &mut cases)?;
            inventory::check(&binaries, directory, &mut cases)?;
            Ok(observed)
        })?;
        require(before == sampled_files(), || {
            "sampled host configuration changed during read-only smoke".into()
        })?;
        Ok(json!({
            "task": "S01 local inspection and inventory",
            "status": "passed",
            "uid": uid,
            "duration_seconds": (started.elapsed().as_secs_f64() * 1000.0).round() / 1000.0,
            "cases": cases,
            "doctor_json": report,
            "doctor_human": human,
            "sampled_config_sha256": before,
            "distinct_uid_scenario": "not_run; ordinary-user environment, no identity changes",
            "limits": "same-UID development socket; sampled files only, not full host/VM/security acceptance",
        }))
    }
}

pub(super) fn ordinary_uid() -> io::Result<u32> {
    let uid = geteuid();
    require(uid == getuid() && !uid.is_root(), || {
        "run as the ordinary development user".into()
    })?;
    Ok(uid.as_raw())
}

pub(super) fn prepare_checkout(repo: &Path, no_build: bool) -> io::Result<PathBuf> {
    let repo = repo.canonicalize()?;
    if !no_build {
        build_binaries(&repo)?;
    }
    Ok(repo)
}

fn build_binaries(repo: &Path) -> io::Result<()> {
    let status = Command::new("cargo")
        .args([
            "build",
            "--locked",
            "-p",
            "rustiron-cli",
            "--bin",
            "rustiron",
            "-p",
            "rustiron-control",
            "--bin",
            "rustiron-control",
        ])
        .current_dir(repo)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status()?;
    require(status.success(), || {
        format!("local CLI build returned {status}")
    })
}

struct Binaries {
    cli: PathBuf,
    control: PathBuf,
}

impl Binaries {
    fn from_repo(repo: &Path) -> Self {
        Self {
            cli: repo.join(CLI_BINARY),
            control: repo.join(CONTROL_BINARY),
        }
    }

    fn cli(&self, socket: &Path, args: &[&str]) -> io::Result<Output> {
        execute(
            Command::new(&self.cli)
                .arg("--socket")
                .arg(socket)
                .args(args),
            CLI_TIMEOUT,
        )
    }

    fn control(&self, args: &[&OsStr]) -> io::Result<Output> {
        execute(Command::new(&self.control).args(args), CLI_TIMEOUT)
    }
}

fn sampled_files() -> BTreeMap<&'static str, String> {
    ["/etc/os-release", "/etc/passwd", "/etc/group", "/etc/fstab"]
        .into_iter()
        .map(|path| {
            (
                path,
                File::open(path)
                    .and_then(sha256)
                    .unwrap_or_else(|_| "unavailable".into()),
            )
        })
        .collect()
}

fn doctor_cases(
    repo: &Path,
    binaries: &Binaries,
    directory: &Path,
    cases: &mut Vec<&'static str>,
) -> io::Result<(Value, String)> {
    let path = directory.join("control.sock");
    let observed = daemon::with_coordinator(&binaries.control, &path, None, || {
        require(
            fs::symlink_metadata(&path)?.mode() & 0o7777 == 0o600,
            || "coordinator socket mode differs from 0600".into(),
        )?;
        let observed = doctor_output(binaries, &path)?;
        cases.push("real_daemon_and_cli_json_human_doctor");
        let unavailable = binaries.cli(&path, &["site", "list", "--output", "json"])?;
        expect_error(
            &unavailable,
            7,
            "DEPENDENCY_UNAVAILABLE",
            "inventory without state",
        )?;
        cases.push("inventory_unavailable_without_false_empty_success");
        let request = fs::read(repo.join(DOCTOR_REQUEST))?;
        socket::check_frames(&path, request.trim_ascii())?;
        cases.push("daemon_rejects_oversize_truncated_duplicate_trailing_requests");
        socket::check_workers(binaries, &path, cases)?;
        Ok(observed)
    })?;

    let stale = fs::symlink_metadata(&path)?;
    let repeat = execute(
        Command::new(&binaries.control).arg("--socket").arg(&path),
        Duration::from_secs(3),
    )?;
    expect_exit(&repeat, 7, "stale socket")?;
    let retained = fs::symlink_metadata(&path)?;
    require(
        (stale.dev(), stale.ino()) == (retained.dev(), retained.ino()),
        || "coordinator replaced the stale socket inode".into(),
    )?;
    cases.push("stale_socket_refused_without_unlink_or_replacement");
    Ok(observed)
}

fn doctor_output(binaries: &Binaries, path: &Path) -> io::Result<(Value, String)> {
    let report = doctor_json(binaries, path)?;
    let unknown = json!({"state": "unknown", "reason": "not_checked"});
    require(
        report["kernel_release"]["state"] == "observed"
            && report["hosting_profile"] == unknown
            && report["site_confinement"] == unknown,
        || "doctor JSON misstates kernel observation, hosting profile, or site confinement".into(),
    )?;
    let human = expect_output(
        binaries.cli(path, &["doctor", "--output", "human"])?,
        0,
        "human doctor",
    )?;
    require(
        contains(&human, b"Site confinement: unknown (NotChecked)"),
        || "human doctor did not state that site confinement is unknown".into(),
    )?;
    Ok((report, String::from_utf8(human).map_err(io::Error::other)?))
}

fn doctor_json(binaries: &Binaries, path: &Path) -> io::Result<Value> {
    let output = expect_output(
        binaries.cli(path, &["doctor", "--output", "json"])?,
        0,
        "doctor JSON",
    )?;
    let mut response: Value = serde_json::from_slice(&output)?;
    response
        .get_mut("data")
        .and_then(|data| data.get_mut("value"))
        .map(Value::take)
        .ok_or_else(|| io::Error::other("doctor response lacks an observation"))
}

pub(super) fn inaccessible_doctor(repo: &Path) -> io::Result<Value> {
    let binaries = Binaries::from_repo(repo);
    workspace::run(Path::new("/tmp"), |directory| {
        let socket = directory.join("control.sock");
        daemon::with_coordinator(&binaries.control, &socket, None, || {
            let report = doctor_json(&binaries, &socket)?;
            let denied = json!({"state": "unknown", "reason": "permission_denied"});
            require(
                report["os_name"] == denied
                    && report["os_version"] == denied
                    && report["kernel_release"]["state"] == "observed",
                || {
                    "doctor did not distinguish permission-denied OS metadata from the observed kernel".into()
                },
            )?;
            Ok(report)
        })
    })
}

fn expect_error(output: &Output, code: i32, error: &str, case: &str) -> io::Result<()> {
    expect_exit(output, code, case)?;
    let body: Value = serde_json::from_slice(&output.stdout)?;
    require(body["error"]["code"] == error, || {
        format!("{case}: expected error {error}")
    })
}
