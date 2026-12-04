//! Local acceptance in an isolated read-only host view.

mod guard;

use std::{
    fs::{self, OpenOptions, Permissions},
    io::{self, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, ExitCode},
    time::Duration,
};

use clap::{Args, ValueEnum};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use super::{
    contains, execute, expect_exit, expect_output,
    local_cli::{FIXTURE_FILES, inaccessible_doctor, ordinary_uid, prepare_checkout},
    require,
};
use crate::workspace;

const SANDBOX_INPUT: &str = "/tmp/rustiron-acceptance";
const HOST_BINARY: &str = "/tmp/rustiron-acceptance/target/debug/rustiron-host";
const TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Args)]
pub(crate) struct CheckReadonlyAcceptance {
    /// Source checkout containing the local CLI, coordinator, and request fixture.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Use existing debug binaries instead of building the CLI and coordinator.
    #[arg(long)]
    no_build: bool,
    #[arg(long, value_enum, hide = true)]
    phase: Option<Phase>,
}

#[derive(Clone, Copy, ValueEnum)]
enum Phase {
    Guard,
    InaccessibleDoctor,
}

impl CheckReadonlyAcceptance {
    pub(crate) fn run(&self) -> ExitCode {
        match self.check() {
            Ok(receipt) => {
                println!("{receipt:#}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("read-only acceptance check: {error}");
                ExitCode::FAILURE
            }
        }
    }

    fn check(&self) -> io::Result<Value> {
        let uid = ordinary_uid()?;
        match self.phase {
            Some(Phase::Guard) => Ok(serde_json::to_value(guard::probe(uid)?)?),
            Some(Phase::InaccessibleDoctor) => inaccessible_doctor(&self.repo.canonicalize()?),
            None => {
                let repo = prepare_checkout(&self.repo, self.no_build)?;
                // The sentinel must stay on the host root's read-only view. The
                // sandbox masks /tmp, /run and /home with writable private mounts.
                workspace::run(Path::new("/var/tmp"), |directory| {
                    verify(&repo, directory, uid)
                })
            }
        }
    }
}

fn verify(repo: &Path, directory: &Path, uid: u32) -> io::Result<Value> {
    let host = std::env::current_exe()?.canonicalize()?;
    let outer = guard::namespaces()?;
    let sentinel = directory.join(guard::SENTINEL);
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&sentinel)?
        .write_all(guard::UNCHANGED)?;
    let sandbox = |release| sandbox(&host, repo, directory, release);
    let probe: guard::Observation = json_output(
        sandbox(None)?.args([
            "--",
            HOST_BINARY,
            "check-readonly-acceptance",
            "--phase",
            "guard",
        ]),
        TIMEOUT,
        "protected guard",
    )?;
    require(
        fs::read(&sentinel)? == guard::UNCHANGED && probe.is_isolated_from(&outer, uid),
        || {
            "guard did not prove protected state, dropped capabilities, and private namespaces"
                .into()
        },
    )?;

    let mutation = execute(
        Command::new(&host)
            .args(["check-readonly-acceptance", "--phase", "guard"])
            .current_dir(directory),
        Duration::from_secs(10),
    )?;
    expect_exit(&mutation, 1, "guard without read-only isolation")?;
    require(
        fs::read(&sentinel)? == guard::WRITTEN
            && contains(&mutation.stderr, guard::WRITABLE_ERROR.as_bytes()),
        || "guard mutation did not detect the writable sentinel".into(),
    )?;

    let smoke: Value = json_output(
        sandbox(None)?.args([
            "--",
            HOST_BINARY,
            "check-local-cli",
            "--repo",
            SANDBOX_INPUT,
            "--no-build",
        ]),
        Duration::from_secs(30),
        "sandboxed local CLI smoke",
    )?;
    require(smoke["status"] == "passed", || {
        "contained smoke receipt does not report a pass".into()
    })?;

    let release = directory.join("unreadable-os-release");
    fs::write(
        &release,
        "NAME=\"UNREADABLE_FIXTURE\"\nVERSION_ID=\"fixture\"\n",
    )?;
    fs::set_permissions(&release, Permissions::from_mode(0o000))?;
    let denied: Value = json_output(
        sandbox(Some(&release))?.args([
            "--",
            HOST_BINARY,
            "check-readonly-acceptance",
            "--repo",
            SANDBOX_INPUT,
            "--phase",
            "inaccessible-doctor",
        ]),
        TIMEOUT,
        "permission-denied doctor",
    )?;
    Ok(json!({
        "task": "S01/W005",
        "status": "passed",
        "guard_probe": probe,
        "guard_mutation_detected": 1,
        "smoke": smoke,
        "inaccessible_doctor": denied,
        "limits": "constrained local acceptance, not tenant confinement, arbitrary-host audit or distinct-UID proof",
    }))
}

fn json_output<T: DeserializeOwned>(
    command: &mut Command,
    timeout: Duration,
    case: &str,
) -> io::Result<T> {
    let output = expect_output(execute(command, timeout)?, 0, case)?;
    Ok(serde_json::from_slice(&output)?)
}

fn sandbox(
    host: &Path,
    repo: &Path,
    directory: &Path,
    release: Option<&Path>,
) -> io::Result<Command> {
    let mut command = Command::new("/usr/bin/bwrap");
    command.args([
        "--unshare-user",
        "--unshare-pid",
        "--unshare-net",
        "--unshare-ipc",
        "--unshare-uts",
        "--die-with-parent",
        "--new-session",
        "--ro-bind",
        "/",
        "/",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        "/run",
        "--tmpfs",
        "/home",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--setenv",
        "PATH",
        "/usr/bin:/bin",
    ]);
    command.arg("--ro-bind").arg(host).arg(HOST_BINARY);
    for relative in FIXTURE_FILES {
        let input = repo.join(relative).canonicalize()?;
        command
            .arg("--ro-bind")
            .arg(input)
            .arg(Path::new(SANDBOX_INPUT).join(relative));
    }
    if let Some(release) = release {
        command.arg("--ro-bind").arg(release).arg("/etc/os-release");
    }
    command.arg("--chdir").arg(directory);
    Ok(command)
}
