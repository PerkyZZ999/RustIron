use std::{
    io::{self, Read, Write},
    path::Path,
    process::{Child, ChildStdout, Command, ExitCode, Stdio},
    time::{Duration, Instant},
};

use clap::Args;
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{OFlags, fcntl_setfl},
};
use serde_json::{Value, json};

use super::{Options, contains, execute, expect_output, output_file, read_output, require};
use crate::command::wait;

const READY_TIMEOUT: Duration = Duration::from_secs(5);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Args)]
pub(crate) struct CheckJournal {
    #[command(flatten)]
    options: Options,
}

impl CheckJournal {
    pub(crate) fn run(&self) -> ExitCode {
        self.options.run(
            &["-p", "rustiron-journal", "--example", "journal_fixture"],
            "target/debug/examples/journal_fixture",
            verify,
        )
    }
}

fn verify(binary: &Path, directory: &Path) -> io::Result<Value> {
    let command = |action: &str| {
        let mut child = Command::new(binary);
        child.arg(directory).arg(action);
        child
    };
    let run = |action, code| {
        expect_output(
            execute(&mut command(action), COMMAND_TIMEOUT)?,
            code,
            action,
        )
    };

    run("init", 0)?;
    let stderr = output_file()?;
    let mut holder = Holder(
        command("hold")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(stderr.try_clone()?)
            .spawn()?,
    );
    let stdout = holder
        .0
        .stdout
        .as_mut()
        .ok_or_else(|| io::Error::other("missing writer readiness pipe"))?;
    ready(stdout)?;
    require(
        contains(&run("inspect", 2)?, b"writer lease refused"),
        || "distinct writer was not refused by the lease".into(),
    )?;
    holder
        .0
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("missing writer release pipe"))?
        .write_all(b"x")?;
    let status = wait(&mut holder.0, READY_TIMEOUT)?;
    require(status.success() && read_output(stderr)?.is_empty(), || {
        format!("fixture writer did not release cleanly: {status}")
    })?;

    run("crash", 77)?;
    let observed = run("inspect", 0)?;
    require(
        contains(&observed, b"delete 3 true false")
            && contains(&observed, b"Some(Intent)")
            && !contains(&observed, b"Succeeded"),
        || "journal reopened without the expected unresolved durable intent".into(),
    )?;
    require(contains(&run("new", 2)?, b"blocks new work"), || {
        "durable intent did not block new work".into()
    })?;
    require(run("unknown", 0)? == b"NeedsAttention\n", || {
        "unknown observation did not record NeedsAttention".into()
    })?;
    require(contains(&run("new", 2)?, b"blocks new work"), || {
        "unknown observation did not preserve the refusal".into()
    })?;
    require(run("complete", 0)? == b"Succeeded\n", || {
        "matching observation did not mark the fixture operation Succeeded".into()
    })?;
    require(contains(&run("new", 0)?, b"New("), || {
        "successful observation did not release the fixture slot".into()
    })?;

    Ok(json!({
        "task": "S02/W012",
        "status": "passed",
        "cases": [
            "distinct_process_writer_denied",
            "abrupt_exit_after_durable_intent_preserves_unknown_reality",
            "restart_does_not_infer_success_or_retry",
            "uncertain_observation_blocks_new_work",
            "matching_target_report_releases_fixture_slot",
        ],
        "limits": "reported metadata only; no host effect, real signature admission, VM power-loss or fsync fault proof",
    }))
}

struct Holder(Child);

impl Drop for Holder {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn ready(pipe: &mut ChildStdout) -> io::Result<()> {
    let mut signal = [0; b"ready\n".len()];
    let mut remaining = signal.as_mut_slice();
    let deadline = Instant::now() + READY_TIMEOUT;
    fcntl_setfl(&*pipe, OFlags::NONBLOCK)?;
    while !remaining.is_empty() {
        let Some(left) = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
        else {
            break;
        };
        match pipe.read(remaining) {
            Ok(0) => break,
            Ok(read) => remaining = &mut remaining[read..],
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                let timeout = Timespec::try_from(left).map_err(io::Error::other)?;
                let mut fds = [PollFd::new(&*pipe, PollFlags::IN)];
                match poll(&mut fds, Some(&timeout)) {
                    Ok(0) => break,
                    Ok(_) | Err(rustix::io::Errno::INTR) => (),
                    Err(error) => return Err(error.into()),
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
            Err(error) => return Err(error),
        }
    }
    require(remaining.is_empty() && signal == *b"ready\n", || {
        "fixture writer did not send its readiness signal".into()
    })
}
