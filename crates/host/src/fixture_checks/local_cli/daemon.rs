use std::{
    fs::{self, File},
    io,
    os::unix::fs::FileTypeExt,
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use rustix::{
    io::Errno,
    process::{Pid, Signal, kill_process},
};

use super::super::{output_file, read_output, require};
use crate::command::wait;

const START_TIMEOUT: Duration = Duration::from_secs(5);
const STOP_TIMEOUT: Duration = Duration::from_secs(3);

pub(super) fn with_coordinator<T>(
    binary: &Path,
    socket: &Path,
    state: Option<&Path>,
    check: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    let mut daemon = Daemon::start(binary, socket, state)?;
    let result = daemon.ready(socket).and_then(|()| check());
    let stopped = daemon.stop();
    match (result, stopped) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(error), Ok(())) | (Ok(_), Err(error)) => Err(error),
        (Err(error), Err(cleanup)) => Err(io::Error::other(format!(
            "{error}; fixture coordinator cleanup failed: {cleanup}"
        ))),
    }
}

struct Daemon {
    child: Child,
    stderr: File,
}

impl Daemon {
    fn start(binary: &Path, socket: &Path, state: Option<&Path>) -> io::Result<Self> {
        let mut command = Command::new(binary);
        command.arg("--socket").arg(socket);
        if let Some(state) = state {
            command.arg("--state-dir").arg(state);
        }
        let stderr = output_file()?;
        let child = command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(stderr.try_clone()?)
            .spawn()?;
        Ok(Self { child, stderr })
    }

    fn ready(&mut self, socket: &Path) -> io::Result<()> {
        let deadline = Instant::now() + START_TIMEOUT;
        loop {
            if let Some(status) = self.child.try_wait()? {
                return Err(io::Error::other(format!(
                    "coordinator exited during startup: {status}"
                )));
            }
            match fs::symlink_metadata(socket) {
                Ok(metadata) => {
                    return require(metadata.file_type().is_socket(), || {
                        "fixture coordinator readiness path is not a socket".into()
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(error),
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "coordinator startup deadline",
                ));
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn stop(&mut self) -> io::Result<()> {
        if self.child.try_wait()?.is_none() {
            match kill_process(Pid::from_child(&self.child), Signal::TERM) {
                Ok(()) | Err(Errno::SRCH) => (),
                Err(error) => return Err(error.into()),
            }
            wait(&mut self.child, STOP_TIMEOUT)?;
        }
        require(read_output(self.stderr.try_clone()?)?.is_empty(), || {
            "fixture coordinator emitted unexpected diagnostics".into()
        })
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
