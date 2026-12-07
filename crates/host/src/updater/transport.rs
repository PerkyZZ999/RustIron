//! Bounded HTTPS reads for release metadata and public advisory queries.

use std::{
    fs::File,
    io::{self, Read, Seek, Write},
    process::Stdio,
    time::{Duration, Instant},
};

use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{MemfdFlags, OFlags, fcntl_setfl, memfd_create},
};

use crate::command::{fixed_command, wait};

const TIMEOUT: Duration = Duration::from_secs(60);

pub(super) fn fetch(url: &str, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    download(url, limit, &mut bytes)?;
    Ok(bytes)
}

pub(super) fn download(url: &str, limit: usize, destination: impl Write) -> io::Result<()> {
    send(url, limit, TIMEOUT, "rustiron-updater/1", None, destination)
}

/// A public WordPress.org answer for the update watch.
pub(crate) fn wordpress(url: &str, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    send(
        url,
        limit,
        TIMEOUT,
        "rustiron-update-watch/1",
        None,
        &mut bytes,
    )?;
    Ok(bytes)
}

pub(crate) fn advisory(
    url: &str,
    limit: usize,
    timeout: Duration,
    payload: Option<&[u8]>,
) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    send(
        url,
        limit,
        timeout,
        "rustiron-advisory-watch/1",
        payload,
        &mut bytes,
    )?;
    Ok(bytes)
}

fn send(
    url: &str,
    limit: usize,
    timeout: Duration,
    agent: &str,
    payload: Option<&[u8]>,
    mut destination: impl Write,
) -> io::Result<()> {
    if !url.starts_with("https://") {
        return Err(io::Error::other("release URL must use https://"));
    }
    let max_secs = timeout.as_secs().max(1);
    let connect_secs = max_secs.min(15);
    let mut command = fixed_command("/usr/bin/curl");
    command.args([
        "--disable",
        "--silent",
        "--fail",
        "--globoff",
        "--tlsv1.2",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--connect-timeout",
        &connect_secs.to_string(),
        "--max-time",
        &max_secs.to_string(),
        "--max-filesize",
        &limit.to_string(),
        "--user-agent",
        agent,
        "--url",
        url,
    ]);
    if let Some(bytes) = payload {
        let mut body = File::from(memfd_create(
            "rustiron-advisory-query",
            MemfdFlags::CLOEXEC,
        )?);
        body.write_all(bytes)?;
        body.rewind()?;
        command
            .args([
                "--location",
                "--max-redirs",
                "0",
                "--header",
                "Content-Type: application/json",
                "--data-binary",
                "@-",
            ])
            .stdin(body);
    } else {
        command.args(["--location", "--max-redirs", "10"]);
    }
    let deadline = Instant::now() + timeout;
    let mut child = command.stdout(Stdio::piped()).spawn()?;
    let copied = (|| -> io::Result<()> {
        let mut output = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("missing HTTP output pipe"))?;
        fcntl_setfl(&output, OFlags::NONBLOCK)?;
        let mut buffer = [0_u8; 16 * 1024];
        let mut total = 0_usize;
        loop {
            let Some(remaining) = deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
            else {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "HTTPS download timed out",
                ));
            };
            match output.read(&mut buffer) {
                Ok(0) => return Ok(()),
                Ok(n) => {
                    total = total.saturating_add(n);
                    if total > limit {
                        return Err(too_large(limit));
                    }
                    destination.write_all(&buffer[..n])?;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    let wait_for = Timespec::try_from(remaining).map_err(io::Error::other)?;
                    let mut fds = [PollFd::new(&output, PollFlags::IN)];
                    match poll(&mut fds, Some(&wait_for)) {
                        Ok(0) => {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "HTTPS download timed out",
                            ));
                        }
                        Ok(_) | Err(rustix::io::Errno::INTR) => continue,
                        Err(error) => return Err(error.into()),
                    }
                }
                Err(error) => return Err(error),
            }
        }
    })();
    if let Err(error) = copied {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    let status = wait(
        &mut child,
        deadline.saturating_duration_since(Instant::now()),
    )?;
    if status.code() == Some(63) {
        return Err(too_large(limit));
    }
    if !status.success() {
        return Err(io::Error::other(format!(
            "HTTPS download failed ({status})"
        )));
    }
    Ok(())
}

fn too_large(limit: usize) -> io::Error {
    io::Error::new(
        io::ErrorKind::FileTooLarge,
        format!("HTTPS response exceeds {limit} bytes"),
    )
}
