//! Bounded HTTPS reads for release metadata and public advisory queries.

use std::{
    fs::File,
    io::{self, Read, Seek, Write},
    process::Stdio,
    time::Duration,
};

use rustix::fs::{MemfdFlags, memfd_create};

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
    let mut command = fixed_command("/usr/bin/curl");
    command.args([
        "--disable",
        "--silent",
        "--fail",
        "--globoff",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--max-time",
        &timeout.as_secs().to_string(),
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
    let mut child = command.stdout(Stdio::piped()).spawn()?;
    let output = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing HTTP output pipe"))?;
    let copied = io::copy(&mut output.take(limit as u64 + 1), &mut destination);
    let error = match copied {
        Ok(count) if count <= limit as u64 => None,
        Ok(_) => Some(too_large(limit)),
        Err(error) => Some(error),
    };
    if let Some(error) = error {
        let _ = child.kill();
        child.wait()?;
        return Err(error);
    }
    let status = wait(&mut child, timeout)?;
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
