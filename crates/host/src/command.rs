//! Bounded execution of the fixed host inspection programs.

use std::{
    fs::File,
    io::{self, Read, Seek, Write},
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

use rustix::fs::{MemfdFlags, memfd_create};

pub const HOST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CAPTURE_STDOUT: usize = 16 * 1024 * 1024;

pub fn shell_quote(value: &str) -> String {
    if !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"@%_+=:,./-".contains(&byte))
    {
        return value.to_owned();
    }
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

pub fn fixed_command(executable: &str) -> Command {
    let mut command = Command::new(executable);
    command
        .env_clear()
        .envs([("PATH", "/usr/sbin:/usr/bin"), ("LC_ALL", "C")]);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

pub fn wait(child: &mut Child, timeout: Duration) -> io::Result<ExitStatus> {
    let deadline = Instant::now() + timeout;
    let mut poll_ms = 2_u64;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(poll_ms));
                poll_ms = (poll_ms * 2).min(10);
            }
            Ok(None) => break,
            Err(error) => {
                child.kill().ok();
                child.wait().ok();
                return Err(error);
            }
        }
    }
    match child.kill() {
        Ok(()) => child.wait().map(|_| ())?,
        Err(error) if error.kind() == io::ErrorKind::InvalidInput => child.wait().map(|_| ())?,
        Err(error) => return Err(error),
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "host command timed out",
    ))
}

pub fn output(
    executable: &str,
    args: &[&str],
    timeout: Duration,
) -> io::Result<(ExitStatus, String)> {
    capture_stdout(fixed_command(executable).args(args), timeout)
}

pub fn capture_stdout(
    command: &mut Command,
    timeout: Duration,
) -> io::Result<(ExitStatus, String)> {
    let mut output = File::from(memfd_create("rustiron-host-query", MemfdFlags::CLOEXEC)?);
    let mut child = command.stdout(output.try_clone()?).spawn()?;
    let status = wait(&mut child, timeout)?;
    output.rewind()?;
    let bytes = read_bounded(output, MAX_CAPTURE_STDOUT)?;
    let text = String::from_utf8(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "host output is not UTF-8"))?;
    Ok((status, text))
}

pub fn input_file(parts: &[&[u8]]) -> io::Result<File> {
    let mut file = File::from(memfd_create("rustiron-host-input", MemfdFlags::CLOEXEC)?);
    for part in parts {
        file.write_all(part)?;
    }
    file.rewind()?;
    Ok(file)
}

pub fn query_piped(
    executable: &str,
    args: &[&str],
    timeout: Duration,
    limit: usize,
) -> io::Result<Vec<u8>> {
    let mut child = fixed_command(executable)
        .args(args)
        .stdout(Stdio::piped())
        .spawn()?;
    let deadline = Instant::now() + timeout;
    let result = (|| {
        let pipe = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("host command has no output pipe"))?;
        read_pipe(pipe, deadline, limit)
    })();
    let output = match result {
        Ok(output) => output,
        Err(error) => {
            child.kill().ok();
            child.wait().ok();
            return Err(error);
        }
    };
    let status = wait(
        &mut child,
        deadline.saturating_duration_since(Instant::now()),
    )?;
    if !status.success() {
        return Err(io::Error::other(format!("{executable} returned {status}")));
    }
    Ok(output)
}

fn read_pipe(
    mut pipe: std::process::ChildStdout,
    deadline: Instant,
    limit: usize,
) -> io::Result<Vec<u8>> {
    use rustix::{
        event::{PollFd, PollFlags, Timespec, poll},
        fs::{OFlags, fcntl_setfl},
    };

    fcntl_setfl(&pipe, OFlags::NONBLOCK)?;
    let mut output = Vec::new();
    let mut buffer = [0; 8192];
    while let Some(remaining) = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
    {
        match pipe.read(&mut buffer) {
            Ok(0) => return Ok(output),
            Ok(count) if output.len() + count <= limit => {
                output.extend_from_slice(&buffer[..count])
            }
            Ok(_) => {
                return Err(io::Error::other(format!(
                    "host command output exceeds {limit} bytes"
                )));
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                let timeout = Timespec::try_from(remaining).map_err(io::Error::other)?;
                let mut fds = [PollFd::new(&pipe, PollFlags::IN)];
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
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "host command timed out",
    ))
}

pub fn query(executable: &str, args: &[&str], timeout: Duration) -> io::Result<String> {
    let (status, text) = output(executable, args, timeout)?;
    if !status.success() {
        return Err(io::Error::other(format!("{executable} returned {status}")));
    }
    Ok(text)
}

pub fn regular_file(path: &Path) -> io::Result<(File, rustix::fs::Stat)> {
    use rustix::fs::{self, FileType, Mode, OFlags};

    let descriptor = fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let stat = fs::fstat(&descriptor)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile || stat.st_nlink != 1 {
        return Err(io::Error::other("expected a single-link regular file"));
    }
    Ok((File::from(descriptor), stat))
}

pub fn read_bounded(reader: impl Read, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take((limit as u64).saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::other(format!("input exceeds {limit} bytes")));
    }
    Ok(bytes)
}

pub fn trusted_regular(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let (file, stat) = regular_file(path)?;
    if stat.st_uid != 0 || stat.st_mode & 0o022 != 0 {
        return Err(io::Error::other(
            "file must be owned by root and not group/world-writable",
        ));
    }
    let bytes = read_bounded(file, limit)?;
    if bytes.is_empty() {
        return Err(io::Error::other("file is empty"));
    }
    Ok(bytes)
}
