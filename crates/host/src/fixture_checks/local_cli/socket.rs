use std::{
    io::{self, Read, Write},
    net::Shutdown,
    os::unix::net::UnixStream,
    path::Path,
    thread,
    time::Duration,
};

use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
use serde_json::Value;

use super::super::require;
use super::Binaries;

// Pin the independent smoke client's wire and concurrency expectations.
const REQUEST_LIMIT: u32 = 262_144;
const RESPONSE_LIMIT: u32 = 1_048_576;
const HANDLERS: usize = 8;

pub(super) fn check_frames(path: &Path, request: &[u8]) -> io::Result<()> {
    let input = std::str::from_utf8(request).map_err(io::Error::other)?;
    let duplicate = input.replace(r#""params":{}"#, r#""params":{},"params":{}"#);
    require(duplicate != input, || {
        "doctor fixture has no params member to duplicate".into()
    })?;
    let mut trailing = frame(request)?;
    trailing.push(b'x');
    let cases = [
        (
            (REQUEST_LIMIT + 1).to_be_bytes().to_vec(),
            "REQUEST_TOO_LARGE",
            "oversize frame",
        ),
        (vec![0, 0], "INVALID_REQUEST", "truncated header"),
        (
            frame(duplicate.as_bytes())?,
            "INVALID_REQUEST",
            "duplicate member",
        ),
        (trailing, "INVALID_REQUEST", "trailing bytes"),
    ];
    for (input, expected, case) in cases {
        let response = request_raw(path, &input)?;
        require(response["error"]["code"] == expected, || {
            format!("{case}: expected {expected}")
        })?;
    }
    Ok(())
}

pub(super) fn check_workers(
    binaries: &Binaries,
    path: &Path,
    cases: &mut Vec<&'static str>,
) -> io::Result<()> {
    let mut stalled = Vec::with_capacity(HANDLERS);
    let timeout = Duration::from_secs(2);
    for _ in 0..HANDLERS {
        let mut stream = connect(path, timeout)?;
        stream.write_all(b"\0")?;
        stalled.push(stream);
    }
    let mut excess = connect(path, timeout)?;
    require(excess.read(&mut [0])? == 0, || {
        "coordinator kept the ninth connection open at the eight-handler limit".into()
    })?;
    cases.push("ninth_connection_closed_at_eight_active_handlers");
    drop(stalled);
    for _ in 0..5 {
        if binaries
            .cli(path, &["doctor", "--output", "json"])?
            .status
            .success()
        {
            cases.push("daemon_recovers_after_stalled_clients_disconnect");
            return Ok(());
        }
        thread::sleep(Duration::from_millis(20));
    }
    Err(io::Error::other(
        "worker permits did not recover after disconnects",
    ))
}

fn frame(body: &[u8]) -> io::Result<Vec<u8>> {
    let length = u32::try_from(body.len()).map_err(io::Error::other)?;
    let mut frame = length.to_be_bytes().to_vec();
    frame.extend_from_slice(body);
    Ok(frame)
}

fn request_raw(path: &Path, input: &[u8]) -> io::Result<Value> {
    let mut stream = connect(path, Duration::from_secs(7))?;
    stream.write_all(input)?;
    stream.shutdown(Shutdown::Write)?;
    let mut header = [0; 4];
    stream.read_exact(&mut header)?;
    let length = u32::from_be_bytes(header);
    require((1..=RESPONSE_LIMIT).contains(&length), || {
        "smoke response length is invalid".into()
    })?;
    let mut bytes = vec![0; length as usize];
    stream.read_exact(&mut bytes)?;
    require(stream.read(&mut [0])? == 0, || {
        "smoke response has trailing data".into()
    })?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn connect(path: &Path, timeout: Duration) -> io::Result<UnixStream> {
    let fd = net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )?;
    net::connect(&fd, &SocketAddrUnix::new(path)?)?;
    let stream = UnixStream::from(fd);
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    Ok(stream)
}
