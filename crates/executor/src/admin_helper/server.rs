//! W848 (item 79): the helper socket server, request routing, and the executor-side client.

use super::*;

/// Connections whose request line is still being read, at most (W186).
/// Well under the unit's `TasksMax`, which the steps' own processes share.
pub const MAX_PENDING_READS: usize = 8;
/// Whole-request read deadline: the executor writes its line at once.
pub const READ_DEADLINE: Duration = Duration::from_secs(5);
/// How long a reply write may block on a peer that does not read.
pub(super) const REPLY_TIMEOUT: Duration = Duration::from_secs(5);

/// Reads one request line (bounded) within [`READ_DEADLINE`] in total, so a
/// slow writer cannot extend it byte by byte.
pub(super) fn read_request(stream: &mut UnixStream) -> Result<Vec<u8>, ExecutorError> {
    let deadline = std::time::Instant::now() + READ_DEADLINE;
    let mut bytes = Vec::new();
    let mut chunk = [0_u8; MAX_ADMIN_REQUEST_BYTES + 1];
    loop {
        let left = deadline
            .checked_duration_since(std::time::Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or(ExecutorError::InvalidRequest)?;
        stream
            .set_read_timeout(Some(left))
            .map_err(|_| ExecutorError::Unavailable)?;
        let room = MAX_ADMIN_REQUEST_BYTES + 1 - bytes.len();
        match stream.read(&mut chunk[..room]) {
            Ok(0) => return Ok(bytes),
            Ok(read) => {
                bytes.extend_from_slice(&chunk[..read]);
                if bytes.len() > MAX_ADMIN_REQUEST_BYTES {
                    return Ok(bytes);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(ExecutorError::InvalidRequest),
        }
    }
}

/// Serves `listener` forever: request lines are read on up to `max_reads`
/// threads at once (over that, a connection is refused with
/// `EXECUTOR_DEPENDENCY_UNAVAILABLE` at once), and every decision and effect
/// runs in order on the one thread that owns `helper`. Peer, authorization
/// and journal rules are those of [`Helper::handle`].
pub fn serve_helper(
    helper: &mut Helper,
    listener: &std::os::unix::net::UnixListener,
    max_reads: usize,
) -> Result<(), ExecutorError> {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    };
    let reading = Arc::new(AtomicUsize::new(0));
    let (queue, requests) =
        mpsc::sync_channel::<(UnixStream, Result<Vec<u8>, ExecutorError>)>(max_reads.max(1));
    std::thread::scope(|scope| {
        scope.spawn(move || {
            for (stream, bytes) in requests {
                helper.answer(stream, bytes);
            }
        });
        let result = loop {
            let Ok((mut stream, _)) = listener.accept() else {
                break Err(ExecutorError::Unavailable);
            };
            let taken = reading
                .fetch_add(1, Ordering::AcqRel)
                .checked_add(1)
                .is_some_and(|now| now <= max_reads);
            if !taken {
                reading.fetch_sub(1, Ordering::AcqRel);
            }
            if !taken {
                let _ = stream.set_write_timeout(Some(Duration::from_millis(100)));
                let _ = stream.write_all(b"EXECUTOR_DEPENDENCY_UNAVAILABLE\n");
                continue;
            }
            let (slot, queue) = (Arc::clone(&reading), queue.clone());
            let spawned = std::thread::Builder::new().spawn(move || {
                let bytes = read_request(&mut stream);
                slot.fetch_sub(1, Ordering::AcqRel);
                let _ = queue.send((stream, bytes));
            });
            if spawned.is_err() {
                reading.fetch_sub(1, Ordering::AcqRel);
            }
        };
        drop(queue);
        result
    })
}

/// Serves one connection with an unconfined helper (no peer domain check).
pub fn handle(anchor: &TrustAnchor, stream: UnixStream) {
    Helper::new(anchor.clone(), None).handle(stream);
}

/// Routes one provision step: through the helper when a socket is enrolled,
/// otherwise in this process (the recorded D-016 lab mode).
pub fn route(
    socket: Option<&Path>,
    admin: &AdminRequest,
    direct: impl FnOnce() -> Result<(), ExecutorError>,
) -> Result<(), ExecutorError> {
    match socket {
        Some(socket) => match request(socket, admin)? {
            Reply::Done(None) => Ok(()),
            Reply::Done(Some(_)) => Err(ExecutorError::StepFailed),
            Reply::Refused(error) => Err(error),
        },
        None => direct(),
    }
}

/// W222: waits for the helper socket to exist (a restarting helper removes
/// and recreates it), checking up to `attempts` times `pause` apart, without
/// connecting. Absent throughout is `HelperUnreachable`.
pub fn reach(socket: &Path, attempts: u32, pause: Duration) -> Result<(), ExecutorError> {
    use std::os::unix::fs::FileTypeExt;
    for attempt in 0..attempts {
        if std::fs::symlink_metadata(socket).is_ok_and(|meta| meta.file_type().is_socket()) {
            return Ok(());
        }
        if attempt == 0 {
            eprintln!(
                "admin helper socket {} absent; waiting for a restarting helper",
                socket.display()
            );
        }
        if attempt + 1 < attempts {
            std::thread::sleep(pause);
        }
    }
    eprintln!(
        "admin helper unreachable at {}: it is stopped or did not come back; nothing was sent",
        socket.display()
    );
    Err(ExecutorError::HelperUnreachable)
}

/// A helper reply the executor could read.
#[derive(Debug, Eq, PartialEq)]
pub enum Reply {
    /// The step ran; its payload, if any.
    Done(Option<String>),
    /// The helper answered with a known error code. For a capture or probe
    /// this is a refusal before anything ran (the run's own failures come
    /// back as a payload).
    Refused(ExecutorError),
}

/// Executor client: sends one request and reads one reply. `Err` means the
/// reply was lost or unreadable: the step's outcome is unknown.
pub fn request(socket: &Path, request: &AdminRequest) -> Result<Reply, ExecutorError> {
    let unavailable = |_| ExecutorError::Unavailable;
    // No connection means nothing was sent, so nothing ran: a refusal, not
    // an unknown outcome (W175: a helper that was down left captures
    // uncertain and blocking).
    let Ok(mut stream) = UnixStream::connect(socket) else {
        return Ok(Reply::Refused(ExecutorError::HelperUnreachable));
    };
    let wait = match request.step {
        AdminStep::CaptureRun
        | AdminStep::ProbeRun
        | AdminStep::CertificateIssue
        | AdminStep::CertificateRenew
        | AdminStep::SiteCredentialRotate => RUN_TIMEOUT,
        _ => TIMEOUT,
    };
    stream.set_read_timeout(Some(wait)).map_err(unavailable)?;
    stream.write_all(&request.encode()).map_err(unavailable)?;
    stream
        .shutdown(std::net::Shutdown::Write)
        .map_err(unavailable)?;
    let mut reply = String::new();
    stream
        .take(MAX_ADMIN_REPLY_BYTES as u64 + 1)
        .read_to_string(&mut reply)
        .map_err(unavailable)?;
    parse_reply(&reply)
}

/// `ok\n` is success, `ok <payload>\n` success with a payload, a known
/// error code a refusal; anything else is an unknown outcome (`Err`).
pub fn parse_reply(reply: &str) -> Result<Reply, ExecutorError> {
    match decode_reply(reply).ok_or(ExecutorError::Unavailable)? {
        ReplyLine::Done(payload) => Ok(Reply::Done(payload.map(str::to_owned))),
        ReplyLine::Code(code) => ExecutorError::from_code(code)
            .map(Reply::Refused)
            .ok_or(ExecutorError::Unavailable),
    }
}
