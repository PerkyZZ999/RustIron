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
    struct Slot(Arc<AtomicUsize>);
    impl Drop for Slot {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }

    let reading = Arc::new(AtomicUsize::new(0));
    let (queue, requests) =
        mpsc::sync_channel::<(UnixStream, Result<Vec<u8>, ExecutorError>, Slot)>(max_reads.max(1));
    std::thread::scope(|scope| {
        scope.spawn(move || {
            for (stream, bytes, _slot) in requests {
                helper.answer(stream, bytes);
            }
        });
        let result = loop {
            let mut stream = match listener.accept() {
                Ok((stream, _)) => stream,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::Interrupted
                            | std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                Err(error)
                    if matches!(
                        error.raw_os_error(),
                        Some(code)
                            if code == rustix::io::Errno::MFILE.raw_os_error()
                                || code == rustix::io::Errno::NFILE.raw_os_error()
                    ) =>
                {
                    std::thread::sleep(Duration::from_millis(25));
                    continue;
                }
                Err(_) => break Err(ExecutorError::Unavailable),
            };
            let taken = reading
                .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                    (n < max_reads).then_some(n + 1)
                })
                .is_ok();
            if !taken {
                let _ = stream.set_write_timeout(Some(Duration::from_millis(100)));
                let _ = stream.write_all(b"EXECUTOR_DEPENDENCY_UNAVAILABLE\n");
                continue;
            }
            let slot = Slot(Arc::clone(&reading));
            let queue = queue.clone();
            let spawned = std::thread::Builder::new()
                .name("helper-read".into())
                .spawn(move || {
                    let bytes = read_request(&mut stream);
                    if let Err(mpsc::TrySendError::Full((mut s, _, _))) =
                        queue.try_send((stream, bytes, slot))
                    {
                        let _ = s.set_write_timeout(Some(Duration::from_millis(100)));
                        let _ = s.write_all(b"EXECUTOR_DEPENDENCY_UNAVAILABLE\n");
                    }
                });
            if spawned.is_err() {
                // `slot` was moved into closure (dropped on spawn error); refuse cleanly.
                continue;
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
    stream
        .set_write_timeout(Some(TIMEOUT))
        .map_err(unavailable)?;
    stream.write_all(&request.encode()).map_err(unavailable)?;
    stream
        .shutdown(std::net::Shutdown::Write)
        .map_err(unavailable)?;
    let reply = read_bounded_reply(&mut stream, MAX_ADMIN_REPLY_BYTES + 1, wait)?;
    parse_reply(&reply)
}

/// Reads a bounded UTF-8 reply from `stream` under one cumulative `timeout`,
/// handling `EINTR` without resetting the overall deadline.
pub(super) fn read_bounded_reply(
    stream: &mut UnixStream,
    limit: usize,
    timeout: Duration,
) -> Result<String, ExecutorError> {
    let unavailable = |_| ExecutorError::Unavailable;
    let deadline = std::time::Instant::now() + timeout;
    let mut bytes = Vec::with_capacity(limit.min(1024));
    let mut chunk = [0_u8; 1024];
    while bytes.len() < limit {
        let left = deadline
            .checked_duration_since(std::time::Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(ExecutorError::Unavailable)?;
        stream.set_read_timeout(Some(left)).map_err(unavailable)?;
        let want = (limit - bytes.len()).min(chunk.len());
        match stream.read(&mut chunk[..want]) {
            Ok(0) => break,
            Ok(n) => bytes.extend_from_slice(&chunk[..n]),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(ExecutorError::Unavailable),
        }
    }
    String::from_utf8(bytes).map_err(|_| ExecutorError::Unavailable)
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
