use std::{
    io::{Read, Write},
    os::unix::net::{UnixListener, UnixStream},
    path::PathBuf,
    time::{Duration, Instant},
};

use super::super::*;

fn server(name: &str, max_reads: usize) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ri-w186-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("helper.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    // A peer type nobody has: every request is refused before any journal read.
    let mut helper = Helper::new(TrustAnchor::lab(), Some("w186_nobody_t".to_owned()));
    std::thread::spawn(move || {
        let _ = serve_helper(&mut helper, &listener, max_reads);
    });
    socket
}

fn ask(socket: &PathBuf, line: &[u8]) -> (String, Duration) {
    let started = Instant::now();
    let mut stream = UnixStream::connect(socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let _ = stream.write_all(line);
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut reply = String::new();
    let _ = stream.read_to_string(&mut reply);
    (reply, started.elapsed())
}

fn idle(socket: &PathBuf, count: usize) -> Vec<UnixStream> {
    let held = (0..count)
        .map(|_| UnixStream::connect(socket).unwrap())
        .collect();
    std::thread::sleep(Duration::from_millis(200));
    held
}

const LINE: &[u8] = b"v1 op_w186 capture_run\n";

#[test]
fn an_idle_connection_does_not_delay_the_next_request() {
    let socket = server("idle", MAX_PENDING_READS);
    let _held = idle(&socket, 3);
    let (reply, took) = ask(&socket, LINE);
    assert_eq!(reply, "PEER_DENIED\n");
    assert!(took < Duration::from_secs(1), "took {took:?}");
}

#[test]
fn a_slow_writer_is_cut_at_the_whole_read_deadline() {
    let socket = server("slow", MAX_PENDING_READS);
    let mut slow = UnixStream::connect(&socket).unwrap();
    slow.set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let started = Instant::now();
    let drip = {
        let mut writer = slow.try_clone().unwrap();
        std::thread::spawn(move || {
            for _ in 0..200 {
                if writer.write_all(b"v").is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        })
    };
    let (reply, took) = ask(&socket, LINE);
    assert_eq!(reply, "PEER_DENIED\n");
    assert!(took < Duration::from_secs(1), "took {took:?}");
    let mut cut = String::new();
    let _ = slow.read_to_string(&mut cut);
    let elapsed = started.elapsed();
    assert_eq!(cut, "INVALID_REQUEST\n");
    assert!(
        elapsed < READ_DEADLINE + Duration::from_secs(1),
        "{elapsed:?}"
    );
    drop(slow);
    drip.join().unwrap();
}

#[test]
fn the_read_limit_refuses_at_once_and_frees_on_close() {
    let socket = server("cap", 2);
    let held = idle(&socket, 2);
    let (reply, took) = ask(&socket, LINE);
    assert_eq!(reply, "EXECUTOR_DEPENDENCY_UNAVAILABLE\n");
    assert!(took < Duration::from_secs(1), "took {took:?}");
    drop(held);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(ask(&socket, LINE).0, "PEER_DENIED\n");
}

/// W361: the helper unit is `Type=simple`, so `systemctl start` returns
/// before the helper binds its socket. Step 10 of the enrollment
/// procedure (`ols-status --admin-helper` right after the start) failed
/// with `EXECUTOR_DEPENDENCY_UNAVAILABLE` on a fresh host, two of three
/// times. The status client waits for the socket as `reach` does.
#[test]
fn ols_status_waits_for_a_helper_that_binds_late() {
    use std::io::{Read, Write};
    use std::time::Duration;
    let dir = std::env::temp_dir().join(format!("ri-status-late-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("helper.sock");
    let _ = std::fs::remove_file(&socket);
    let checks = crate::ols::ServerChecks {
        parent_reviewed: true,
        webadmin_closed: false,
        adopted_vhosts_pinned: true,
        php_capacity: true,
        page_cache_ols_tested: true,
    };
    let late = socket.clone();
    let helper = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(150));
        let listener = std::os::unix::net::UnixListener::bind(&late).unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = Vec::new();
        stream.read_to_end(&mut request).unwrap();
        let reply = ReplyLine::Done(Some(&checks.encode())).encode();
        stream.write_all(reply.as_bytes()).unwrap();
        request
    });
    assert_eq!(ols_status(&socket), Ok(checks));
    assert_eq!(helper.join().unwrap(), OLS_STATUS_REQUEST);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn an_absent_helper_socket_is_a_visible_error_after_the_wait() {
    use std::time::Duration;
    let dir = std::env::temp_dir().join(format!("ri-reach-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("helper.sock");
    let _ = std::fs::remove_file(&socket);
    let pause = Duration::from_millis(20);
    assert_eq!(
        reach(&socket, 3, pause),
        Err(ExecutorError::HelperUnreachable)
    );
    std::fs::write(&socket, b"").unwrap();
    assert_eq!(
        reach(&socket, 3, pause),
        Err(ExecutorError::HelperUnreachable),
        "not a socket"
    );
    std::fs::remove_file(&socket).unwrap();
    let late = socket.clone();
    let restarting = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(60));
        std::os::unix::net::UnixListener::bind(&late).unwrap()
    });
    assert_eq!(reach(&socket, 50, pause), Ok(()));
    drop(restarting.join().unwrap());
    std::fs::remove_dir_all(&dir).unwrap();
}
