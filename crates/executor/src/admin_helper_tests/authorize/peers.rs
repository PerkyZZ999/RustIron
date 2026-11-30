//! Peer checks, the socket, and the OLS status line.

use super::*;

#[test]
fn stranger_peer_is_refused_before_the_journal() {
    let mut anchor = TrustAnchor::lab();
    anchor.owner_uid = rustix::process::getuid().as_raw().wrapping_add(1);
    let (mut client, server) = std::os::unix::net::UnixStream::pair().unwrap();
    client
        .write_all(&ask(AdminStep::CaptureRun).encode())
        .unwrap();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    handle(&anchor, server);
    let mut reply = String::new();
    client.read_to_string(&mut reply).unwrap();
    assert_eq!(reply, "PEER_DENIED\n");
}

#[test]
fn enrolled_socket_routes_through_the_helper() {
    let dir = std::env::temp_dir().join(format!("ri-admin-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("helper.sock");
    let _ = std::fs::remove_file(&socket);
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).unwrap();
        stream.write_all(b"ok\n").unwrap();
        bytes
    });
    let asked = ask(AdminStep::ProvisionStep);
    let routed = route(Some(&socket), &asked, || panic!("ran in process"));
    assert_eq!(routed, Ok(()));
    assert_eq!(server.join().unwrap(), asked.encode());
    assert_eq!(route(None, &asked, || Ok(())), Ok(()));
    let missing = dir.join("absent.sock");
    assert_eq!(
        request(&missing, &asked),
        Ok(Reply::Refused(ExecutorError::HelperUnreachable))
    );
    assert_eq!(
        route(Some(&missing), &asked, || Ok(())),
        Err(ExecutorError::HelperUnreachable)
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn context_type_reads_the_third_field() {
    assert_eq!(
        context_type("system_u:system_r:rustiron_executor_t:s0\0"),
        Some("rustiron_executor_t")
    );
    assert_eq!(
        context_type("unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023\n"),
        Some("unconfined_t")
    );
    assert_eq!(context_type("kernel"), None);
    assert_eq!(context_type("a:b::s0"), None);
}

#[test]
fn same_uid_peer_outside_the_executor_domain_is_refused() {
    let mut anchor = TrustAnchor::lab();
    anchor.owner_uid = rustix::process::getuid().as_raw();
    // This test process is never in the lab executor domain.
    assert_ne!(process_type("self").as_deref(), Some(LAB_EXECUTOR_TYPE));
    let (mut client, server) = std::os::unix::net::UnixStream::pair().unwrap();
    client
        .write_all(&ask(AdminStep::ProvisionStep).encode())
        .unwrap();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    Helper::new(anchor, Some(LAB_EXECUTOR_TYPE.to_owned())).handle(server);
    let mut reply = String::new();
    client.read_to_string(&mut reply).unwrap();
    assert_eq!(reply, "PEER_DENIED\n");
}

#[test]
fn ols_status_keeps_the_peer_checks() {
    let mut stranger = TrustAnchor::lab();
    stranger.owner_uid = rustix::process::getuid().as_raw().wrapping_add(1);
    assert_eq!(
        status_reply(stranger, None, OLS_STATUS_REQUEST),
        "PEER_DENIED\n"
    );
    let mut same_uid = TrustAnchor::lab();
    same_uid.owner_uid = rustix::process::getuid().as_raw();
    assert_eq!(
        status_reply(same_uid, Some(LAB_EXECUTOR_TYPE), OLS_STATUS_REQUEST),
        "PEER_DENIED\n"
    );
}

#[test]
fn ols_status_never_reaches_the_journal_or_a_step() {
    // The enrolled peer asking a near-miss of the status line gets the
    // ordinary parse refusal, never the read-only checks.
    let mut own = TrustAnchor::lab();
    own.owner_uid = rustix::process::getuid().as_raw();
    for bytes in [
        &b"v1 ols_status"[..],
        b"v1 ols_status \n",
        b"v1 ols_status\r\n",
        b"v1 ols_status\n\n",
        b"v2 ols_status\n",
        b"v1 op_w202 ols_status\n",
    ] {
        assert_eq!(
            status_reply(own.clone(), None, bytes),
            "INVALID_REQUEST\n",
            "{bytes:?}"
        );
    }
    // The exact line runs only the observation; in this test process
    // the enrolled policy is absent, so it is refused, not "ok".
    assert!(!status_reply(own, None, OLS_STATUS_REQUEST).starts_with("ok"));
}
