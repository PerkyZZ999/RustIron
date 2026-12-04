//! W974: the executor socket path refusals, kept apart from the exchange tests.

use std::{
    fs,
    os::unix::{
        fs::{DirBuilderExt, PermissionsExt},
        net::UnixListener,
    },
    path::{Path, PathBuf},
};

use super::{ExecutorTransport, check_socket};
use rustiron_contracts::{ErrorCode, local};

/// A private folder holding one bound socket with mode 0600.
fn private_socket() -> (PathBuf, PathBuf) {
    let directory =
        std::env::temp_dir().join(format!("ri-control-socket-path-{}", std::process::id()));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .unwrap();
    let socket = directory.join("executor.sock");
    drop(UnixListener::bind(&socket).unwrap());
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
    (directory, socket)
}

/// W974: the socket path checks that no fixture reached. A relative path, a
/// `..` step, and a socket directly under `/` are all refused before any
/// connection is attempted.
#[test]
fn socket_paths_with_parent_steps_or_at_the_root_are_refused() {
    for path in ["relative.sock", "/"] {
        assert_eq!(
            ExecutorTransport::new(PathBuf::from(path)).err(),
            Some(ErrorCode::InvalidRequest),
            "{path}"
        );
    }
    let (directory, socket) = private_socket();
    let uid = local::operator_uid().unwrap();
    assert_eq!(check_socket(&socket, uid), Ok(()));
    let stepped = directory
        .join("..")
        .join(directory.file_name().unwrap())
        .join("executor.sock");
    assert_eq!(check_socket(&stepped, uid), Err(ErrorCode::InvalidRequest));
    assert_eq!(
        check_socket(Path::new("/executor.sock"), 0),
        Err(ErrorCode::UnauthorizedPeer)
    );
    fs::remove_dir_all(&directory).unwrap();
}
