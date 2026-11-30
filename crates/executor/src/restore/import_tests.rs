use super::{import_argv, import_properties};

#[test]
fn the_import_unit_runs_the_worker_import_action() {
    // W378 q2 and W230 h6: the worker becomes the fixed sandbox-mode
    // client with the dump on stdin (manifest/import.rs tests the
    // client arguments and the dump checks). No path, statement, or
    // client option comes from here.
    let argv = import_argv("rs_x", "rp_0a9fbc");
    assert_eq!(
        argv,
        [
            format!("{}/capture-manifest", super::BIN),
            "import".to_owned(),
            "rs_x".to_owned(),
            "rp_0a9fbc".to_owned()
        ]
    );
    let properties = import_properties();
    assert!(properties.contains(&"PrivateNetwork=yes".to_owned()));
    assert!(properties.contains(&"IPAddressDeny=any".to_owned()));
    assert!(
        properties
            .contains(&"SELinuxContext=system_u:system_r:rustiron_capture_t:s0:c950".to_owned())
    );
    assert!(!properties.iter().any(|p| p.starts_with("StandardInput")));
}
