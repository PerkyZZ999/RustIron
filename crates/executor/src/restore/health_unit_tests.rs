use super::{
    BASE, LEVEL, ProbeTarget, health, output_properties, output_unit_properties, render_command,
    unit_arguments,
};

fn properties(extra: &[String]) -> Vec<String> {
    let target = ProbeTarget {
        account: "rs_x",
        hostname: "x.example.test",
        snapshot: "0",
        probe: "rp_abcdef",
    };
    let args = unit_arguments(&target, "u", extra, &["/bin/true"]);
    args.windows(2)
        .filter(|pair| pair[0] == "--property")
        .map(|pair| pair[1].clone())
        .collect()
}

#[test]
fn the_verdict_files_are_written_by_pid_1_outside_the_sandbox() {
    // D-034 (W378 f1 to f4): restored code wrote, replaced, or forged the
    // report file in the sandbox. PID 1 now writes each unit's stdout to
    // the helper's root-only runtime directory, bounded by LimitFSIZE.
    let output = format!("{}/u.out", crate::capture::OUTPUT_DIR);
    assert!(!output.starts_with(BASE));
    let [stdout, stderr, limit] = output_properties(&output, health::MAX_PAGE_BYTES);
    assert_eq!(stdout, format!("StandardOutput=truncate:{output}"));
    assert_eq!(stderr, "StandardError=journal");
    assert_eq!(limit, "LimitFSIZE=1048576");
    for (domain, expected) in [
        ("rustiron_capture_t", "rustiron_capture_t"),
        ("rustiron_php_t", "rustiron_php_t"),
    ] {
        let all = properties(&output_unit_properties(domain));
        for property in [
            format!("SELinuxContext=system_u:system_r:{expected}:{LEVEL}"),
            "PrivateNetwork=yes".to_owned(),
            "IPAddressDeny=any".to_owned(),
            "User=rp_abcdef".to_owned(),
            "NoNewPrivileges=yes".to_owned(),
        ] {
            assert!(all.contains(&property), "{domain}: {property}");
        }
        assert!(!all.iter().any(|p| p.starts_with("LoadCredential")));
    }
}

#[test]
fn the_render_takes_no_report_path() {
    let command = render_command(
        "/p/tmp/render.php",
        "/p/tmp/restore/srv/sites/rs_x",
        "x.example.test",
    );
    assert_eq!(
        command,
        [
            "/usr/local/lsws/lsphp84/bin/lsphp",
            "-q",
            "/p/tmp/render.php",
            "/p/tmp/restore/srv/sites/rs_x",
            "x.example.test"
        ]
    );
    let script = include_str!("../restore_assets/render.php");
    for word in [
        "file_put_contents",
        "json_encode",
        "register_shutdown_function",
        "fopen",
    ] {
        assert!(!script.contains(word), "{word}");
    }
}
