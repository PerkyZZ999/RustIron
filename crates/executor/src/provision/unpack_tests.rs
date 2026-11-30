use super::unpack_args;

#[test]
fn a_mislabelled_entry_fails_the_unpacked_tree() {
    let census = |foreign, mislabelled| crate::census::Census {
        owned_files: 3,
        foreign,
        mislabelled,
    };
    assert!(super::tree_matches(&census(0, 0), 3));
    assert!(!super::tree_matches(&census(1, 0), 3));
    assert!(!super::tree_matches(&census(0, 0), 4));
    assert!(
        !super::tree_matches(&census(0, 1), 3),
        "mislabelled accepted"
    );
}

fn properties(args: &[String]) -> Vec<&str> {
    args.windows(2)
        .filter(|pair| pair[0] == "--property")
        .map(|pair| pair[1].as_str())
        .collect()
}

#[test]
fn unpack_job_runs_confined_at_the_site_level() {
    let args = unpack_args(
        "rs_x",
        "s0:c42",
        "/srv/sites/rs_x/html",
        "/srv/sites/rs_x/tmp/r",
    );
    let set = properties(&args);
    assert!(set.contains(&"SELinuxContext=system_u:system_r:rustiron_unpack_t:s0:c42"));
    assert!(set.contains(&"User=rs_x"));
    assert!(set.contains(&"ReadWritePaths=/srv/sites/rs_x/html"));
    assert!(set.contains(&"PrivateNetwork=yes"));
    assert!(set.contains(&"NoNewPrivileges=yes"));
    assert!(set.contains(&"CapabilityBoundingSet="));
    assert_eq!(
        set.iter()
            .filter(|p| p.starts_with("SELinuxContext="))
            .count(),
        1
    );
}

#[test]
fn command_label_names_the_ols_config_test() {
    assert_eq!(
        super::command_label(
            "/usr/bin/systemd-run",
            &["--wait", "/usr/local/lsws/bin/openlitespeed", "-t"],
        ),
        "openlitespeed config test failed"
    );
    assert_eq!(
        super::command_label(
            "/usr/bin/systemd-run",
            &["--wait", "--", "/usr/sbin/setquota", "-u"],
        ),
        "setquota failed"
    );
    assert_eq!(
        super::command_label("/usr/bin/systemd-run", &["--wait", "/bin/true"]),
        "systemd-run failed"
    );
}

#[test]
fn unpack_job_reads_only_the_site_copy() {
    let args = unpack_args(
        "rs_x",
        "s0:c42",
        "/srv/sites/rs_x/html",
        "/srv/sites/rs_x/tmp/r",
    );
    let command = &args[args.iter().position(|a| a == "--").unwrap_or(args.len())..];
    assert_eq!(command.get(1).map(String::as_str), Some("/usr/bin/tar"));
    assert!(command.iter().any(|a| a == "--file=/srv/sites/rs_x/tmp/r"));
    assert!(
        command
            .iter()
            .any(|a| a == "--directory=/srv/sites/rs_x/html")
    );
    assert!(command.iter().any(|a| a == "--no-same-owner"));
    assert!(!args.iter().any(|a| a.contains("/var/lib/rustiron")));
}
