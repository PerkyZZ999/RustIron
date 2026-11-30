//! W851 (item 79): the unit tests of `store_network`.

use super::*;

const PEER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 23), 443);

/// Byte-for-byte `nft -s list ruleset` from the AlmaLinux guest (W316).
const GUEST: &str = "table inet rustiron_store {\n\tchain output {\n\t\ttype filter hook output priority filter; policy drop;\n\t\tip daddr 198.51.100.23 tcp dport 443 accept\n\t\tip saddr 198.51.100.23 tcp sport 443 accept\n\t}\n}\n";

#[test]
fn only_the_exact_endpoint_table_passes() {
    assert_eq!(expected_ruleset(PEER), GUEST);
    assert_eq!(check_ruleset(GUEST, PEER), Ok(()));
    let refused = [
        String::new(),
        GUEST.replace("443 accept", "8443 accept"),
        GUEST.replace("policy drop", "policy accept"),
        GUEST.replace(".23 ", ".24 "),
        GUEST.replace(
            "accept\n",
            "accept\n\t\tip daddr 198.51.100.23 tcp dport 8443 accept\n",
        ),
        format!("{GUEST}table ip extra {{\n}}\n"),
        GUEST.trim_end().to_owned(),
        GUEST.replace("\t\tip saddr 198.51.100.23 tcp sport 443 accept\n", ""),
    ];
    for ruleset in refused {
        assert_eq!(
            check_ruleset(&ruleset, PEER),
            Err(ExecutorError::PreconditionChanged),
            "{ruleset:?}"
        );
    }
    assert_eq!(
        check_ruleset(GUEST, SocketAddrV4::new(*PEER.ip(), 8443)),
        Err(ExecutorError::PreconditionChanged)
    );
}

#[test]
fn only_the_endpoint_local_on_lo_passes() {
    // Byte-for-byte from the AlmaLinux guest (W317).
    let guest = "local 198.51.100.23 dev lo src 198.51.100.23 uid 0 \\    cache <local> ";
    assert_eq!(check_route(guest, *PEER.ip()), Ok(()));
    let refused = [
        "",
        "198.51.100.23 dev rs-store src 198.51.100.22 uid 0 \\    cache ",
        "198.51.100.23 via 10.0.0.1 dev eth0 src 10.0.0.2 uid 0",
        "local 198.51.100.24 dev lo src 198.51.100.24 uid 0",
        "local 198.51.100.23 dev dummy0 src 198.51.100.23 uid 0",
        "broadcast 198.51.100.23 dev lo src 198.51.100.23",
        "local 198.51.100.23",
    ];
    for route in refused {
        assert_eq!(
            check_route(route, *PEER.ip()),
            Err(ExecutorError::PreconditionChanged),
            "{route}"
        );
    }
}

#[test]
fn only_loopback_may_exist_in_the_namespace() {
    let guest = "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\\    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n";
    assert_eq!(check_links(guest), Ok(()));
    let veth = format!(
        "{guest}2: rs-store@if3: <BROADCAST,UP> mtu 1500\\    link/ether 00:11:22:33:44:55\n"
    );
    for links in ["", veth.as_str(), "2: eth0: <UP> mtu 1500\n"] {
        assert_eq!(
            check_links(links),
            Err(ExecutorError::PreconditionChanged),
            "{links}"
        );
    }
}

#[test]
fn exactly_one_ipv4_listener_on_the_endpoint_port_passes() {
    // Byte-for-byte `ss -Hltn` from the AlmaLinux guest (W317).
    let guest = "LISTEN 0      128    0.0.0.0:443 0.0.0.0:*\n";
    assert_eq!(check_listener(guest, 443), Ok(()));
    let refused = [
        String::new(),
        "LISTEN 0      128    0.0.0.0:8443 0.0.0.0:*\n".to_owned(),
        "LISTEN 0      128    127.0.0.1:443 0.0.0.0:*\n".to_owned(),
        format!("{guest}LISTEN 0      128    0.0.0.0:8443 0.0.0.0:*\n"),
        "ESTAB 0      0    0.0.0.0:443 0.0.0.0:*\n".to_owned(),
    ];
    for listeners in refused {
        assert_eq!(
            check_listener(&listeners, 443),
            Err(ExecutorError::PreconditionChanged),
            "{listeners}"
        );
    }
}

#[test]
fn the_network_file_names_only_the_endpoint_and_port() {
    assert_eq!(
        expected_network_file(PEER),
        "RUSTIRON_STORE_ENDPOINT=198.51.100.23\nRUSTIRON_STORE_PORT=443\n"
    );
    let other = SocketAddrV4::new(*PEER.ip(), 9443);
    assert_eq!(
        expected_network_file(other),
        "RUSTIRON_STORE_ENDPOINT=198.51.100.23\nRUSTIRON_STORE_PORT=9443\n"
    );
    // The longest file fits the bounded read.
    let longest = SocketAddrV4::new(Ipv4Addr::BROADCAST, 65535);
    assert!(expected_network_file(longest).len() <= MAX_NETWORK_FILE_BYTES);
}

#[test]
fn an_enrolled_non_443_port_is_checked_everywhere() {
    // W352: byte-for-byte `nft -s list ruleset` and `ss -Hltn` from the
    // AlmaLinux guest with the endpoint enrolled on port 9443.
    let peer = SocketAddrV4::new(Ipv4Addr::new(192, 168, 122, 1), 9443);
    let ruleset = "table inet rustiron_store {\n\tchain output {\n\t\ttype filter hook output priority filter; policy drop;\n\t\tip daddr 192.168.122.1 tcp dport 9443 accept\n\t\tip saddr 192.168.122.1 tcp sport 9443 accept\n\t}\n}\n";
    assert_eq!(check_ruleset(ruleset, peer), Ok(()));
    let at_443 = SocketAddrV4::new(*peer.ip(), 443);
    assert_eq!(
        check_ruleset(ruleset, at_443),
        Err(ExecutorError::PreconditionChanged)
    );
    let listener = "LISTEN 0      4096   0.0.0.0:9443 0.0.0.0:*\n";
    assert_eq!(check_listener(listener, 9443), Ok(()));
    for port in [443, 944, 943] {
        assert_eq!(
            check_listener(listener, port),
            Err(ExecutorError::PreconditionChanged),
            "{port}"
        );
    }
}

#[test]
fn a_plain_file_or_magic_link_is_not_a_namespace_handle() {
    let owner = rustix::process::getuid().as_raw();
    let file = std::env::temp_dir().join(format!("ri-w315-{}", std::process::id()));
    std::fs::write(&file, b"").unwrap();
    let plain = check_namespace(&file, owner);
    std::fs::remove_file(&file).unwrap();
    assert!(plain.is_err());
    // The nsfs magic link itself is a symbolic link to lstat.
    let link = Path::new("/proc/self/ns/net");
    assert!(check_namespace(link, owner).is_err());
    assert!(check_namespace(Path::new("/nonexistent/rustiron-store"), owner).is_err());
}

#[test]
fn levels_are_one_or_two_bounded_categories() {
    for level in ["s0:c0", "s0:c12,c900", "s0:c1023"] {
        assert!(valid_level(level), "{level}");
    }
    for level in [
        "",
        "s0",
        "s0:",
        "s0:c1024",
        "s0:c01",
        "s0:c1,c2,c3",
        "s1:c1",
        "s0:c1 ",
        "s0:c1;x",
        "s0-s0:c1",
        "s0:c",
    ] {
        assert!(!valid_level(level), "{level}");
    }
}

#[test]
fn the_worker_unit_is_bound_to_the_store_namespace_and_capture_domain() {
    let site = SiteId::try_from("blog9".to_owned()).unwrap();
    let digest = Sha256Digest::try_from("ab".repeat(32)).unwrap();
    let credentials = [
        "LoadCredential=destination:/p/backup-destination.json".to_owned(),
        "LoadCredential=ca:/p/backup-ca.pem".to_owned(),
        "LoadCredential=aws:/p/s/rs_blog9/fetch-aws".to_owned(),
        "LoadCredential=password:/p/s/rs_blog9/repo.password".to_owned(),
    ];
    let args = repository_check_arguments(
        "rustiron-store-repo-rs_blog9-00",
        &site,
        "s0:c3,c7",
        &digest,
        PEER,
        &credentials,
    )
    .unwrap();
    let properties: Vec<&str> = args
        .windows(2)
        .filter(|pair| pair[0] == "--property")
        .map(|pair| pair[1].as_str())
        .collect();
    for expected in [
        "User=rs_blog9",
        "Group=rs_blog9",
        "SELinuxContext=system_u:system_r:rustiron_capture_t:s0:c3,c7",
        &format!("NetworkNamespacePath={}", layout::STORE_NETNS),
        "RestrictAddressFamilies=AF_INET",
        "IPAddressDeny=any",
        "IPAddressAllow=198.51.100.23/32",
        "CapabilityBoundingSet=",
        "NoNewPrivileges=yes",
        &format!("InaccessiblePaths=-{}", layout::JOB_CREDENTIALS_DIR),
    ] {
        assert!(properties.contains(&expected), "{expected}");
    }
    for credential in &credentials {
        assert!(properties.contains(&credential.as_str()));
    }
    assert_eq!(
        properties
            .iter()
            .filter(|p| p.starts_with("LoadCredential="))
            .count(),
        4
    );
    assert!(!properties.iter().any(|p| p.starts_with("Environment")
        || p.starts_with("PrivateNetwork")
        || p.starts_with("SetCredential")));
    let separator = args.iter().position(|arg| arg == "--").unwrap();
    assert_eq!(
        &args[separator + 1..],
        [
            format!("{}/capture-manifest", layout::JOB_BIN_DIR),
            "repo-id".to_owned(),
            "blog9".to_owned(),
            "ab".repeat(32),
        ]
    );
    assert_eq!(
        repository_check_arguments("u", &site, "s0:c3,c7 ", &digest, PEER, &credentials),
        Err(ExecutorError::InvalidRequest)
    );
}

#[test]
fn the_tag_worker_writes_one_line_to_the_helper_directory() {
    let site = SiteId::try_from("blog9".to_owned()).unwrap();
    let digest = Sha256Digest::try_from("ab".repeat(32)).unwrap();
    let operation = Id::try_from("op_w321".to_owned()).unwrap();
    let credentials = std::array::from_fn(|n| format!("LoadCredential=c{n}:/p/{n}"));
    let args = worker_arguments(
        "u",
        &site,
        "s0:c3",
        &digest,
        PEER,
        &credentials,
        WorkerAction::SnapshotTag {
            operation: &operation,
            output: "/run/rustiron-admin/u.out",
        },
    )
    .unwrap();
    assert!(args.contains(&"StandardOutput=truncate:/run/rustiron-admin/u.out".to_owned()));
    assert!(!args.contains(&"StandardOutput=null".to_owned()));
    let separator = args.iter().position(|arg| arg == "--").unwrap();
    assert_eq!(
        &args[separator + 2..],
        ["snapshot-tag", "blog9", &"ab".repeat(32), "op_w321"]
    );
}

/// The worker argv after `--`, and the one `StandardOutput=` property.
fn worker_tail(action: WorkerAction<'_>) -> (Vec<String>, Vec<String>) {
    let site = SiteId::try_from("blog9".to_owned()).unwrap();
    let digest = Sha256Digest::try_from("ab".repeat(32)).unwrap();
    let credentials = std::array::from_fn(|n| format!("LoadCredential=c{n}:/p/{n}"));
    let args = worker_arguments("u", &site, "s0:c3", &digest, PEER, &credentials, action).unwrap();
    let outputs = args
        .iter()
        .filter(|arg| arg.starts_with("StandardOutput="))
        .cloned()
        .collect();
    let separator = args.iter().position(|arg| arg == "--").unwrap();
    (args[separator + 1..].to_vec(), outputs)
}

#[test]
fn the_check_worker_takes_only_site_and_digest() {
    let (tail, outputs) = worker_tail(WorkerAction::Check);
    assert_eq!(
        tail,
        [
            format!("{}/capture-manifest", layout::JOB_BIN_DIR),
            "check".to_owned(),
            "blog9".to_owned(),
            "ab".repeat(32),
        ]
    );
    assert_eq!(outputs, ["StandardOutput=null"]);
}

#[test]
fn the_backup_worker_takes_the_operation_and_nothing_else() {
    let operation = Id::try_from("op_w323".to_owned()).unwrap();
    let (tail, outputs) = worker_tail(WorkerAction::Backup {
        operation: &operation,
        output: "/run/rustiron-admin/w.out",
    });
    assert_eq!(
        tail,
        [
            format!("{}/capture-manifest", layout::JOB_BIN_DIR),
            "backup".to_owned(),
            "blog9".to_owned(),
            "ab".repeat(32),
            "op_w323".to_owned(),
        ]
    );
    assert_eq!(
        outputs,
        ["StandardOutput=truncate:/run/rustiron-admin/w.out"]
    );
}

/// All `--property` values of one worker unit.
fn worker_properties(action: WorkerAction<'_>) -> Vec<String> {
    let site = SiteId::try_from("blog9".to_owned()).unwrap();
    let digest = Sha256Digest::try_from("ab".repeat(32)).unwrap();
    let credentials = std::array::from_fn(|n| format!("LoadCredential=c{n}:/p/{n}"));
    let args = worker_arguments("u", &site, "s0:c3", &digest, PEER, &credentials, action).unwrap();
    args.windows(2)
        .filter(|pair| pair[0] == "--property")
        .map(|pair| pair[1].clone())
        .collect()
}

#[test]
fn only_the_lock_reads_and_the_write_get_the_capture_key_pair() {
    // W356: the design table's credential column, per worker action.
    let operation = Id::try_from("op_w356".to_owned()).unwrap();
    let indexes = WrittenIndexes::parse("-").unwrap();
    let snapshot = "d".repeat(64);
    let cases = [
        (WorkerAction::RepositoryId, StoreIdentity::Fetch),
        (
            WorkerAction::Lock {
                written: None,
                output: "o",
            },
            StoreIdentity::Capture,
        ),
        (
            WorkerAction::Backup {
                operation: &operation,
                output: "o",
            },
            StoreIdentity::Capture,
        ),
        (WorkerAction::Check, StoreIdentity::Fetch),
        (
            WorkerAction::SnapshotTag {
                operation: &operation,
                output: "o",
            },
            StoreIdentity::Fetch,
        ),
        (
            WorkerAction::Lock {
                written: Some((&operation, &indexes)),
                output: "o",
            },
            StoreIdentity::Capture,
        ),
        (
            WorkerAction::Manifest {
                snapshot: &snapshot,
                output: "o",
            },
            StoreIdentity::Fetch,
        ),
    ];
    for (action, identity) in cases {
        assert_eq!(action.identity(), identity, "{action:?}");
    }
}

#[test]
fn the_write_unit_may_write_only_the_site_tmp_and_runs_longer() {
    let operation = Id::try_from("op_w356".to_owned()).unwrap();
    let write = worker_properties(WorkerAction::Backup {
        operation: &operation,
        output: "o",
    });
    for expected in [
        format!("ReadWritePaths={}/rs_blog9/tmp", layout::SITES_ROOT),
        "RuntimeMaxSec=100".to_owned(),
        "MemoryMax=512M".to_owned(),
        "ProtectSystem=strict".to_owned(),
        "NoNewPrivileges=yes".to_owned(),
        format!("InaccessiblePaths=-{}", layout::JOB_CREDENTIALS_DIR),
    ] {
        assert!(write.contains(&expected), "{expected}");
    }
    assert_eq!(
        write
            .iter()
            .filter(|p| p.starts_with("ReadWritePaths="))
            .count(),
        1
    );
    // Every other action keeps the read-only 30 s unit.
    for action in [
        WorkerAction::RepositoryId,
        WorkerAction::Lock {
            written: None,
            output: "o",
        },
    ] {
        let read = worker_properties(action);
        assert!(read.contains(&"RuntimeMaxSec=30".to_owned()));
        assert!(read.contains(&"MemoryMax=256M".to_owned()));
        assert!(!read.iter().any(|p| p.starts_with("ReadWritePaths=")));
    }
}

#[test]
fn the_repository_check_gets_the_long_read_only_unit() {
    // W378: `restic check` of a repository with 36 snapshots took
    // 7 to 16 s, so a 15 s check failed the integrity field of the probe.
    let read = worker_properties(WorkerAction::Check);
    assert!(read.contains(&format!("RuntimeMaxSec={WRITE_RUNTIME_SECS}")));
    assert!(read.contains(&"MemoryMax=512M".to_owned()));
    assert!(!read.iter().any(|p| p.starts_with("ReadWritePaths=")));
}

#[test]
fn the_manifest_worker_takes_one_full_snapshot_id() {
    let snapshot = "e".repeat(64);
    let (tail, outputs) = worker_tail(WorkerAction::Manifest {
        snapshot: &snapshot,
        output: "/run/rustiron-admin/m.out",
    });
    assert_eq!(
        tail[1..],
        ["manifest", "blog9", &"ab".repeat(32), &snapshot]
    );
    assert_eq!(
        outputs,
        ["StandardOutput=truncate:/run/rustiron-admin/m.out"]
    );
    let properties = worker_properties(WorkerAction::Manifest {
        snapshot: &snapshot,
        output: "o",
    });
    assert!(properties.contains(&"RuntimeMaxSec=100".to_owned()));
    assert!(!properties.iter().any(|p| p.starts_with("ReadWritePaths=")));
    let site = SiteId::try_from("blog9".to_owned()).unwrap();
    let digest = Sha256Digest::try_from("ab".repeat(32)).unwrap();
    let credentials = std::array::from_fn(|n| format!("LoadCredential=c{n}:/p/{n}"));
    for bad in ["e".repeat(63), "E".repeat(64), "latest".to_owned()] {
        assert_eq!(
            worker_arguments(
                "u",
                &site,
                "s0:c3",
                &digest,
                PEER,
                &credentials,
                WorkerAction::Manifest {
                    snapshot: &bad,
                    output: "o"
                }
            ),
            Err(ExecutorError::InvalidRequest),
            "{bad}"
        );
    }
}

#[test]
fn only_a_successful_unit_with_one_snapshot_line_is_complete() {
    let id = "c".repeat(64);
    let index = "a".repeat(64);
    assert_eq!(
        parse_write_result(
            Ok(()),
            format!("snapshot {id} 12 3456 {index}\n").as_bytes()
        ),
        Ok(WrittenSnapshot {
            id: id.clone(),
            files: 12,
            bytes: 3456,
            indexes: WrittenIndexes::parse(&index).unwrap(),
        })
    );
    assert_eq!(
        parse_write_result(Ok(()), format!("snapshot {id} 0 0 -").as_bytes()),
        Ok(WrittenSnapshot {
            id: id.clone(),
            files: 0,
            bytes: 0,
            indexes: WrittenIndexes::parse("-").unwrap(),
        })
    );
    let launched = |error, snapshot: Option<&str>| WriteFailure::Launched {
        error,
        snapshot: snapshot.map(str::to_owned),
    };
    // A partial write names its snapshot; the unit failed.
    assert_eq!(
        parse_write_result(
            Err(ExecutorError::StepFailed),
            format!("partial {id}\n").as_bytes()
        ),
        Err(launched(ExecutorError::StepFailed, Some(&id)))
    );
    // A complete line from a failed unit is not complete.
    assert_eq!(
        parse_write_result(
            Err(ExecutorError::Unavailable),
            format!("snapshot {id} 1 2 -\n").as_bytes()
        ),
        Err(launched(ExecutorError::Unavailable, Some(&id)))
    );
    assert_eq!(
        parse_write_result(
            Err(ExecutorError::StepFailed),
            format!("index-unverified {id}\n").as_bytes()
        ),
        Err(launched(ExecutorError::RetentionUnverified, Some(&id)))
    );
    for bad in [
        String::new(),
        format!("snapshot {id} 01 2 -\n"),
        format!("snapshot {id} 1 -2 -\n"),
        format!("snapshot {id} 1 2 3\n"),
        format!("snapshot {id} 1 2\n"),
        format!("snapshot {id} 1 2 {index},{index}\n"),
        format!("snapshot {id} 1\n"),
        format!("snapshot {id} 1 2\nsnapshot {id} 1 2\n"),
        format!("Snapshot {id} 1 2\n"),
    ] {
        assert!(
            matches!(
                parse_write_result(Ok(()), bad.as_bytes()),
                Err(WriteFailure::Launched {
                    error: ExecutorError::StepFailed,
                    ..
                })
            ),
            "{bad:?}"
        );
    }
    assert_eq!(
        parse_write_result(
            Ok(()),
            format!("snapshot {} 1 2\n", "C".repeat(64)).as_bytes()
        ),
        Err(launched(ExecutorError::StepFailed, None))
    );
    assert_eq!(
        parse_write_result(Ok(()), b"none\n"),
        Err(launched(ExecutorError::StepFailed, None))
    );
}

/// The `--property` values and the argv after `--` of a probe action
/// at `level`.
fn probe_unit(
    action: WorkerAction<'_>,
    level: &str,
) -> Result<(Vec<String>, Vec<String>), ExecutorError> {
    let site = SiteId::try_from("blog9".to_owned()).unwrap();
    let digest = Sha256Digest::try_from("ab".repeat(32)).unwrap();
    let credentials = std::array::from_fn(|n| format!("LoadCredential=c{n}:/p/{n}"));
    let args = worker_arguments("u", &site, level, &digest, PEER, &credentials, action)?;
    let properties = args
        .windows(2)
        .filter(|pair| pair[0] == "--property")
        .map(|pair| pair[1].clone())
        .collect();
    let separator = args.iter().position(|arg| arg == "--").unwrap();
    Ok((properties, args[separator + 1..].to_vec()))
}

#[test]
fn the_restore_actions_run_as_the_probe_at_the_probe_level_with_the_fetch_key() {
    // D-031 (W373): the probe's two store actions.
    let snapshot = "e".repeat(64);
    let size = WorkerAction::RestoreSize {
        snapshot: &snapshot,
        probe: "rp_0a9fbc",
        output: "/run/rustiron-admin/s.out",
    };
    let restore = WorkerAction::Restore {
        snapshot: &snapshot,
        probe: "rp_0a9fbc",
    };
    assert_eq!(size.identity(), StoreIdentity::Fetch);
    assert_eq!(restore.identity(), StoreIdentity::Fetch);
    let (properties, tail) = probe_unit(restore, crate::restore::LEVEL).unwrap();
    for expected in [
        "User=rp_0a9fbc".to_owned(),
        "Group=rp_0a9fbc".to_owned(),
        "SELinuxContext=system_u:system_r:rustiron_capture_t:s0:c950".to_owned(),
        format!("NetworkNamespacePath={}", layout::STORE_NETNS),
        "IPAddressDeny=any".to_owned(),
        "IPAddressAllow=198.51.100.23/32".to_owned(),
        "NoNewPrivileges=yes".to_owned(),
        "CapabilityBoundingSet=".to_owned(),
        "ProtectSystem=strict".to_owned(),
        format!("InaccessiblePaths=-{}", layout::JOB_CREDENTIALS_DIR),
        format!(
            "ReadWritePaths={}/rp_0a9fbc/tmp",
            layout::RESTORE_PROBES_ROOT
        ),
        "RuntimeMaxSec=100".to_owned(),
        "StandardOutput=null".to_owned(),
        "MemoryMax=512M".to_owned(),
        "MemoryHigh=384M".to_owned(),
    ] {
        assert!(properties.contains(&expected), "{expected}");
    }
    assert!(!properties.iter().any(|p| p.contains("rs_blog9")));
    assert_eq!(
        properties
            .iter()
            .filter(|p| p.starts_with("ReadWritePaths="))
            .count(),
        1
    );
    assert_eq!(
        tail[1..],
        ["restore", "blog9", &"ab".repeat(32), &snapshot, "rp_0a9fbc"]
    );
    let (properties, tail) = probe_unit(size, crate::restore::LEVEL).unwrap();
    assert!(!properties.iter().any(|p| p.starts_with("MemoryHigh=")));
    assert!(properties.contains(&"User=rp_0a9fbc".to_owned()));
    assert!(properties.contains(&"RuntimeMaxSec=30".to_owned()));
    assert!(properties.contains(&"StandardOutput=truncate:/run/rustiron-admin/s.out".to_owned()));
    assert!(!properties.iter().any(|p| p.starts_with("ReadWritePaths=")));
    assert_eq!(
        tail[1..],
        [
            "restore-size",
            "blog9",
            &"ab".repeat(32),
            &snapshot,
            "rp_0a9fbc"
        ]
    );
}

#[test]
fn the_clone_actions_run_as_the_target_at_its_level_and_write_only_its_tmp() {
    // D-078 (W499): the source repository (blog9) with the source's
    // fetch key, as the target account `rs_stage9` at the target level.
    let snapshot = "e".repeat(64);
    let size = WorkerAction::CloneRestoreSize {
        snapshot: &snapshot,
        account: "rs_stage9",
        output: "/run/rustiron-admin/s.out",
    };
    let restore = WorkerAction::CloneRestore {
        snapshot: &snapshot,
        account: "rs_stage9",
    };
    assert_eq!(size.identity(), StoreIdentity::Fetch);
    assert_eq!(restore.identity(), StoreIdentity::Fetch);
    let (properties, tail) = probe_unit(restore, "s0:c207").unwrap();
    for expected in [
        "User=rs_stage9".to_owned(),
        "Group=rs_stage9".to_owned(),
        "SELinuxContext=system_u:system_r:rustiron_capture_t:s0:c207".to_owned(),
        format!("NetworkNamespacePath={}", layout::STORE_NETNS),
        "IPAddressAllow=198.51.100.23/32".to_owned(),
        "NoNewPrivileges=yes".to_owned(),
        "ProtectSystem=strict".to_owned(),
        format!("ReadWritePaths={}/rs_stage9/tmp", layout::SITES_ROOT),
        "StandardOutput=null".to_owned(),
        "MemoryMax=512M".to_owned(),
        "MemoryHigh=384M".to_owned(),
    ] {
        assert!(properties.contains(&expected), "{expected}");
    }
    assert!(!properties.iter().any(|p| p.contains("rs_blog9")));
    assert_eq!(
        properties
            .iter()
            .filter(|p| p.starts_with("ReadWritePaths="))
            .count(),
        1
    );
    assert_eq!(
        tail[1..],
        [
            "clone-restore",
            "blog9",
            &"ab".repeat(32),
            &snapshot,
            "rs_stage9"
        ]
    );
    let (properties, tail) = probe_unit(size, "s0:c207").unwrap();
    assert!(!properties.iter().any(|p| p.starts_with("ReadWritePaths=")));
    assert!(properties.contains(&"User=rs_stage9".to_owned()));
    assert_eq!(tail[1], "clone-restore-size");
    // Never the probe level, the source account, or a non-site name.
    let refused = Err(ExecutorError::InvalidRequest);
    let clone = |account| WorkerAction::CloneRestore {
        snapshot: &snapshot,
        account,
    };
    assert_eq!(
        probe_unit(clone("rs_stage9"), crate::restore::LEVEL),
        refused
    );
    for account in ["rs_blog9", "rp_0a9fbc", "rs_", "stage9", "rs_../x", ""] {
        assert_eq!(probe_unit(clone(account), "s0:c207"), refused, "{account}");
    }
}

/// W518-F5 (D-084): an update's rollback restores the site's own
/// capture as the site into its own tmp; the clone rule is unchanged.
#[test]
fn the_update_restore_runs_as_the_site_into_its_own_tmp() {
    let snapshot = "e".repeat(64);
    let restore = WorkerAction::SiteRestore {
        snapshot: &snapshot,
    };
    assert_eq!(restore.identity(), StoreIdentity::Fetch);
    let (properties, tail) = probe_unit(restore, "s0:c207").unwrap();
    for expected in [
        "User=rs_blog9".to_owned(),
        "SELinuxContext=system_u:system_r:rustiron_capture_t:s0:c207".to_owned(),
        format!("ReadWritePaths={}/rs_blog9/tmp", layout::SITES_ROOT),
        "MemoryHigh=384M".to_owned(),
    ] {
        assert!(properties.contains(&expected), "{expected}");
    }
    assert_eq!(
        tail[1..],
        [
            "clone-restore",
            "blog9",
            &"ab".repeat(32),
            &snapshot,
            "rs_blog9"
        ]
    );
    let size = WorkerAction::SiteRestoreSize {
        snapshot: &snapshot,
        output: "/run/rustiron-admin/s.out",
    };
    let (properties, tail) = probe_unit(size, "s0:c207").unwrap();
    assert!(!properties.iter().any(|p| p.starts_with("ReadWritePaths=")));
    assert_eq!(tail[1], "clone-restore-size");
    let refused = Err(ExecutorError::InvalidRequest);
    assert_eq!(probe_unit(restore, crate::restore::LEVEL), refused);
    let bad = "x".repeat(64);
    assert_eq!(
        probe_unit(WorkerAction::SiteRestore { snapshot: &bad }, "s0:c207"),
        refused
    );
    // A clone still never targets its source site.
    let clone = WorkerAction::CloneRestore {
        snapshot: &snapshot,
        account: "rs_blog9",
    };
    assert_eq!(probe_unit(clone, "s0:c207"), refused);
}

#[test]
fn a_restore_action_refuses_a_site_level_another_account_or_a_bad_snapshot() {
    let snapshot = "e".repeat(64);
    fn restore<'a>(probe: &'a str, snapshot: &'a str) -> WorkerAction<'a> {
        WorkerAction::Restore { snapshot, probe }
    }
    let level = crate::restore::LEVEL;
    let refused = Err(ExecutorError::InvalidRequest);
    assert_eq!(
        probe_unit(restore("rp_0a9fbc", &snapshot), "s0:c3"),
        refused
    );
    assert_eq!(
        probe_unit(restore("rp_0a9fbc", &snapshot), "s0:c950,c951"),
        refused
    );
    for probe in ["rs_blog9", "rp_0A9FBC", "rp_..%2fx", "root", ""] {
        assert_eq!(
            probe_unit(restore(probe, &snapshot), level),
            refused,
            "{probe}"
        );
    }
    for bad in ["e".repeat(63), "E".repeat(64), "latest".to_owned()] {
        assert_eq!(
            probe_unit(restore("rp_0a9fbc", &bad), level),
            refused,
            "{bad}"
        );
        let size = WorkerAction::RestoreSize {
            snapshot: &bad,
            probe: "rp_0a9fbc",
            output: "o",
        };
        assert_eq!(probe_unit(size, level), refused, "{bad}");
    }
}

#[test]
fn only_one_canonical_size_line_is_a_restore_size() {
    assert_eq!(
        parse_restore_size(b"restore-size 110183745 4258\n"),
        Some((110_183_745, 4258))
    );
    assert_eq!(parse_restore_size(b"restore-size 0 0\n"), Some((0, 0)));
    for bad in [
        &b""[..],
        b"restore-size 1 2",
        b"restore-size 01 2\n",
        b"restore-size 1 -2\n",
        b"restore-size 1 2 3\n",
        b"restore-size 1\n",
        b"restore-size 1 2\nrestore-size 1 2\n",
        b"Restore-size 1 2\n",
        b"restore-size 18446744073709551616 1\n",
    ] {
        assert_eq!(parse_restore_size(bad), None, "{bad:?}");
    }
}

#[test]
fn the_lock_worker_takes_the_write_operation_and_indexes_together() {
    let base = [
        format!("{}/capture-manifest", layout::JOB_BIN_DIR),
        "lock".to_owned(),
        "blog9".to_owned(),
        "ab".repeat(32),
    ];
    let (tail, outputs) = worker_tail(WorkerAction::Lock {
        written: None,
        output: "o",
    });
    assert_eq!(tail, base);
    assert_eq!(outputs, ["StandardOutput=truncate:o"]);
    let operation = Id::try_from("op_w334".to_owned()).unwrap();
    let indexes = WrittenIndexes::parse(&"e".repeat(64)).unwrap();
    let (tail, outputs) = worker_tail(WorkerAction::Lock {
        written: Some((&operation, &indexes)),
        output: "o",
    });
    assert_eq!(tail[..4], base);
    assert_eq!(tail[4..], ["op_w334", indexes.as_str()]);
    assert_eq!(outputs, ["StandardOutput=truncate:o"]);
}

#[test]
fn only_none_or_one_full_id_is_a_tag_result() {
    let id = "d".repeat(64);
    assert_eq!(parse_tag_result(b"none\n"), Ok(None));
    assert_eq!(
        parse_tag_result(format!("found {id}\n").as_bytes()),
        Ok(Some(id.clone()))
    );
    for bad in [
        String::new(),
        "none\nnone\n".to_owned(),
        format!("found {}\n", &id[..63]),
        format!("found {}\n", "D".repeat(64)),
        format!("found {id} extra\n"),
        "None\n".to_owned(),
    ] {
        assert_eq!(
            parse_tag_result(bad.as_bytes()),
            Err(ExecutorError::Unavailable),
            "{bad:?}"
        );
    }
}

#[test]
fn the_namespace_reader_keeps_only_netlink_and_net_admin() {
    let args = namespace_read_arguments(
        "u",
        "/run/rustiron-admin/u.out",
        &[NFT, "-s", "list", "ruleset"],
    );
    assert!(args.contains(&format!("NetworkNamespacePath={}", layout::STORE_NETNS)));
    assert!(args.contains(&"CapabilityBoundingSet=CAP_NET_ADMIN".to_owned()));
    assert!(args.contains(&"RestrictAddressFamilies=AF_NETLINK".to_owned()));
    assert!(!args.contains(&"--pipe".to_owned()));
    assert!(args.contains(&"StandardOutput=truncate:/run/rustiron-admin/u.out".to_owned()));
    assert!(!args.iter().any(|arg| arg.starts_with("NoNewPrivileges")));
    let separator = args.iter().position(|arg| arg == "--").unwrap();
    assert_eq!(&args[separator + 1..], [NFT, "-s", "list", "ruleset"]);
}
