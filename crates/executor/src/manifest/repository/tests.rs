use super::*;

const CREDENTIAL: &str =
    "[default]\naws_access_key_id = SYNTHETIC_W313\naws_secret_access_key = synthetic+key/=\n";

#[test]
fn the_check_deadline_outlasts_the_short_one_and_fits_the_long_unit() {
    // W378: a 15 s check failed on a lab repository of 36 snapshots.
    assert!(CHECK_TIMEOUT > TIMEOUT);
    assert!(CHECK_TIMEOUT <= Duration::from_secs(90));
    assert_eq!(CHECK_TIMEOUT, BACKUP_TIMEOUT);
}

#[test]
fn product_credentials_accept_only_a_static_default_profile() {
    assert!(static_credentials(CREDENTIAL.as_bytes()));
    for extra in [
        "credential_process=/usr/bin/false fixture",
        "aws_session_token=TOKEN",
        "aws_access_key_id=SECOND",
        "[other]",
    ] {
        assert!(
            !static_credentials(format!("{CREDENTIAL}{extra}\n").as_bytes()),
            "{extra}"
        );
    }
    assert!(!static_credentials(b"[default]\naws_access_key_id=ONLY\n"));
    assert!(!static_credentials(
        CREDENTIAL
            .replace("synthetic+key/=", "\"quoted\"")
            .as_bytes()
    ));
}

#[test]
fn snapshot_listing_yields_only_full_ids() {
    let id = "c".repeat(64);
    assert_eq!(snapshot_ids(b"[]"), Some(vec![]));
    let one = format!(r#"[{{"id":"{id}","short_id":"cccccccc","tags":["rustiron-op-op_x"]}}]"#);
    assert_eq!(snapshot_ids(one.as_bytes()), Some(vec![id.clone()]));
    for bad in [
        r#"[{"short_id":"cccccccc"}]"#.to_owned(),
        r#"[{"id":"cccccccc"}]"#.to_owned(),
        format!(r#"[{{"id":"{}"}}]"#, "C".repeat(64)),
        r#"{"id":"x"}"#.to_owned(),
        "not json".to_owned(),
    ] {
        assert_eq!(snapshot_ids(bad.as_bytes()), None, "{bad}");
    }
}

/// A clean summary as restic v0.19.1 prints it: `broken_packs` is null.
const CHECK_PASS: &str = r#"{"message_type":"summary","num_errors":0,"broken_packs":null,"suggest_repair_index":false,"suggest_prune":false}"#;

#[test]
fn check_passes_only_a_clean_summary() {
    assert!(check_passed(CHECK_PASS.as_bytes()));
    assert!(check_passed(format!("{CHECK_PASS}\n").as_bytes()));
    assert!(check_passed(CHECK_PASS.replace("null", "[]").as_bytes()));
    assert!(check_passed(
        CHECK_PASS
            .replace("\"suggest_prune\":false", "\"suggest_prune\":true")
            .as_bytes()
    ));
    for bad in [
        CHECK_PASS.replace("\"num_errors\":0", "\"num_errors\":1"),
        CHECK_PASS.replace("null", "[\"0123abcd\"]"),
        CHECK_PASS.replace("\"broken_packs\":null,", ""),
        CHECK_PASS.replace(
            "\"suggest_repair_index\":false",
            "\"suggest_repair_index\":true",
        ),
        CHECK_PASS.replace("\"summary\"", "\"error\""),
        CHECK_PASS.replace(",\"suggest_prune\":false", ""),
        CHECK_PASS.replace('}', ",\"extra\":1}"),
        format!("{CHECK_PASS}\n{CHECK_PASS}"),
        r#"{"message_type":"error","message":"pack 0123: not found"}"#.to_owned(),
        "no errors were found\n".to_owned(),
        String::new(),
    ] {
        assert!(!check_passed(bad.as_bytes()), "{bad}");
    }
}

#[test]
fn the_closed_write_gate_refuses_before_opening_a_session() {
    let opened = std::cell::Cell::new(false);
    let open = || {
        opened.set(true);
        None
    };
    assert_eq!(backup_with(false, "op_w323", backup_sources, open), None);
    assert!(!opened.get(), "the closed gate opened a session");
    // The open gate reaches the session, which refuses here; a bad
    // operation refuses before either.
    assert_eq!(backup_with(true, "op_w323", backup_sources, open), None);
    assert!(opened.get());
    opened.set(false);
    assert_eq!(backup_with(true, "op w323", backup_sources, open), None);
    assert!(!opened.get());
}

#[test]
fn the_product_worker_gate_is_open() {
    // D-029: this module exists only in product builds, and each of them
    // may write capture snapshots.
    assert!(
        std::hint::black_box(PRODUCT_WRITES_ENABLED),
        "the product worker write gate is closed"
    );
}

#[test]
fn reads_take_no_lock_and_the_write_takes_two_connections() {
    let read = global_arguments(
        "s3:https://192.0.2.7:9443/b/sites/rs_x",
        "/proc/self/fd/7",
        "us-east-1",
        Access::Read,
    );
    assert_eq!(
        read,
        [
            "--repo",
            "s3:https://192.0.2.7:9443/b/sites/rs_x",
            "--cacert",
            "/proc/self/fd/7",
            "--no-cache",
            "--no-lock",
            "-o",
            "s3.bucket-lookup=path",
            "-o",
            "s3.region=us-east-1",
            "-o",
            "s3.retries=1",
        ]
    );
    let write = global_arguments("u", "/proc/self/fd/7", "r", Access::Write);
    assert!(!write.contains(&"--no-lock".to_owned()));
    assert!(write.contains(&"--no-cache".to_owned()));
    assert_eq!(write[write.len() - 2..], ["-o", "s3.connections=2"]);
}

#[test]
fn the_backup_command_is_fixed_and_names_only_the_two_sources() {
    let site = SiteId::try_from("w344a".to_owned()).unwrap();
    let (html, dump) = backup_sources(&site);
    assert_eq!(html, "/srv/sites/rs_w344a/html");
    assert_eq!(dump, "/srv/sites/rs_w344a/tmp/rustiron-capture.sql");
    let operation = Id::try_from("op_w356".to_owned()).unwrap();
    assert_eq!(
        backup_arguments(&operation, &html, &dump),
        [
            "backup",
            "--json",
            "--quiet",
            "--host",
            "rustiron-product",
            "--tag",
            "rustiron-op-op_w356",
            "/srv/sites/rs_w344a/html",
            "/srv/sites/rs_w344a/tmp/rustiron-capture.sql",
        ]
    );
}

/// Byte-for-byte summary of restic 0.19.1 `backup --json --quiet` on the
/// lab guest (W356), with a synthetic path set.
const BACKUP_SUMMARY: &str = r#"{"message_type":"summary","files_new":1,"files_changed":0,"files_unmodified":0,"dirs_new":4,"dirs_changed":0,"dirs_unmodified":0,"data_blobs":1,"tree_blobs":5,"data_added":2399,"data_added_packed":2006,"total_files_processed":1,"total_bytes_processed":3,"total_duration":0.739107161,"backup_start":"2026-11-12T15:47:48.195682548-05:00","backup_end":"2026-11-12T15:47:48.934789709-05:00","snapshot_id":"c1baf7a0755123b3980b981b5312815ca7a3aabd30c038636cc2e3889b79cb0b"}"#;
const BACKUP_ID: &str = "c1baf7a0755123b3980b981b5312815ca7a3aabd30c038636cc2e3889b79cb0b";

#[test]
fn only_one_summary_with_exit_0_or_3_names_the_snapshot() {
    let index_id = "a".repeat(64);
    let indexes = |wrote_packs: bool| {
        assert!(wrote_packs);
        WrittenIndexes::parse(&index_id)
    };
    let complete = Written::Complete {
        id: BACKUP_ID.to_owned(),
        files: 1,
        bytes: 3,
        indexes: WrittenIndexes::parse(&index_id).unwrap(),
    };
    assert_eq!(
        backup_result(Some(0), format!("{BACKUP_SUMMARY}\n").as_bytes(), indexes),
        Some(complete)
    );
    assert_eq!(
        backup_result(Some(0), BACKUP_SUMMARY.as_bytes(), indexes)
            .unwrap()
            .line(),
        format!("snapshot {BACKUP_ID} 1 3 {index_id}")
    );
    let partial = backup_result(Some(3), BACKUP_SUMMARY.as_bytes(), |_| {
        panic!("a partial write must not establish an index delta")
    })
    .unwrap();
    assert_eq!(partial, Written::Partial(BACKUP_ID.to_owned()));
    assert_eq!(partial.line(), format!("partial {BACKUP_ID}"));
    for code in [
        None,
        Some(1),
        Some(2),
        Some(10),
        Some(11),
        Some(12),
        Some(130),
    ] {
        assert_eq!(
            backup_result(code, BACKUP_SUMMARY.as_bytes(), indexes),
            None,
            "{code:?}"
        );
    }
    for bad in [
        String::new(),
        format!("{BACKUP_SUMMARY}\n{BACKUP_SUMMARY}"),
        format!("{{\"message_type\":\"status\"}}\n{BACKUP_SUMMARY}"),
        BACKUP_SUMMARY.replace("\"summary\"", "\"status\""),
        BACKUP_SUMMARY.replace(BACKUP_ID, &BACKUP_ID.to_uppercase()),
        BACKUP_SUMMARY.replace(BACKUP_ID, &BACKUP_ID[..63]),
        BACKUP_SUMMARY.replace(",\"total_files_processed\":1", ""),
        BACKUP_SUMMARY.replace('}', ",\"dry_run\":false}"),
        BACKUP_SUMMARY.replace(
            "\"total_bytes_processed\":3",
            "\"total_bytes_processed\":-3",
        ),
        r#"{"message_type":"exit_error","code":1,"message":"Fatal"}"#.to_owned(),
    ] {
        assert_eq!(
            backup_result(Some(0), bad.as_bytes(), indexes),
            None,
            "{bad}"
        );
    }
}

#[test]
fn a_failed_after_listing_preserves_the_unverified_snapshot_id() {
    let result = backup_result(Some(0), BACKUP_SUMMARY.as_bytes(), |_| None).unwrap();
    assert_eq!(result, Written::IndexUnverified(BACKUP_ID.to_owned()));
    assert_eq!(result.line(), format!("index-unverified {BACKUP_ID}"));
}

#[test]
fn the_probe_restore_command_is_fixed_and_writes_only_the_sandbox_target() {
    // D-031 (W373).
    let id = "a".repeat(64);
    let target = "/srv/restore-probes/rp_0a9fbc/tmp/restore";
    assert_eq!(
        restore_arguments(&id, target).unwrap(),
        [
            "restore",
            "--quiet",
            "--exclude-xattr=security.*",
            "--target=/srv/restore-probes/rp_0a9fbc/tmp/restore",
            id.as_str(),
        ]
    );
    assert_eq!(
        stats_arguments(&id).unwrap(),
        ["stats", "--json", "--mode", "restore-size", id.as_str()]
    );
    for bad in ["a".repeat(63), "A".repeat(64), "latest".to_owned()] {
        assert_eq!(restore_arguments(&bad, target), None, "{bad}");
        assert_eq!(stats_arguments(&bad), None, "{bad}");
    }
    // The worker refuses a name that is not a journaled probe account
    // before it looks at the file system.
    for probe in ["rs_w373a", "rp_0A9FBC", "rp_..", ""] {
        assert_eq!(probe_sandbox(probe), None, "{probe}");
    }
    // W499: likewise a name that is not a site account for a clone.
    for account in ["rp_0a9fbc", "rs_", "rs_../x", "stage9", ""] {
        assert_eq!(clone_sandbox(account), None, "{account}");
    }
}

#[test]
fn only_one_stats_object_gives_the_restore_size() {
    // Byte-for-byte restic 0.19.1 `stats --json --mode restore-size`.
    let line = r#"{"total_size":110183745,"total_file_count":4258,"snapshots_count":1}"#;
    assert_eq!(restore_stats(line.as_bytes()), Some((110_183_745, 4258)));
    assert_eq!(
        restore_stats(format!("{line}\n").as_bytes()),
        Some((110_183_745, 4258))
    );
    for bad in [
        String::new(),
        format!("{line}\n{line}"),
        r#"{"total_size":1}"#.to_owned(),
        r#"{"total_file_count":1}"#.to_owned(),
        r#"{"total_size":-1,"total_file_count":1}"#.to_owned(),
        r#"{"total_size":"1","total_file_count":1}"#.to_owned(),
        "not json".to_owned(),
    ] {
        assert_eq!(restore_stats(bad.as_bytes()), None, "{bad}");
    }
}

#[test]
fn the_sandbox_must_be_the_callers_own_directory_without_a_restore() {
    let uid = rustix::process::getuid().as_raw();
    let base = std::env::temp_dir().join(format!("ri-w373-sandbox-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let tmp = base.join("tmp");
    std::fs::create_dir_all(&tmp).unwrap();
    for name in ["restore", "clone"] {
        assert!(sandbox_ready(&tmp, uid, name));
        // Another owner refuses.
        assert!(!sandbox_ready(&tmp, uid.wrapping_add(1), name));
        // A restore target that exists refuses, even a dangling link.
        std::os::unix::fs::symlink("/nonexistent", tmp.join(name)).unwrap();
        assert!(!sandbox_ready(&tmp, uid, name));
        std::fs::remove_file(tmp.join(name)).unwrap();
        std::fs::create_dir(tmp.join(name)).unwrap();
        assert!(!sandbox_ready(&tmp, uid, name));
        // A link in place of the sandbox directory refuses.
        let link = base.join("link");
        std::os::unix::fs::symlink(&tmp, &link).unwrap();
        std::fs::remove_dir(tmp.join(name)).unwrap();
        assert!(sandbox_ready(&tmp, uid, name));
        assert!(!sandbox_ready(&link, uid, name));
        assert!(!sandbox_ready(&base.join("missing"), uid, name));
        std::fs::remove_file(&link).unwrap();
    }
    std::fs::remove_dir_all(&base).unwrap();
}

#[test]
fn the_manifest_dump_names_one_full_snapshot() {
    let id = "a".repeat(64);
    assert_eq!(
        dump_arguments(&id).unwrap(),
        ["dump", "--archive", "tar", id.as_str(), "/"]
    );
    for bad in [
        "a".repeat(63),
        "A".repeat(64),
        format!("{id} "),
        "latest".to_owned(),
    ] {
        assert_eq!(dump_arguments(&bad), None, "{bad}");
    }
}

#[test]
fn a_missing_or_linked_source_refuses_the_write() {
    let directory =
        std::env::temp_dir().join(format!("rustiron-w356-sources-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(directory.join("html")).unwrap();
    let html = directory.join("html");
    let dump = directory.join("dump.sql");
    let (html, dump) = (html.to_str().unwrap(), dump.to_str().unwrap());
    assert!(!sources_present(html, dump), "missing dump");
    std::fs::write(dump, b"-- dump\n").unwrap();
    assert!(sources_present(html, dump));
    std::fs::hard_link(dump, directory.join("second")).unwrap();
    assert!(!sources_present(html, dump), "second link");
    std::fs::remove_file(directory.join("second")).unwrap();
    let link = directory.join("link");
    std::os::unix::fs::symlink(directory.join("html"), &link).unwrap();
    assert!(
        !sources_present(link.to_str().unwrap(), dump),
        "linked web root"
    );
    assert!(!sources_present(dump, dump), "file as web root");
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn config_requires_the_exact_id_and_supported_shape() {
    let id = "a".repeat(64);
    let expected = Sha256Digest::try_from(id.clone()).unwrap();
    let config = format!(r#"{{"version":2,"id":"{id}","chunker_polynomial":"3da3358b4dc173"}}"#);
    assert!(matches_config(config.as_bytes(), &expected));
    for bad in [
        config.replace(&id, &"b".repeat(64)),
        config.replace("\"version\":2", "\"version\":3"),
        config.replace("\"version\":2", "\"version\":2,\"version\":2"),
        format!("{config}{{}}"),
    ] {
        assert!(!matches_config(bad.as_bytes(), &expected));
    }
}

#[test]
fn snapshot_seals_the_bytes_passed_to_the_child() {
    let mut sealed = snapshot(b"synthetic").unwrap();
    assert_eq!(
        sealed.write_all(b"replacement").unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    assert_eq!(std::fs::read(fd_path(&sealed)).unwrap(), b"synthetic");
}

/// A fake `curl` in a fresh directory: it records its argv, the config
/// file it was given, and its open memfds, then prints `response` and
/// exits with `status`.
fn fake_curl(name: &str, response: &str, status: u8) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let directory =
        std::env::temp_dir().join(format!("rustiron-w334-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir(&directory).unwrap();
    std::fs::write(directory.join("response"), response).unwrap();
    let program = directory.join("curl");
    std::fs::write(
            &program,
            format!(
                "#!/bin/sh\nd={0}\nprintf '%s\\n' \"$@\" > \"$d/argv\"\n/usr/bin/cat \"$3\" > \"$d/config\"\n/usr/bin/ls -l /proc/$$/fd > \"$d/fds\"\n/usr/bin/cat \"$d/response\"\nexit {status}\n",
                directory.display()
            ),
        )
        .unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
    program
}

/// W466: the fake curl is a script this test just wrote. Another test
/// thread may fork while its write handle is open, and the exec then
/// fails with ETXTBSY; a few retries make the harness stable. A real
/// failure fails every attempt. W523: the HEAD test retries too.
fn curl_retrying(
    program: &str,
    ca: &File,
    aws: &File,
    region: &str,
    urls: &[String],
    head: bool,
) -> Option<Vec<u8>> {
    for _ in 0..5 {
        if let Some(output) = curl_with(program, ca, aws, region, urls, head) {
            return Some(output);
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    None
}

fn get_batch(
    program: &str,
    ca: &File,
    aws: &File,
    region: &str,
    urls: &[String],
) -> Option<Vec<Element>> {
    s3::batch(
        &curl_retrying(program, ca, aws, region, urls, false)?,
        urls.len(),
    )
}

/// W391: the HEAD batch sends `--head`, pairs each URL with an
/// `output` line, and returns the write-out lines unparsed.
#[test]
fn the_head_batch_sends_each_body_to_dev_null() {
    let line = "200 v1 COMPLIANCE 2026-12-13T17:42:56Z\n";
    let program = fake_curl("head", line, 0);
    let directory = program.parent().unwrap();
    let ca = snapshot(b"synthetic CA").unwrap();
    let aws = snapshot(CREDENTIAL.as_bytes()).unwrap();
    let urls = ["https://198.51.100.23/store/sites/rs_a/snapshots/ab".to_owned()];
    let output = curl_retrying(
        program.to_str().unwrap(),
        &ca,
        &aws,
        "lab-east-2",
        &urls,
        true,
    )
    .unwrap();
    assert_eq!(output, line.as_bytes());
    let argv = std::fs::read_to_string(directory.join("argv")).unwrap();
    assert!(argv.ends_with("\n--head\n"), "{argv}");
    assert_eq!(
        std::fs::read_to_string(directory.join("config")).unwrap(),
        format!(
            "user = \"SYNTHETIC_W313:synthetic+key/=\"\nurl = \"{}\"\noutput = \"/dev/null\"\n",
            urls[0]
        )
    );
    std::fs::remove_dir_all(directory).unwrap();
}

const VERSIONING: &str =
    "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>";
const LOCK: &str = "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>30</Days></DefaultRetention></Rule></ObjectLockConfiguration>";

#[test]
fn curl_gets_the_key_pair_only_in_its_sealed_config() {
    let program = fake_curl("pass", &format!("{VERSIONING}\n200\n{LOCK}\n200\n"), 0);
    let directory = program.parent().unwrap();
    let ca = snapshot(b"synthetic CA").unwrap();
    let aws = snapshot(CREDENTIAL.as_bytes()).unwrap();
    let password = snapshot(b"synthetic password").unwrap();
    let urls = [
        "https://198.51.100.23/store?versioning".to_owned(),
        "https://198.51.100.23/store?object-lock".to_owned(),
    ];
    let documents = get_batch(program.to_str().unwrap(), &ca, &aws, "lab-east-2", &urls).unwrap();
    assert!(s3::bucket_passes(&documents[0], &documents[1], 30));

    let argv = std::fs::read_to_string(directory.join("argv")).unwrap();
    assert!(argv.starts_with("-q\n-K\n/proc/self/fd/"), "{argv}");
    assert!(argv.contains("\n--aws-sigv4\naws:amz:lab-east-2:s3\n"));
    assert!(!argv.contains("SYNTHETIC_W313") && !argv.contains("synthetic+key"));
    assert!(!argv.contains("https://"));
    assert_eq!(
        std::fs::read_to_string(directory.join("config")).unwrap(),
        format!(
            "user = \"SYNTHETIC_W313:synthetic+key/=\"\nurl = \"{}\"\nurl = \"{}\"\n",
            urls[0], urls[1]
        )
    );
    // The CA and the config reach curl; the password and the credential
    // file stay close-on-exec. (Parallel tests may add their own.)
    let fds = std::fs::read_to_string(directory.join("fds")).unwrap();
    let inherited = |fd: String| fds.contains(&format!(" {fd} -> /memfd:rustiron-repo-input"));
    let config = argv
        .lines()
        .nth(2)
        .unwrap()
        .trim_start_matches("/proc/self/fd/");
    assert!(inherited(config.to_owned()), "{fds}");
    assert!(inherited(ca.as_raw_fd().to_string()), "{fds}");
    assert!(!inherited(aws.as_raw_fd().to_string()), "{fds}");
    assert!(!inherited(password.as_raw_fd().to_string()), "{fds}");
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn a_failed_or_short_curl_batch_refuses() {
    let ca = snapshot(b"synthetic CA").unwrap();
    let aws = snapshot(CREDENTIAL.as_bytes()).unwrap();
    let urls = [
        "https://198.51.100.23/store?versioning".to_owned(),
        "https://198.51.100.23/store?object-lock".to_owned(),
    ];
    for (name, response, status) in [
        ("exit", format!("{VERSIONING}\n200\n{LOCK}\n200\n"), 22),
        ("status", format!("{VERSIONING}\n200\n\n403\n"), 0),
        ("short", format!("{VERSIONING}\n200\n"), 0),
    ] {
        let program = fake_curl(name, &response, status);
        assert!(
            get_batch(program.to_str().unwrap(), &ca, &aws, "lab-east-2", &urls).is_none(),
            "{name}"
        );
        std::fs::remove_dir_all(program.parent().unwrap()).unwrap();
    }
    let program = fake_curl("region", "", 0);
    assert!(get_batch(program.to_str().unwrap(), &ca, &aws, "Bad Region", &urls).is_none());
    assert!(
        !program.parent().unwrap().join("argv").exists(),
        "refused before spawn"
    );
    std::fs::remove_dir_all(program.parent().unwrap()).unwrap();
}

#[test]
fn stdout_collection_refuses_overflow_and_deadline() {
    let mut oversized = Command::new("/usr/bin/head")
        .args(["-c", "4097", "/dev/zero"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    assert!(
        read_output(
            &mut oversized,
            Instant::now() + Duration::from_secs(2),
            MAX_CONFIG_BYTES
        )
        .is_none()
    );
    oversized.wait().unwrap();

    let mut stalled = Command::new("/usr/bin/sleep")
        .arg("10")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    assert!(
        read_output(
            &mut stalled,
            Instant::now() + Duration::from_millis(50),
            MAX_CONFIG_BYTES
        )
        .is_none()
    );
    assert!(stalled.try_wait().unwrap().is_none());
    stalled.kill().unwrap();
    stalled.wait().unwrap();
}
