use super::*;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::PathBuf;

const BYTES: &[u8] = b"synthetic export archive bytes";

/// D-069 (W478): the report's moved files, only in the asset's shapes.
#[test]
fn moved_files_take_only_the_asset_shapes() {
    let sha = "a".repeat(64);
    let report = |names: &[&str]| {
        let paths: Vec<_> = names
            .iter()
            .map(|name| serde_json::json!({"name": name, "sha256": sha}))
            .collect();
        serde_json::json!({ "paths": paths })
    };
    let moved = moved_files(&report(&[
        ".htaccess",
        ".user.ini",
        "wp-content/firewall.php",
    ]))
    .expect("asset shapes");
    assert_eq!(moved.len(), 3);
    assert_eq!(
        (moved[0].folder, moved[0].name.as_str()),
        (None, ".htaccess")
    );
    assert_eq!(
        (moved[2].folder, moved[2].name.as_str()),
        (Some("wp-content"), "firewall.php")
    );
    assert_eq!(moved_files(&report(&[])), Some(Vec::new()));
    for bad in [
        &["wp-config.php"][..],
        &["../x.php"],
        &["wp-content/../x.php"],
        &["wp-content/plugins/x.php"],
        &["wp-content/.hidden.php"],
        &["wp-content/x.txt"],
        &[".htaccess", ".htaccess"],
    ] {
        assert_eq!(moved_files(&report(bad)), None, "{bad:?}");
    }
    assert_eq!(moved_files(&serde_json::json!({})), None, "no list");
    assert_eq!(
        moved_files(&serde_json::json!({"paths": [{"name": ".htaccess", "sha256": "x"}]})),
        None,
        "not a digest"
    );
    let many: Vec<String> = (0..=MAX_PATH_FILES)
        .map(|i| format!("wp-content/f{i}.php"))
        .collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    assert_eq!(moved_files(&report(&many)), None, "too many");
    let host = Hostname::try_from("blog1.example.test".to_owned()).unwrap();
    assert_eq!(
        source_docroot(&host),
        "/home/blog1.example.test/public_html"
    );
}

struct Intake(PathBuf);

impl Intake {
    fn new() -> Self {
        let mut random = [0; 8];
        rustix::rand::getrandom(&mut random, rustix::rand::GetRandomFlags::empty()).unwrap();
        let base = std::env::temp_dir().join(format!(
            "ri-intake-{}-{}",
            std::process::id(),
            u64::from_ne_bytes(random)
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&base)
            .unwrap();
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(base.join("blog1"))
            .unwrap();
        let intake = Self(base);
        intake.write(BYTES, 0o600);
        intake
    }

    fn archive(&self) -> PathBuf {
        self.0.join("blog1").join(ARCHIVE)
    }

    fn write(&self, bytes: &[u8], mode: u32) {
        let _ = std::fs::remove_file(self.archive());
        std::fs::write(self.archive(), bytes).unwrap();
        std::fs::set_permissions(self.archive(), std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn run(&self, site: &str, expected: &Sha256Digest, max: u64) -> Result<OwnedFd, ExecutorError> {
        intake(
            &self.0,
            rustix::process::getuid().as_raw(),
            &SiteId::try_from(site.to_owned()).unwrap(),
            expected,
            max,
        )
    }
}

impl Drop for Intake {
    fn drop(&mut self) {
        let _ =
            std::fs::set_permissions(self.0.join("blog1"), std::fs::Permissions::from_mode(0o700));
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

fn digest(bytes: &[u8]) -> Sha256Digest {
    Sha256Digest::from_bytes(Sha256::digest(bytes).into())
}

fn remove(intake: &Intake, expected: &Sha256Digest) -> Result<(), ExecutorError> {
    remove_intake(
        &intake.0,
        rustix::process::getuid().as_raw(),
        &SiteId::try_from("blog1".to_owned()).unwrap(),
        expected,
    )
}

/// W459 (D-057): the signed archive and its folder go; a repeat is fine.
#[test]
fn the_scrub_removes_the_signed_intake_archive_and_its_folder() {
    let intake = Intake::new();
    remove(&intake, &digest(BYTES)).unwrap();
    assert!(!intake.0.join("blog1").exists());
    remove(&intake, &digest(BYTES)).unwrap();
    // An empty folder without an archive is removed too.
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(intake.0.join("blog1"))
        .unwrap();
    remove(&intake, &digest(BYTES)).unwrap();
    assert!(!intake.0.join("blog1").exists());
}

#[test]
fn the_scrub_keeps_another_archive_a_link_or_extra_files() {
    let intake = Intake::new();
    assert_eq!(
        remove(&intake, &digest(b"other bytes")).err(),
        Some(ExecutorError::PreconditionChanged)
    );
    assert!(intake.archive().exists(), "another digest");
    let link = intake.0.join("second-link");
    std::fs::hard_link(intake.archive(), &link).unwrap();
    assert_eq!(
        remove(&intake, &digest(BYTES)).err(),
        Some(ExecutorError::AccessDenied)
    );
    assert!(intake.archive().exists(), "a second hard link");
    std::fs::remove_file(&link).unwrap();
    std::fs::remove_file(intake.archive()).unwrap();
    std::os::unix::fs::symlink("/etc/passwd", intake.archive()).unwrap();
    assert_eq!(
        remove(&intake, &digest(BYTES)).err(),
        Some(ExecutorError::AccessDenied)
    );
    std::fs::remove_file(intake.archive()).unwrap();
    intake.write(BYTES, 0o600);
    std::fs::write(intake.0.join("blog1").join("note"), b"x").unwrap();
    assert_eq!(
        remove(&intake, &digest(BYTES)).err(),
        Some(ExecutorError::PreconditionChanged),
        "another file in the folder"
    );
    assert!(intake.0.join("blog1").join("note").exists());
}

#[test]
fn the_signed_archive_is_returned_rewound() {
    let intake = Intake::new();
    let fd = intake.run("blog1", &digest(BYTES), 1024).unwrap();
    let mut read = Vec::new();
    std::io::Read::read_to_end(&mut std::fs::File::from(fd), &mut read).unwrap();
    assert_eq!(read, BYTES);
}

#[test]
fn another_archive_or_size_is_a_changed_precondition() {
    let intake = Intake::new();
    assert_eq!(
        intake.run("blog1", &digest(b"other bytes"), 1024).err(),
        Some(ExecutorError::PreconditionChanged),
        "another digest"
    );
    assert_eq!(
        intake
            .run("blog1", &digest(BYTES), BYTES.len() as u64 - 1)
            .err(),
        Some(ExecutorError::PreconditionChanged),
        "over the size bound"
    );
    intake.write(b"", 0o600);
    assert_eq!(
        intake.run("blog1", &digest(b""), 1024).err(),
        Some(ExecutorError::PreconditionChanged),
        "an empty archive"
    );
    std::fs::remove_file(intake.archive()).unwrap();
    assert_eq!(
        intake.run("blog1", &digest(BYTES), 1024).err(),
        Some(ExecutorError::PreconditionChanged),
        "no archive"
    );
    assert_eq!(
        intake.run("blog2", &digest(BYTES), 1024).err(),
        Some(ExecutorError::AccessDenied),
        "another site's folder does not exist"
    );
}

#[test]
fn the_copy_is_site_owned_private_and_checked_while_copied() {
    let intake = Intake::new();
    let uid = rustix::process::getuid().as_raw();
    let fd = intake.run("blog1", &digest(BYTES), 1024).unwrap();
    let tmp_path = intake.0.join("tmp");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&tmp_path)
        .unwrap();
    let tmp = crate::files::open_trusted_directory(&tmp_path, uid).unwrap();
    copy_archive(&fd, &tmp, uid, &digest(BYTES), 1024).unwrap();
    let copy = tmp_path.join(COPY);
    assert_eq!(std::fs::read(&copy).unwrap(), BYTES);
    let meta = std::fs::symlink_metadata(&copy).unwrap();
    assert_eq!(std::os::unix::fs::MetadataExt::mode(&meta) & 0o7777, 0o600);
    assert_eq!(
        copy_archive(&fd, &tmp, uid, &digest(BYTES), 1024).err(),
        Some(ExecutorError::StepFailed),
        "an existing copy is never replaced"
    );
    std::fs::remove_file(&copy).unwrap();
    assert_eq!(
        copy_archive(&fd, &tmp, uid, &digest(b"other"), 1024).err(),
        Some(ExecutorError::StepFailed),
        "another digest"
    );
    assert!(!copy.exists(), "a failed copy is removed");
    assert_eq!(
        copy_archive(&fd, &tmp, uid, &digest(BYTES), 4).err(),
        Some(ExecutorError::StepFailed),
        "over the bound"
    );
    assert!(!copy.exists());
}

fn observation() -> ExportObservation {
    serde_json::from_value(serde_json::json!({
            "schema_version": 1, "status": "complete", "reason": null,
            "hostname": "blog1.example.test", "aliases": [], "child_domains": 0,
            "files": {"entries": 10, "bytes": 100, "manifest_sha256": "d".repeat(64), "unsafe_entries": 0},
            "uploads": {"files": 1, "bytes": 1},
            "databases": [{"bytes": 50, "charset": "utf8mb4", "collation": "utf8mb4_unicode_ci"}],
            "php_version": "8.2", "site_url": null, "home_url": null, "tls": "none",
            "credentials": {"database_users": 1, "panel_users": 1, "api_tokens": 0},
            "dns_records": 0, "mail_accounts": 0
        }))
        .unwrap()
}

fn facts() -> ImportFacts {
    ImportFacts {
        archive_sha256: digest(BYTES),
        manifest_sha256: Sha256Digest::try_from("d".repeat(64)).unwrap(),
        file_entries: 10,
        file_bytes: 100,
        dump_bytes: 50,
        target_php: rustiron_contracts::migration::PhpVersion::try_from("8.2".to_owned()).unwrap(),
        source_hostname: None,
        alias_hostname: None,
    }
}

#[test]
fn an_observation_must_match_every_signed_fact() {
    let host = Hostname::try_from("blog1.example.test".to_owned()).unwrap();
    assert_eq!(observation_mismatch(&observation(), &facts(), &host), None);
    let changed = |edit: &dyn Fn(&mut serde_json::Value)| {
        let mut value = serde_json::to_value(observation()).unwrap();
        edit(&mut value);
        let observation: ExportObservation = serde_json::from_value(value).unwrap();
        observation_mismatch(&observation, &facts(), &host)
    };
    for (want, edit) in [
        (
            "manifest",
            &(|v: &mut serde_json::Value| v["files"]["manifest_sha256"] = "e".repeat(64).into())
                as &dyn Fn(&mut serde_json::Value),
        ),
        ("file count or bytes", &|v: &mut serde_json::Value| {
            v["files"]["entries"] = 11.into()
        }),
        ("file count or bytes", &|v: &mut serde_json::Value| {
            v["files"]["bytes"] = 101.into()
        }),
        ("unsafe entries", &|v: &mut serde_json::Value| {
            v["files"]["unsafe_entries"] = 1.into()
        }),
        ("database dump", &|v: &mut serde_json::Value| {
            v["databases"][0]["bytes"] = 51.into()
        }),
        ("database dump", &|v: &mut serde_json::Value| {
            v["databases"] = serde_json::Value::Null
        }),
        ("database dump", &|v: &mut serde_json::Value| {
            let dump = v["databases"][0].clone();
            v["databases"] = serde_json::json!([dump.clone(), dump]);
        }),
        ("hostname", &|v: &mut serde_json::Value| {
            v["hostname"] = "blog2.example.test".into()
        }),
        ("hostname", &|v: &mut serde_json::Value| {
            v["hostname"] = serde_json::Value::Null
        }),
        ("files unknown", &|v: &mut serde_json::Value| {
            v["files"] = serde_json::Value::Null
        }),
    ] {
        assert_eq!(changed(edit), Some(want), "{want}");
    }
    let stopped = ExportObservation::stopped(
        ExportStatus::Limit,
        rustiron_contracts::migration::ExportReason::Entries,
    );
    assert_eq!(
        observation_mismatch(&stopped, &facts(), &host),
        Some("report not complete")
    );
}

/// D-070: a renamed import checks the export and the document root
/// against the source hostname, and sends both names to the asset.
#[test]
fn a_renamed_import_uses_the_source_hostname_for_the_export() {
    let target = Hostname::try_from("copy.example.net".to_owned()).unwrap();
    let source = Hostname::try_from("blog1.example.test".to_owned()).unwrap();
    let renamed = ImportFacts {
        source_hostname: Some(source.clone()),
        ..facts()
    };
    assert_eq!(renamed.source_or(&target), &source);
    assert_eq!(facts().source_or(&target), &target);
    assert_eq!(
        observation_mismatch(&observation(), &renamed, renamed.source_or(&target)),
        None
    );
    assert_eq!(
        observation_mismatch(&observation(), &facts(), facts().source_or(&target)),
        Some("hostname")
    );
    assert_eq!(
        source_docroot(renamed.source_or(&target)),
        "/home/blog1.example.test/public_html"
    );
    assert_eq!(
        urls_input(&source, &target),
        "blog1.example.test\ncopy.example.net\n"
    );
}

/// D-070: only the fixed success report passes; a refusal, a missing or
/// extra field, or a non-count fails the step.
#[test]
fn the_hostname_change_report_must_be_the_fixed_success() {
    let good = serde_json::json!({
        "ok": true, "reason": null, "tables": 12, "columns": 30, "rows": 818,
        "values": 818, "serialized": 4, "unparsed": 0, "caches": 16
    });
    assert!(urls_report_ok(&good));
    let mut cases = vec![
        serde_json::json!({"ok": false, "reason": "database"}),
        serde_json::json!({"ok": false, "reason": "input"}),
    ];
    for (field, value) in [
        ("ok", serde_json::json!(1)),
        ("reason", serde_json::json!("x")),
        ("rows", serde_json::json!(-1)),
        ("rows", serde_json::json!("818")),
        ("extra", serde_json::json!(0)),
    ] {
        let mut bad = good.clone();
        bad[field] = value;
        cases.push(bad);
    }
    let mut missing = good;
    missing.as_object_mut().unwrap().remove("unparsed");
    cases.push(missing);
    for bad in cases {
        assert!(!urls_report_ok(&bad), "{bad}");
    }
}

#[test]
fn the_import_verify_report_must_name_exactly_this_site() {
    let host = Hostname::try_from("blog1.example.test".to_owned()).unwrap();
    let good = serde_json::json!({
        "user": "rs_blog1", "context": "system_u:system_r:rustiron_php_t:s0:c201",
        "database": "rs_blog1", "db_user": "rs_blog1@localhost", "tables": 12,
        "siteurl": "https://blog1.example.test", "wp_config": true,
        "can_write_html": false, "reads_other_sites": {"rs_other": false}
    });
    let check =
        |value: &serde_json::Value| import_verify_matches(value, "rs_blog1", "s0:c201", &host);
    assert!(check(&good));
    let mut first = good.clone();
    first["reads_other_sites"] = serde_json::json!([]);
    assert!(check(&first), "the first site sees no other site");
    let mut slash = good.clone();
    slash["siteurl"] = "http://blog1.example.test/".into();
    assert!(check(&slash));
    for (member, value) in [
        ("user", serde_json::json!("rs_other")),
        (
            "context",
            serde_json::json!("system_u:system_r:rustiron_php_t:s0:c202"),
        ),
        ("database", serde_json::json!("rs_other")),
        ("db_user", serde_json::json!("root@localhost")),
        ("tables", serde_json::json!(0)),
        ("siteurl", serde_json::json!("https://other.example.test")),
        (
            "siteurl",
            serde_json::json!("https://blog1.example.test/sub"),
        ),
        ("siteurl", serde_json::Value::Null),
        ("wp_config", serde_json::json!(false)),
        ("can_write_html", serde_json::json!(true)),
        ("reads_other_sites", serde_json::json!({"rs_other": true})),
        ("reads_other_sites", serde_json::json!(["rs_other"])),
    ] {
        let mut changed = good.clone();
        changed[member] = value.clone();
        assert!(!check(&changed), "{member} = {value}");
    }
}

/// D-074: a static import's export holds no dump, and a WordPress
/// import's export holds exactly its one dump.
#[test]
fn a_static_import_accepts_only_an_export_without_a_dump() {
    let host = Hostname::try_from("blog1.example.test".to_owned()).unwrap();
    let static_facts = ImportFacts {
        dump_bytes: 0,
        ..facts()
    };
    let mut value = serde_json::to_value(observation()).unwrap();
    value["databases"] = serde_json::json!([]);
    let without: ExportObservation = serde_json::from_value(value).unwrap();
    assert_eq!(observation_mismatch(&without, &static_facts, &host), None);
    assert_eq!(
        observation_mismatch(&observation(), &static_facts, &host),
        Some("database dump")
    );
    assert_eq!(
        observation_mismatch(&without, &facts(), &host),
        Some("database dump")
    );
    assert!(is_dump_name(b"blog_wp.sql") && is_dump_name(b"X.SQL"));
    assert!(is_dump_name(b"a.sql.gz"));
    assert!(!is_dump_name(b".sql") && !is_dump_name(b"meta.xml"));
}

#[test]
fn a_signed_alias_must_match_the_only_observed_alias() {
    let host = Hostname::try_from("blog1.example.test".to_owned()).unwrap();
    let alias = Hostname::try_from("alias.example.test".to_owned()).unwrap();
    let facts = ImportFacts {
        dump_bytes: 0,
        alias_hostname: Some(alias.clone()),
        ..facts()
    };
    let mut report = observation();
    report.databases = Some(Vec::new());
    report.aliases = None;
    assert_eq!(
        observation_mismatch(&report, &facts, &host),
        Some("alias hostname")
    );
    report.aliases = Some(vec![alias.clone(), host.clone()]);
    assert_eq!(
        observation_mismatch(&report, &facts, &host),
        Some("alias hostname")
    );
    report.aliases = Some(vec![alias]);
    assert_eq!(observation_mismatch(&report, &facts, &host), None);
}

/// D-074: the static Verify report: an empty own database, no WordPress.
#[test]
fn the_static_verify_report_has_no_wordpress_and_an_empty_database() {
    let good = serde_json::json!({
        "user": "rs_blog1", "context": "system_u:system_r:rustiron_php_t:s0:c201",
        "database": "rs_blog1", "db_user": "rs_blog1@localhost", "tables": 0,
        "siteurl": null, "wp_config": false,
        "can_write_html": false, "reads_other_sites": []
    });
    assert!(static_verify_matches(&good, "rs_blog1", "s0:c201"));
    for (member, value) in [
        ("tables", serde_json::json!(3)),
        ("siteurl", serde_json::json!("https://blog1.example.test")),
        ("wp_config", serde_json::json!(true)),
        ("can_write_html", serde_json::json!(true)),
        ("user", serde_json::json!("rs_other")),
        ("reads_other_sites", serde_json::json!({"rs_other": true})),
    ] {
        let mut changed = good.clone();
        changed[member] = value.clone();
        assert!(
            !static_verify_matches(&changed, "rs_blog1", "s0:c201"),
            "{member} = {value}"
        );
    }
}

#[test]
fn an_exposed_linked_or_special_archive_is_refused() {
    let intake = Intake::new();
    intake.write(BYTES, 0o640);
    assert_eq!(
        intake.run("blog1", &digest(BYTES), 1024).err(),
        Some(ExecutorError::AccessDenied),
        "group-readable"
    );

    let intake = Intake::new();
    std::fs::write(intake.0.join("elsewhere"), BYTES).unwrap();
    std::fs::remove_file(intake.archive()).unwrap();
    std::os::unix::fs::symlink(intake.0.join("elsewhere"), intake.archive()).unwrap();
    assert_eq!(
        intake.run("blog1", &digest(BYTES), 1024).err(),
        Some(ExecutorError::AccessDenied),
        "a symlink"
    );

    let intake = Intake::new();
    std::fs::hard_link(intake.archive(), intake.0.join("second")).unwrap();
    assert_eq!(
        intake.run("blog1", &digest(BYTES), 1024).err(),
        Some(ExecutorError::AccessDenied),
        "a second link"
    );

    let intake = Intake::new();
    std::fs::remove_file(intake.archive()).unwrap();
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(intake.archive())
        .unwrap();
    assert_eq!(
        intake.run("blog1", &digest(BYTES), 1024).err(),
        Some(ExecutorError::AccessDenied),
        "a folder"
    );
    std::fs::remove_dir(intake.archive()).unwrap();

    let intake = Intake::new();
    std::fs::set_permissions(
        intake.0.join("blog1"),
        std::fs::Permissions::from_mode(0o750),
    )
    .unwrap();
    assert_eq!(
        intake.run("blog1", &digest(BYTES), 1024).err(),
        Some(ExecutorError::AccessDenied),
        "a group-readable site folder"
    );

    let intake = Intake::new();
    std::fs::set_permissions(&intake.0, std::fs::Permissions::from_mode(0o750)).unwrap();
    assert_eq!(
        intake.run("blog1", &digest(BYTES), 1024).err(),
        Some(ExecutorError::AccessDenied),
        "a group-readable intake folder"
    );
}
