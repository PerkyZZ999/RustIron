//! W849 (item 79): the unit tests of `app_site`.

use super::*;
use rustiron_contracts::approval::ProxyRoute;
use rustiron_journal::ProxyFacts;
use std::os::unix::fs::PermissionsExt;

fn sample_facts() -> AppFacts {
    AppFacts {
        runtime: AppRuntime::Node22V1,
        port: 43187,
        entrypoint: "dist/server/entry.mjs".to_owned(),
        worker_entrypoint: Some("dist/worker.mjs".to_owned()),
        health_path: "/health".to_owned(),
        env_keys: vec!["EMDASH_SITE_URL".to_owned()],
        memory_max_mib: 512,
        tasks_max: 64,
        quota_mib: 2048,
        routes: ProxyFacts {
            routes: vec![ProxyRoute {
                prefix: "/".to_owned(),
                port: 43187,
            }],
            websockets: Vec::new(),
        },
    }
}

#[test]
fn dropin_renders_bound_port_limits_and_pinned_binary() {
    let facts = sample_facts();
    let root = Path::new("/srv/sites/rs_emdash1");
    let app = render_app_dropin(
        root,
        &facts,
        "/usr/bin/node",
        "s0:c233",
        AppDatabase::Sqlite,
    );
    assert!(app.contains("SELinuxContext=system_u:system_r:rustiron_app_t:s0:c233"));
    assert!(app.contains("PORT=43187 HOST=127.0.0.1 NODE_ENV=production"));
    assert!(app.contains("MemoryMax=512M"));
    assert!(app.contains("TasksMax=64"));
    assert!(app.contains(
        "ExecStart=/usr/bin/node --env-file-if-exists=/srv/sites/rs_emdash1/private/app.env /srv/sites/rs_emdash1/current/dist/server/entry.mjs"
    ));
    let worker = render_worker_dropin(
        root,
        &facts,
        "dist/worker.mjs",
        "/usr/bin/node",
        "s0:c233",
        AppDatabase::Sqlite,
    );
    assert!(worker.contains("SELinuxContext=system_u:system_r:rustiron_app_t:s0:c233"));
    assert!(!worker.contains("PORT="));
    assert!(worker.contains(
        "ExecStart=/usr/bin/node --env-file-if-exists=/srv/sites/rs_emdash1/private/app.env /srv/sites/rs_emdash1/current/dist/worker.mjs"
    ));
    let mut bun_facts = sample_facts();
    bun_facts.runtime = AppRuntime::Bun1V1;
    let bun_app = render_app_dropin(
        root,
        &bun_facts,
        "/usr/local/bin/bun",
        "s0:c234",
        AppDatabase::None,
    );
    assert!(bun_app.contains("SELinuxContext=system_u:system_r:rustiron_app_t:s0:c234"));
    assert!(bun_app.contains(
        "ExecStart=/usr/local/bin/bun --env-file=/srv/sites/rs_emdash1/private/app.env /srv/sites/rs_emdash1/current/dist/server/entry.mjs"
    ));

    // W658 (D-102 C2): MariaDB and PostgreSQL 18 opt-in SELinux domains & skips().
    let mariadb_app = render_app_dropin(
        root,
        &bun_facts,
        "/usr/local/bin/bun",
        "s0:c235",
        AppDatabase::Mariadb,
    );
    assert!(
        mariadb_app.contains("SELinuxContext=system_u:system_r:rustiron_app_mariadb_t:s0:c235")
    );
    let pg_app = render_app_dropin(
        root,
        &bun_facts,
        "/usr/local/bin/bun",
        "s0:c236",
        AppDatabase::Postgresql18,
    );
    assert!(pg_app.contains("SELinuxContext=system_u:system_r:rustiron_app_pg_t:s0:c236"));
    let pg_worker = render_worker_dropin(
        root,
        &bun_facts,
        "dist/worker.mjs",
        "/usr/local/bin/bun",
        "s0:c236",
        AppDatabase::Postgresql18,
    );
    assert!(pg_worker.contains("SELinuxContext=system_u:system_r:rustiron_app_pg_t:s0:c236"));

    assert!(skips(ProvisionStep::PhpUnits, AppDatabase::Postgresql18));
    assert!(skips(ProvisionStep::Database, AppDatabase::None));
    assert!(skips(ProvisionStep::Database, AppDatabase::Sqlite));
    assert!(!skips(ProvisionStep::Database, AppDatabase::Mariadb));
    assert!(!skips(ProvisionStep::Database, AppDatabase::Postgresql18));
    assert!(!skips(ProvisionStep::Credentials, AppDatabase::Mariadb));
    assert!(!skips(
        ProvisionStep::Credentials,
        AppDatabase::Postgresql18
    ));
}

#[test]
fn manifest_and_env_key_checks_reject_traversal_and_world_readable_env() {
    let digest = "a".repeat(64);
    let ok = parse_manifest(&format!(
        "{digest}  dist/server.js\n{digest}  package.json\n"
    ))
    .unwrap();
    assert_eq!(ok.len(), 2);
    assert!(parse_manifest(&format!("{digest}  ../escape.js\n")).is_err());
    assert!(parse_manifest(&format!("{digest}  /abs/path.js\n")).is_err());
    assert!(parse_manifest("").is_err());

    let dir = std::env::temp_dir().join(format!("ri-app-env-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let env_file = dir.join("app.env");
    fs::write(
        &env_file,
        "# comment\nEMDASH_SITE_URL=https://example.test\n",
    )
    .unwrap();
    fs::set_permissions(&env_file, fs::Permissions::from_mode(0o644)).unwrap();
    // World-readable app.env is refused.
    assert!(verify_env_keys_present(&env_file, &["EMDASH_SITE_URL".to_owned()]).is_err());
    fs::set_permissions(&env_file, fs::Permissions::from_mode(0o400)).unwrap();
    assert!(verify_env_keys_present(&env_file, &["EMDASH_SITE_URL".to_owned()]).is_ok());
    assert!(verify_env_keys_present(&env_file, &["MISSING_KEY".to_owned()]).is_err());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn health_probe_accepts_2xx_and_rejects_5xx() {
    assert!(health_status_ok("HTTP/1.1 200 OK\r\n\r\n"));
    assert!(health_status_ok("HTTP/1.1 302 Found\r\n\r\n"));
    assert!(!health_status_ok(
        "HTTP/1.1 500 Internal Server Error\r\n\r\n"
    ));
    assert!(!health_status_ok("NOT_HTTP\r\n"));
}

#[test]
fn sqlite_online_backup_marker_and_restore_survive_wal_and_reject_tamper() {
    use std::process::Command;

    let base = std::env::temp_dir().join(format!("ri-app-sqlite-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let data = base.join("data");
    let tmp = base.join("tmp");
    let restored = base.join("restored");
    fs::create_dir_all(data.join("cms")).unwrap();
    fs::create_dir_all(&tmp).unwrap();
    fs::create_dir_all(&restored).unwrap();

    // Seed a WAL-mode FTS5 SQLite DB (EmDash D-096 shape) with uncommitted WAL frames.
    let db = data.join("cms").join("emdash.sqlite");
    let seed = Command::new("/usr/bin/python3")
        .args([
            "-I",
            "-c",
            "import sqlite3, sys; c=sqlite3.connect(sys.argv[1]); c.execute('PRAGMA journal_mode=WAL'); c.execute('CREATE VIRTUAL TABLE posts USING fts5(title, body)'); c.execute(\"INSERT INTO posts VALUES ('Hello EmDash', 'Rustiron P30')\"); c.commit(); c.close()",
            db.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(seed.success());

    // Read marker before backup.
    let m1_cmd = sqlite_marker_command(base.to_str().unwrap());
    let m1 = Command::new(&m1_cmd[0])
        .args(&m1_cmd[1..])
        .output()
        .unwrap();
    assert!(m1.status.success());
    let marker1 = String::from_utf8(m1.stdout).unwrap();
    assert!(marker1.starts_with("cms/emdash.sqlite\t"));

    // Take atomic SQLite online backup bundle.
    let b_cmd = sqlite_backup_command(base.to_str().unwrap());
    let b_out = Command::new(&b_cmd[0]).args(&b_cmd[1..]).output().unwrap();
    assert!(
        b_out.status.success(),
        "backup stderr: {}",
        String::from_utf8_lossy(&b_out.stderr)
    );
    let bundle = PathBuf::from(app_bundle_path(base.to_str().unwrap()));
    assert!(bundle.is_file());

    // Marker unchanged while idle -> Matched.
    let m2 = Command::new(&m1_cmd[0])
        .args(&m1_cmd[1..])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8(m2.stdout).unwrap(), marker1);

    // Restore into a clean directory and verify FTS5 row survived.
    let r_cmd = sqlite_restore_command(bundle.to_str().unwrap(), restored.to_str().unwrap());
    let r_out = Command::new(&r_cmd[0]).args(&r_cmd[1..]).output().unwrap();
    assert!(
        r_out.status.success(),
        "restore stderr: {}",
        String::from_utf8_lossy(&r_out.stderr)
    );
    let verify = Command::new("/usr/bin/python3")
        .args([
            "-I",
            "-c",
            "import sqlite3, sys; c=sqlite3.connect(sys.argv[1]); rows=c.execute(\"SELECT title FROM posts WHERE posts MATCH 'EmDash'\").fetchall(); assert rows == [('Hello EmDash',)], rows",
            restored.join("cms/emdash.sqlite").to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(verify.success());

    // Tamper a byte in the bundle -> SHA-256 verification must refuse restore.
    let mut bytes = fs::read(&bundle).unwrap();
    if let Some(pos) = bytes.windows(12).position(|w| w == b"Hello EmDash") {
        bytes[pos] = b'X';
    }
    fs::write(&bundle, &bytes).unwrap();
    let bad = Command::new(&r_cmd[0]).args(&r_cmd[1..]).output().unwrap();
    assert!(!bad.status.success(), "tampered sqlite bundle must fail");

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn w663_bundle_staging_never_writes_through_a_planted_name() {
    let base = std::env::temp_dir().join(format!("ri-w663-e1-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let victim = base.join("other-site-file");
    fs::write(&victim, b"VICTIM").unwrap();
    let bundle = base.join("bundle.tar.gz");
    fs::write(&bundle, b"BUNDLE").unwrap();
    let staged = base.join("bundle-r1.tar.gz");
    let uid = rustix::process::getuid().as_raw();

    // A planted symlink (or file) at the staged name is refused, never followed.
    symlink(&victim, &staged).unwrap();
    let (mut src, _) = open_regular_nofollow(&bundle, Some(uid), false).unwrap();
    assert!(copy_verified_file(&mut src, &staged, 0o600, Some(uid)).is_err());
    assert_eq!(fs::read(&victim).unwrap(), b"VICTIM");

    // After the unlink the Unpack step does first, staging works.
    fs::remove_file(&staged).unwrap();
    let (mut src, _) = open_regular_nofollow(&bundle, Some(uid), false).unwrap();
    copy_verified_file(&mut src, &staged, 0o600, Some(uid)).unwrap();
    assert_eq!(fs::read(&staged).unwrap(), b"BUNDLE");
    assert_eq!(fs::symlink_metadata(&staged).unwrap().mode() & 0o777, 0o600);
    fs::remove_dir_all(&base).unwrap();
}

#[test]
fn w633_sha256_and_migration_snapshot_refuse_symlinks_hardlinks_and_fifos() {
    use std::process::Command;

    let base = std::env::temp_dir().join(format!("ri-w633-safe-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let data = base.join("data");
    let snap = base.join("snap");
    fs::create_dir_all(&data).unwrap();
    let secret = base.join("host-secret.txt");
    fs::write(&secret, b"SUPER_SECRET_CREDENTIAL").unwrap();

    // M-26: sha256_file refuses symlinks and FIFOs immediately (no hang).
    let link = base.join("link.bin");
    symlink(&secret, &link).unwrap();
    assert!(sha256_file(&link, 1024).is_err());

    let fifo = base.join("pipe.bin");
    let mk = Command::new("/usr/bin/mkfifo").arg(&fifo).status().unwrap();
    assert!(mk.success());
    assert!(sha256_file(&fifo, 1024).is_err());

    // H-21: migration snapshot refuses a site-planted symlink matching *.db.
    let my_uid = rustix::process::getuid().as_raw();
    let leak_db = data.join("leak.db");
    symlink(&secret, &leak_db).unwrap();
    assert!(snapshot_sqlite_for_migration(&data, &snap, my_uid).is_err());
    fs::remove_file(&leak_db).unwrap();

    // H-21: migration snapshot refuses a hardlink (nlink == 2) to a foreign file.
    let hard_db = data.join("hard.db");
    fs::hard_link(&secret, &hard_db).unwrap();
    assert!(snapshot_sqlite_for_migration(&data, &snap, my_uid).is_err());
    fs::remove_file(&hard_db).unwrap();

    // H-21: genuine single-link regular DB snapshots and restores cleanly,
    // and rollback overwrites a site-planted destination symlink atomically
    // without touching the symlink's target.
    let real_db = data.join("app.sqlite");
    fs::write(&real_db, b"good-v1-bytes").unwrap();
    snapshot_sqlite_for_migration(&data, &snap, my_uid).unwrap();
    fs::remove_file(&real_db).unwrap();
    symlink(&secret, &real_db).unwrap();
    restore_sqlite_snapshot(&snap, &data, None).unwrap();
    assert_eq!(fs::read(&real_db).unwrap(), b"good-v1-bytes");
    assert_eq!(fs::read(&secret).unwrap(), b"SUPER_SECRET_CREDENTIAL");

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn w659_fullstack_topologies_manifest_checks_and_blue_green_slot_dropins() {
    use rustiron_contracts::approval::IngressEngine;

    let root = Path::new("/srv/sites/rs_shop");
    let digest = "b".repeat(64);

    // 1. static_spa requires <frontend_dir>/index.html, zero backend entrypoint.
    let mut spa_facts = sample_facts();
    spa_facts.runtime = AppRuntime::StaticV1;
    spa_facts.port = 0;
    spa_facts.entrypoint.clear();
    spa_facts.worker_entrypoint = None;
    let spa_spec = AppFullstackSpec {
        ingress: IngressEngine::Caddy,
        topology: AppTopology::StaticSpa,
        database: AppDatabase::None,
        blue_green: false,
        active_slot: AppSlot::A,
        standby_port: None,
        spa_fallback: true,
        frontend_dir: Some("frontend".to_owned()),
        frontend_runtime: None,
        frontend_entrypoint: None,
        frontend_port: None,
        frontend_standby_port: None,
        sse_prefixes: vec![],
        strip_api_prefixes: vec![],
    };
    let mut entries = BTreeMap::new();
    entries.insert("frontend/index.html".to_owned(), digest.clone());
    assert!(verify_manifest_entrypoints(&entries, &spa_facts, Some(&spa_spec), None).is_ok());
    let empty_entries = BTreeMap::from([("frontend/app.js".to_owned(), digest.clone())]);
    assert!(
        verify_manifest_entrypoints(&empty_entries, &spa_facts, Some(&spa_spec), None).is_err()
    );
    // Lifecycle actions on static_spa are refused fail-closed.
    assert_eq!(
        run_lifecycle_for(
            "rs_shop",
            false,
            Some(&spa_spec),
            AppLifecycleAction::Restart
        ),
        Err(ExecutorError::BindingDenied)
    );

    // 2. fullstack_split requires both backend entrypoint AND frontend/index.html.
    let mut split_facts = sample_facts();
    split_facts.runtime = AppRuntime::Bun1V1;
    split_facts.port = 43210;
    split_facts.entrypoint = "backend/server.ts".to_owned();
    split_facts.worker_entrypoint = None;
    let split_spec = AppFullstackSpec {
        ingress: IngressEngine::Caddy,
        topology: AppTopology::FullstackSplit,
        database: AppDatabase::Postgresql18,
        blue_green: true,
        active_slot: AppSlot::A,
        standby_port: Some(43211),
        spa_fallback: true,
        frontend_dir: Some("frontend".to_owned()),
        frontend_runtime: None,
        frontend_entrypoint: None,
        frontend_port: None,
        frontend_standby_port: None,
        sse_prefixes: vec!["/api/events/".to_owned()],
        strip_api_prefixes: vec!["/api/".to_owned()],
    };
    let mut split_entries = BTreeMap::new();
    split_entries.insert("backend/server.ts".to_owned(), digest.clone());
    assert!(
        verify_manifest_entrypoints(&split_entries, &split_facts, Some(&split_spec), None).is_err()
    );
    split_entries.insert("frontend/index.html".to_owned(), digest.clone());
    assert!(
        verify_manifest_entrypoints(&split_entries, &split_facts, Some(&split_spec), None).is_ok()
    );

    // Blue/green standby slot B drop-in binds standby_port and pins exact release subpath.
    let slot_b_port = backend_port_for_slot(&split_facts, Some(&split_spec), AppSlot::B).unwrap();
    assert_eq!(slot_b_port, 43211);
    let slot_b_dropin = render_app_slot_dropin(
        root,
        &split_facts,
        "/usr/local/bin/bun",
        "s0:c240",
        AppDatabase::Postgresql18,
        slot_b_port,
        "releases/rel-2",
    );
    assert!(slot_b_dropin.contains("SELinuxContext=system_u:system_r:rustiron_app_pg_t:s0:c240"));
    assert!(slot_b_dropin.contains("PORT=43211 HOST=127.0.0.1"));
    assert!(slot_b_dropin.contains("/srv/sites/rs_shop/releases/rel-2/backend/server.ts"));

    // 3. fullstack_dual_ssr requires both backend and frontend SSR entrypoints & renders web slot.
    let dual_spec = AppFullstackSpec {
        ingress: IngressEngine::Caddy,
        topology: AppTopology::FullstackDualSsr,
        database: AppDatabase::Mariadb,
        blue_green: true,
        active_slot: AppSlot::A,
        standby_port: Some(43211),
        spa_fallback: false,
        frontend_dir: None,
        frontend_runtime: Some(AppRuntime::Node22V1),
        frontend_entrypoint: Some("frontend/server.js".to_owned()),
        frontend_port: Some(43220),
        frontend_standby_port: Some(43221),
        sse_prefixes: vec![],
        strip_api_prefixes: vec![],
    };
    let mut dual_entries = BTreeMap::new();
    dual_entries.insert("backend/server.ts".to_owned(), digest.clone());
    assert!(
        verify_manifest_entrypoints(&dual_entries, &split_facts, Some(&dual_spec), None).is_err()
    );
    dual_entries.insert("frontend/server.js".to_owned(), digest);
    assert!(
        verify_manifest_entrypoints(&dual_entries, &split_facts, Some(&dual_spec), None).is_ok()
    );
    let web_b = render_web_slot_dropin(
        root,
        &split_facts,
        &dual_spec,
        "/usr/bin/node",
        "s0:c241",
        frontend_port_for_slot(&dual_spec, AppSlot::B).unwrap(),
        "releases/rel-2",
    )
    .unwrap();
    assert!(web_b.contains("SELinuxContext=system_u:system_r:rustiron_app_mariadb_t:s0:c241"));
    assert!(web_b.contains("PORT=43221 HOST=127.0.0.1"));
    assert!(web_b.contains("/srv/sites/rs_shop/releases/rel-2/frontend/server.js"));
}
