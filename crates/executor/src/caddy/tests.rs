//! W881 (item 120): the unit tests of `caddy`.

use std::os::unix::fs::PermissionsExt;

use rustiron_contracts::approval::{AppDatabase, AppRuntime, IngressEngine, ProxyRoute};
use rustiron_journal::ProxyFacts;

use super::*;

fn host(name: &str) -> Hostname {
    Hostname::try_from(name.to_owned()).unwrap()
}

fn sha(ch: char) -> Sha256Digest {
    Sha256Digest::try_from(ch.to_string().repeat(64)).unwrap()
}

fn edge_config() -> CaddyRenderConfig {
    CaddyRenderConfig {
        mode: CaddyIngressMode::CaddyEdgeOverOls,
        http_address: "203.0.113.10:80".parse().unwrap(),
        https_address: "203.0.113.10:443".parse().unwrap(),
        ols_upstream: Some("127.0.0.1:8080".parse().unwrap()),
    }
}

fn caddy_only_config() -> CaddyRenderConfig {
    CaddyRenderConfig {
        mode: CaddyIngressMode::CaddyOnly,
        http_address: "203.0.113.10:80".parse().unwrap(),
        https_address: "203.0.113.10:443".parse().unwrap(),
        ols_upstream: None,
    }
}

fn static_spa_site() -> CaddySite {
    CaddySite {
        account: "rs_spa1".to_owned(),
        hostname: host("spa.example.test"),
        alias_hostname: None,
        tls: Some(sha('a')),
        acme: true,
        kind: CaddySiteKind::App {
            facts: Box::new(AppFacts {
                runtime: AppRuntime::StaticV1,
                port: 0,
                entrypoint: String::new(),
                worker_entrypoint: None,
                health_path: "/".to_owned(),
                env_keys: vec![],
                memory_max_mib: 64,
                tasks_max: 16,
                quota_mib: 512,
                routes: ProxyFacts {
                    routes: vec![],
                    websockets: vec![],
                },
            }),
            spec: Box::new(AppFullstackSpec {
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
            }),
        },
    }
}

fn fullstack_split_site(slot: AppSlot) -> CaddySite {
    CaddySite {
        account: "rs_split1".to_owned(),
        hostname: host("app.example.test"),
        alias_hostname: Some(host("www.app.example.test")),
        tls: Some(sha('b')),
        acme: true,
        kind: CaddySiteKind::App {
            facts: Box::new(AppFacts {
                runtime: AppRuntime::Bun1V1,
                port: 4101,
                entrypoint: "backend/server.js".to_owned(),
                worker_entrypoint: None,
                health_path: "/api/health".to_owned(),
                env_keys: vec!["DATABASE_URL".to_owned()],
                memory_max_mib: 512,
                tasks_max: 64,
                quota_mib: 2048,
                routes: ProxyFacts {
                    routes: vec![
                        ProxyRoute {
                            prefix: "/api/".to_owned(),
                            port: 4101,
                        },
                        ProxyRoute {
                            prefix: "/api/events/".to_owned(),
                            port: 4101,
                        },
                    ],
                    websockets: vec![ProxyRoute {
                        prefix: "/ws/".to_owned(),
                        port: 4101,
                    }],
                },
            }),
            spec: Box::new(AppFullstackSpec {
                ingress: IngressEngine::Caddy,
                topology: AppTopology::FullstackSplit,
                database: AppDatabase::Postgresql18,
                blue_green: true,
                active_slot: slot,
                standby_port: Some(4102),
                spa_fallback: true,
                frontend_dir: Some("frontend".to_owned()),
                frontend_runtime: None,
                frontend_entrypoint: None,
                frontend_port: None,
                frontend_standby_port: None,
                sse_prefixes: vec!["/api/events/".to_owned()],
                strip_api_prefixes: vec!["/api/".to_owned()],
            }),
        },
    }
}

fn dual_ssr_site(slot: AppSlot) -> CaddySite {
    CaddySite {
        account: "rs_dual1".to_owned(),
        hostname: host("ssr.example.test"),
        alias_hostname: None,
        tls: None,
        acme: false,
        kind: CaddySiteKind::App {
            facts: Box::new(AppFacts {
                runtime: AppRuntime::Bun1V1,
                port: 4201,
                entrypoint: "api/index.js".to_owned(),
                worker_entrypoint: None,
                health_path: "/api/health".to_owned(),
                env_keys: vec![],
                memory_max_mib: 512,
                tasks_max: 64,
                quota_mib: 2048,
                routes: ProxyFacts {
                    routes: vec![
                        ProxyRoute {
                            prefix: "/".to_owned(),
                            port: 4203,
                        },
                        ProxyRoute {
                            prefix: "/api/".to_owned(),
                            port: 4201,
                        },
                    ],
                    websockets: vec![],
                },
            }),
            spec: Box::new(AppFullstackSpec {
                ingress: IngressEngine::Caddy,
                topology: AppTopology::FullstackDualSsr,
                database: AppDatabase::Mariadb,
                blue_green: true,
                active_slot: slot,
                standby_port: Some(4202),
                spa_fallback: false,
                frontend_dir: None,
                frontend_runtime: Some(AppRuntime::Node22V1),
                frontend_entrypoint: Some("web/server.mjs".to_owned()),
                frontend_port: Some(4203),
                frontend_standby_port: Some(4204),
                sse_prefixes: vec![],
                strip_api_prefixes: vec![],
            }),
        },
    }
}

fn backend_api_site() -> CaddySite {
    CaddySite {
        account: "rs_api1".to_owned(),
        hostname: host("api.example.test"),
        alias_hostname: None,
        tls: Some(sha('d')),
        acme: true,
        kind: CaddySiteKind::App {
            facts: Box::new(AppFacts {
                runtime: AppRuntime::Node22V1,
                port: 4301,
                entrypoint: "dist/index.mjs".to_owned(),
                worker_entrypoint: None,
                health_path: "/healthz".to_owned(),
                env_keys: vec![],
                memory_max_mib: 512,
                tasks_max: 64,
                quota_mib: 1024,
                routes: ProxyFacts {
                    routes: vec![ProxyRoute {
                        prefix: "/".to_owned(),
                        port: 4301,
                    }],
                    websockets: vec![ProxyRoute {
                        prefix: "/realtime/".to_owned(),
                        port: 4301,
                    }],
                },
            }),
            spec: Box::new(AppFullstackSpec {
                ingress: IngressEngine::Caddy,
                topology: AppTopology::BackendApi,
                database: AppDatabase::Sqlite,
                blue_green: false,
                active_slot: AppSlot::A,
                standby_port: None,
                spa_fallback: false,
                frontend_dir: None,
                frontend_runtime: None,
                frontend_entrypoint: None,
                frontend_port: None,
                frontend_standby_port: None,
                sse_prefixes: vec!["/stream/".to_owned()],
                strip_api_prefixes: vec![],
            }),
        },
    }
}

fn ols_bridge_site() -> CaddySite {
    CaddySite {
        account: "rs_wp1".to_owned(),
        hostname: host("blog.example.test"),
        alias_hostname: None,
        tls: Some(sha('c')),
        acme: true,
        kind: CaddySiteKind::OlsBridge,
    }
}

#[test]
fn renders_all_four_topologies_and_a1_ols_bridge_deterministically() {
    let cfg = edge_config();
    let sites = vec![
        ols_bridge_site(),
        dual_ssr_site(AppSlot::A),
        static_spa_site(),
        fullstack_split_site(AppSlot::A),
        backend_api_site(),
    ];
    let rendered = render(&cfg, &sites).unwrap();
    // Order-independent determinism: reversing input yields identical bytes & digest.
    let reversed: Vec<_> = sites.into_iter().rev().collect();
    let gen_rev = render(&cfg, &reversed).unwrap();
    assert_eq!(rendered, gen_rev);
    assert_eq!(digest(&rendered), digest(&gen_rev));

    let main = std::str::from_utf8(&rendered["Caddyfile"]).unwrap();
    assert!(main.contains("admin unix//run/rustiron-caddy/admin.sock\n"));
    assert!(!main.contains(":2019"));
    assert!(main.contains("persist_config off\n"));
    assert!(main.contains("auto_https disable_certs\n"));
    assert!(main.contains("protocols h1 h2 h3\n"));
    // Imports are in strict lexicographical account order.
    let imports: Vec<_> = main.lines().filter(|l| l.starts_with("import ")).collect();
    assert_eq!(
        imports,
        [
            "import rs_api1.caddy",
            "import rs_dual1.caddy",
            "import rs_spa1.caddy",
            "import rs_split1.caddy",
            "import rs_wp1.caddy",
        ]
    );

    // 1. static_spa: zero reverse_proxy, try_files, immutable hashed cache, B1 shared TLS.
    let spa = std::str::from_utf8(&rendered["rs_spa1.caddy"]).unwrap();
    assert!(!spa.contains("reverse_proxy"));
    assert!(spa.contains("root * /srv/sites/rs_spa1/current/frontend\n"));
    assert!(spa.contains("try_files {path} {path}/ /index.html\n"));
    assert!(spa.contains("encode zstd gzip\n"));
    assert!(spa.contains("Cache-Control \"public, max-age=31536000, immutable\""));
    assert!(spa.contains(
        "tls /etc/rustiron-tls/rs_spa1/live/fullchain.pem /etc/rustiron-tls/rs_spa1/live/key.pem"
    ));
    assert!(spa.contains("handle /.well-known/acme-challenge/*"));
    assert!(spa.contains("redir https://{host}{uri} 308"));

    // 2. fullstack_split: longest prefix (/api/events SSE) before /api (strip_prefix),
    //    /ws WebSocket, sanitized X-Forwarded-* headers, SPA fallback on /.
    let split = std::str::from_utf8(&rendered["rs_split1.caddy"]).unwrap();
    let sse_pos = split.find("path /api/events /api/events/*").unwrap();
    let api_pos = split.find("path /api /api/*").unwrap();
    let spa_pos = split
        .find("root * /srv/sites/rs_split1/current/frontend")
        .unwrap();
    assert!(sse_pos < api_pos && api_pos < spa_pos);
    assert!(split.contains("flush_interval -1\n"));
    assert!(split.contains("uri strip_prefix /api\n"));
    assert!(split.contains("reverse_proxy 127.0.0.1:4101 {"));
    // W662-F1: no `header_up -X` deletions (Caddy runs them after its own
    // authentic X-Forwarded-* values); only X-Real-IP is overwritten.
    assert!(split.contains("header_up X-Real-IP {remote_host}\n"));
    assert!(split.contains("path /ws /ws/*"));

    // 3. fullstack_dual_ssr: /api -> backend 4201, / -> SSR frontend 4203.
    let dual = std::str::from_utf8(&rendered["rs_dual1.caddy"]).unwrap();
    assert!(dual.contains("reverse_proxy 127.0.0.1:4201 {"));
    assert!(dual.contains("reverse_proxy 127.0.0.1:4203 {"));
    assert!(!dual.contains("tls /etc/rustiron-tls"));

    // 4. backend_api: /realtime WS + /stream SSE + / root proxy on 4301.
    let api = std::str::from_utf8(&rendered["rs_api1.caddy"]).unwrap();
    assert!(api.contains("path /realtime /realtime/*"));
    assert!(api.contains("path /stream /stream/*"));
    assert!(api.contains("flush_interval -1\n"));
    assert!(api.contains("reverse_proxy 127.0.0.1:4301 {"));

    // 5. A1 OLS bridge: proxies WordPress domain cleanly to loopback OLS 127.0.0.1:8080.
    let wp = std::str::from_utf8(&rendered["rs_wp1.caddy"]).unwrap();
    assert!(wp.contains("reverse_proxy 127.0.0.1:8080 {"));
    assert!(wp.contains("header_up X-Real-IP {remote_host}\n"));
    for (name, bytes) in &rendered {
        let text = std::str::from_utf8(bytes).unwrap();
        assert!(
            !text.contains("header_up -"),
            "{name} deletes a proxy header"
        );
    }
    assert!(wp.contains(
        "tls /etc/rustiron-tls/rs_wp1/live/fullchain.pem /etc/rustiron-tls/rs_wp1/live/key.pem"
    ));
}

#[test]
fn blue_green_slot_b_switches_rendered_ports_atomically() {
    let cfg = caddy_only_config();
    let gen_a = render(
        &cfg,
        &[fullstack_split_site(AppSlot::A), dual_ssr_site(AppSlot::A)],
    )
    .unwrap();
    let gen_b = render(
        &cfg,
        &[fullstack_split_site(AppSlot::B), dual_ssr_site(AppSlot::B)],
    )
    .unwrap();
    assert_ne!(digest(&gen_a), digest(&gen_b));

    let split_b = std::str::from_utf8(&gen_b["rs_split1.caddy"]).unwrap();
    assert!(split_b.contains("reverse_proxy 127.0.0.1:4102 {"));
    assert!(!split_b.contains("127.0.0.1:4101"));

    let dual_b = std::str::from_utf8(&gen_b["rs_dual1.caddy"]).unwrap();
    assert!(dual_b.contains("reverse_proxy 127.0.0.1:4202 {"));
    assert!(dual_b.contains("reverse_proxy 127.0.0.1:4204 {"));
    assert!(!dual_b.contains("127.0.0.1:4201"));
    assert!(!dual_b.contains("127.0.0.1:4203"));
}

#[test]
fn refuses_ols_bridge_outside_edge_mode_duplicate_hosts_and_bad_ports() {
    // OLS bridge is refused in caddy_only mode.
    assert_eq!(
        render(&caddy_only_config(), &[ols_bridge_site()]).unwrap_err(),
        ExecutorError::BindingDenied
    );

    // Duplicate hostname across two sites is refused.
    let mut dup = static_spa_site();
    dup.account = "rs_spa2".to_owned();
    assert_eq!(
        render(&caddy_only_config(), &[static_spa_site(), dup]).unwrap_err(),
        ExecutorError::Collision
    );

    // Forbidden Caddy admin port 2019 in config is refused.
    let mut bad_cfg = caddy_only_config();
    bad_cfg.http_address = "203.0.113.10:2019".parse().unwrap();
    assert_eq!(
        render(&bad_cfg, &[]).unwrap_err(),
        ExecutorError::BindingDenied
    );

    // Non-loopback OLS upstream is refused.
    let mut bad_edge = edge_config();
    bad_edge.ols_upstream = Some("203.0.113.10:8080".parse().unwrap());
    assert_eq!(
        render(&bad_edge, &[ols_bridge_site()]).unwrap_err(),
        ExecutorError::BindingDenied
    );

    // Invalid account name is refused.
    let mut bad_account = static_spa_site();
    bad_account.account = "../evil".to_owned();
    assert_eq!(
        render(&caddy_only_config(), &[bad_account]).unwrap_err(),
        ExecutorError::InvalidRequest
    );
}

#[test]
fn staging_atomic_switch_validation_failure_and_rollback_preserve_previous_generation() {
    let root = std::env::temp_dir().join(format!(
        "rustiron-caddy-stage-{}-{}",
        std::process::id(),
        generation::random_hex().unwrap()
    ));
    std::fs::create_dir_all(root.join("generations")).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(
        root.join("generations"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let owner = rustix::process::getuid().as_raw();
    let dir_fd = files::open_traversable_directory(&root, owner).unwrap();
    assert_eq!(observe_current_owned(&dir_fd, owner).unwrap(), None);

    let cfg = caddy_only_config();
    let gen1 = render(&cfg, &[static_spa_site()]).unwrap();
    let d1 = digest(&gen1);
    let id1 = generation_id(&d1);
    let op1 = Id::try_from("op_caddy_1".to_owned()).unwrap();

    // 1. Bootstrap activation succeeds and sets `current -> generations/<id1>`.
    let prev = activate_with_rollback(
        &root,
        &dir_fd,
        &id1,
        &gen1,
        &op1,
        owner,
        &ActivationHooks {
            validator: Some(&|path| {
                assert!(path.is_file());
                Ok(())
            }),
            reload_and_probe: &|is_bootstrap| {
                assert!(is_bootstrap);
                Ok(())
            },
        },
    )
    .unwrap();
    assert_eq!(prev, None);
    assert_eq!(
        observe_current_owned(&dir_fd, owner).unwrap(),
        Some((id1.clone(), d1.clone()))
    );

    // 2. Invalid candidate rejected by validator leaves `current` untouched on id1.
    let gen2 = render(&cfg, &[static_spa_site(), fullstack_split_site(AppSlot::A)]).unwrap();
    let d2 = digest(&gen2);
    let id2 = generation_id(&d2);
    let op2 = Id::try_from("op_caddy_2".to_owned()).unwrap();
    let err = activate_with_rollback(
        &root,
        &dir_fd,
        &id2,
        &gen2,
        &op2,
        owner,
        &ActivationHooks {
            validator: Some(&|_path| Err(ExecutorError::StepFailed)),
            reload_and_probe: &|_boot| panic!("reload must not run after validation failure"),
        },
    )
    .unwrap_err();
    assert_eq!(err, ExecutorError::StepFailed);
    assert_eq!(
        observe_current_owned(&dir_fd, owner).unwrap(),
        Some((id1.clone(), d1.clone()))
    );
    assert!(!root.join("generations").join(id2.as_str()).exists());

    // 3. Reload/probe failure automatically rolls `current` back to id1.
    let reload_calls = std::cell::Cell::new(0_usize);
    let err = activate_with_rollback(
        &root,
        &dir_fd,
        &id2,
        &gen2,
        &op2,
        owner,
        &ActivationHooks {
            validator: Some(&|_path| Ok(())),
            reload_and_probe: &|is_bootstrap| {
                assert!(!is_bootstrap);
                let n = reload_calls.get();
                reload_calls.set(n + 1);
                if n == 0 {
                    Err(ExecutorError::ProbeFailed)
                } else {
                    Ok(())
                }
            },
        },
    )
    .unwrap_err();
    assert_eq!(err, ExecutorError::ProbeFailed);
    assert_eq!(reload_calls.get(), 2);

    // 3b. W674: when the restore reload also fails, the result is
    // RollbackFailed, never the original error that reads as rolled back.
    let err = activate_with_rollback(
        &root,
        &dir_fd,
        &id2,
        &gen2,
        &op2,
        owner,
        &ActivationHooks {
            validator: Some(&|_path| Ok(())),
            reload_and_probe: &|_boot| Err(ExecutorError::ProbeFailed),
        },
    )
    .unwrap_err();
    assert_eq!(err, ExecutorError::RollbackFailed);
    assert_eq!(
        observe_current_owned(&dir_fd, owner).unwrap(),
        Some((id1, d1))
    );

    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn verify_caddy_binary_enforces_exact_sha256_permissions_and_nofollow() {
    let root = std::env::temp_dir().join(format!(
        "rustiron-caddy-bin-{}-{}",
        std::process::id(),
        generation::random_hex().unwrap()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let bin = root.join("caddy");
    let bytes = b"#!/bin/sh\nexit 0\n";
    std::fs::write(&bin, bytes).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    let good_sha = Sha256Digest::from_bytes(Sha256::digest(bytes).into());
    let owner = rustix::process::getuid().as_raw();

    verify_caddy_binary(&bin, &good_sha, owner).unwrap();
    assert_eq!(
        verify_caddy_binary(&bin, &sha('f'), owner).unwrap_err(),
        ExecutorError::Drift
    );
    // Group-writable binary is refused.
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o775)).unwrap();
    assert_eq!(
        verify_caddy_binary(&bin, &good_sha, owner).unwrap_err(),
        ExecutorError::AccessDenied
    );
    // Symlink binary is refused.
    let link = root.join("caddy-link");
    std::os::unix::fs::symlink(&bin, &link).unwrap();
    assert_eq!(
        verify_caddy_binary(&link, &good_sha, owner).unwrap_err(),
        ExecutorError::Unavailable
    );

    std::fs::remove_dir_all(&root).unwrap();
}

/// W699: Caddy shares the OLS staging rules. A folder under the id with
/// other files is moved aside (never trusted, never deleted) and staged again.
#[test]
fn a_differing_folder_under_the_id_is_quarantined_not_trusted() {
    let root = std::env::temp_dir().join(format!(
        "rustiron-caddy-quarantine-{}-{}",
        std::process::id(),
        generation::random_hex().unwrap()
    ));
    let planted = |id: &Id| root.join("generations").join(id.as_str());
    let cfg = caddy_only_config();
    let render_1 = render(&cfg, &[static_spa_site()]).unwrap();
    let id = generation_id(&digest(&render_1));
    std::fs::create_dir_all(planted(&id)).unwrap();
    for dir in [root.clone(), root.join("generations"), planted(&id)] {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::write(planted(&id).join("Caddyfile"), b"partial").unwrap();
    let owner = rustix::process::getuid().as_raw();
    let dir_fd = files::open_traversable_directory(&root, owner).unwrap();
    let operation = Id::try_from("op_caddy_q".to_owned()).unwrap();

    stage_and_validate_owned(&root, &dir_fd, &id, &render_1, &operation, owner, None).unwrap();

    let generations = files::open_child_directory(&dir_fd, "generations", owner).unwrap();
    assert_eq!(
        read_generation_dir(
            &files::open_child_directory(&generations, id.as_str(), owner).unwrap(),
            owner
        )
        .unwrap(),
        render_1
    );
    assert_eq!(
        generation::leftovers(&dir_fd, owner).unwrap(),
        vec![format!(
            "{}{}op_caddy_q",
            id.as_str(),
            generation::QUARANTINE_MARK
        )]
    );
    std::fs::remove_dir_all(&root).unwrap();
}
