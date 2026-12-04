//! Contract checks on the shipped packaging files (W990).
//!
//! These checks moved from the retired Python installer and mail relay tests.
//! They read the repository's `packaging/` sources and compare them with the
//! Rust inventory that stages and installs them.

use std::{fs, path::PathBuf, process::Command};

use regex::Regex;

use crate::inventory::{MODULES, PARENT_TEMPLATE, STATE_DIRECTORIES, management_files};

fn repository() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(path: &str) -> String {
    fs::read_to_string(repository().join(path)).unwrap_or_else(|error| panic!("{path}: {error}"))
}

fn stage() -> String {
    read("packaging/stage-product.sh")
}

/// Rule lines, without comments, as policy and unit checks compare them.
fn rules(text: &str) -> String {
    text.lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n")
}

fn mode(path: &str) -> u32 {
    *management_files()
        .get(path)
        .unwrap_or_else(|| panic!("{path} is not in the management inventory"))
}

fn assert_contains_all(text: &str, expected: &[&str], name: &str) {
    for line in expected {
        assert!(text.contains(line), "{name} lacks {line:?}");
    }
}

#[test]
fn the_sudoers_rule_allows_only_rustiron_mcp_for_the_agents_group() {
    // W777: one rule, for the group, with the exact argument list and no wildcard.
    // W837 (D-110): one more, for the coordinator user's journal reads of six units.
    let text = read("packaging/sudoers.d/rustiron-mcp").replace("\\\n", "");
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(
        lines[0],
        "%rustiron-agents ALL=(rustiron-coordinator) NOPASSWD: /usr/libexec/rustiron/rustiron-mcp --socket /run/rustiron-coordinator/control.sock"
    );
    assert_eq!(
        lines[2],
        "rustiron-coordinator ALL=(:systemd-journal) NOPASSWD: RUSTIRON_SERVICE_LOGS"
    );
    let (alias, commands) = lines[1].split_once(" = ").unwrap();
    assert_eq!(alias, "Cmnd_Alias RUSTIRON_SERVICE_LOGS");
    let separator = Regex::new(r",\s+").unwrap();
    let pattern = Regex::new(
        r"^/usr/bin/journalctl -u rustiron-[a-z-]+\.service -r -n 100 -o json --output-fields\\=PRIORITY\\,MESSAGE --no-pager -q$",
    )
    .unwrap();
    // Split on `, ` that is not escaped as `\,`.
    let mut commands_list = Vec::new();
    let mut start = 0;
    for found in separator.find_iter(commands) {
        if commands[..found.start()].ends_with('\\') {
            continue;
        }
        commands_list.push(&commands[start..found.start()]);
        start = found.end();
    }
    commands_list.push(&commands[start..]);
    assert_eq!(commands_list.len(), 6);
    for command in commands_list {
        assert!(pattern.is_match(command), "{command}");
    }
    assert!(!text.contains("rustiron-console") && !text.contains('*'));
    // A sudoers syntax error stops every sudo on the host, so check it where visudo exists.
    if let Some(visudo) = ["/usr/sbin/visudo", "/usr/bin/visudo"]
        .into_iter()
        .find(|path| fs::metadata(path).is_ok())
    {
        let checked = Command::new(visudo)
            .arg("-cf")
            .arg(repository().join("packaging/sudoers.d/rustiron-mcp"))
            .output()
            .unwrap();
        assert!(checked.status.success(), "{checked:?}");
    }
    assert_eq!(mode("etc/sudoers.d/rustiron-mcp"), 0o440);
    assert!(management_files().contains_key("usr/libexec/rustiron/rustiron-mcp"));
    let sysusers = read("packaging/sysusers.d/rustiron-coordinator.conf");
    assert!(sysusers.contains("\ng rustiron-agents -\n"));
    // No member by default.
    assert!(
        !Regex::new(r"(?m)^m \S+ rustiron-agents$")
            .unwrap()
            .is_match(&sysusers)
    );
}

#[test]
fn the_ols_killmode_dropin_ships() {
    // W364: W245 made KillMode=mixed for lshttpd a product requirement.
    let path = "etc/systemd/system/lshttpd.service.d/50-rustiron-killmode.conf";
    assert_eq!(mode(path), 0o644);
    let shipped = read("packaging/systemd/lshttpd.service.d/50-rustiron-killmode.conf");
    // The same bytes that W245 proved and that C07 checks on the lab VM.
    let lab = repository().join("lab/s10/lshttpd.service.d/50-rustiron-killmode.conf");
    if lab.is_file() {
        assert_eq!(shipped, fs::read_to_string(lab).unwrap());
    }
    assert!(shipped.contains("[Service]\nKillMode=mixed\n"));
    assert!(!shipped.contains("SuccessExitStatus")); // D-022
    assert!(stage().contains(&format!("\"$stage/{path}\"")));
}

#[test]
fn the_ols_boot_guard_ships() {
    // W381 (D-032): lshttpd wants the guard and starts after it.
    let dropin_path = "etc/systemd/system/lshttpd.service.d/51-rustiron-boot-guard.conf";
    assert_eq!(mode(dropin_path), 0o644);
    assert_eq!(
        mode("usr/lib/systemd/system/rustiron-ols-boot-guard.service"),
        0o644
    );
    let dropin = read("packaging/systemd/lshttpd.service.d/51-rustiron-boot-guard.conf");
    // W389 (D-038): the only [Service] line is the parent start condition.
    assert_eq!(dropin.matches("[Service]\n").count(), 1);
    let unit = read("packaging/systemd/rustiron-ols-boot-guard.service");
    assert_contains_all(
        &unit,
        &[
            "ExecStart=/usr/libexec/rustiron/rustiron-executor ols-boot-guard\n",
            "ExecStartPost=/usr/libexec/rustiron/rustiron-admin-helper boot-restore-ejected-php\n",
            "Before=lshttpd.service rustiron-admin-helper.service rustiron-executor.service\n",
            "Type=oneshot\n",
            "RemainAfterExit=yes\n",
            "RefuseManualStart=yes\n",
            "PrivateNetwork=yes\n",
            "CapabilityBoundingSet=\n",
            "ReadWritePaths=/var/lib/rustiron /etc/rustiron-ols\n",
        ],
        "rustiron-ols-boot-guard.service",
    );
    assert!(!unit.contains("[Install]"));
    let stage = stage();
    assert!(stage.contains(&format!("\"$stage/{dropin_path}\"")));
    assert!(stage.contains("rustiron-ols-boot-guard.service"));
}

#[test]
fn ols_starts_only_with_the_shipped_parent_and_a_generation() {
    let dropin = read("packaging/systemd/lshttpd.service.d/51-rustiron-boot-guard.conf");
    let meaningful = |section: &str| -> Vec<String> {
        section
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(str::to_owned)
            .collect()
    };
    // W389 (D-038): the package %posttrans restart must not serve another parent.
    let (_, after_service) = dropin.split_once("[Service]\n").unwrap();
    let service = after_service.split("[Unit]\n").next().unwrap();
    assert_eq!(
        meaningful(service),
        [format!(
            "ExecCondition=/usr/bin/cmp -s /{PARENT_TEMPLATE} /usr/local/lsws/conf/httpd_config.conf"
        )]
    );
    assert!(dropin.find("[Service]\n") < dropin.find("[Unit]\n"));
    assert!(!dropin.contains("ExecStartPre"));
    // W382 (D-033): no restart loop without a generation; the check must not follow the link.
    let (_, unit) = dropin.split_once("[Unit]\n").unwrap();
    assert_eq!(
        meaningful(unit),
        [
            "Wants=rustiron-ols-boot-guard.service",
            "After=rustiron-ols-boot-guard.service",
            "ConditionPathIsSymbolicLink=/etc/rustiron-ols/current",
        ]
    );
    assert!(!unit.contains("ConditionPathExists"));
    assert!(!dropin.contains("Restart="));
}

#[test]
fn the_scheduled_capture_units_ship() {
    // W386 (D-035): two services and two timers, staged and never enabled by the installer.
    let stage = stage();
    for name in [
        "rustiron-scheduled-capture.service",
        "rustiron-scheduled-capture.timer",
        "rustiron-scheduled-capture-check.service",
        "rustiron-scheduled-capture-check.timer",
    ] {
        assert_eq!(mode(&format!("usr/lib/systemd/system/{name}")), 0o644);
        assert!(stage.contains(name), "{name}");
    }
    for (service, command) in [
        ("rustiron-scheduled-capture.service", "schedule run"),
        (
            "rustiron-scheduled-capture-check.service",
            "schedule status",
        ),
    ] {
        let unit = read(&format!("packaging/systemd/{service}"));
        let exec = format!(
            "ExecStart=/usr/bin/rustiron --output json --socket /run/rustiron-coordinator/control.sock {command} --dir /var/lib/rustiron-coordinator/standing/current --rpo-target-seconds ${{RUSTIRON_RPO_TARGET_SECONDS}}\n"
        );
        assert_contains_all(
            &unit,
            &[
                &exec,
                "User=rustiron-coordinator\n",
                "Type=oneshot\n",
                "NoNewPrivileges=yes\n",
                "CapabilityBoundingSet=\n",
                "PrivateNetwork=yes\n",
                "RestrictAddressFamilies=AF_UNIX\n",
                "ProtectSystem=strict\n",
                "ConditionPathExists=/var/lib/rustiron-coordinator/standing/current/grant.json.sig\n",
            ],
            service,
        );
        assert!(!unit.contains("[Install]") && !unit.contains("ReadWritePaths"));
    }
    let timer = read("packaging/systemd/rustiron-scheduled-capture.timer");
    assert!(timer.contains("OnCalendar=*-*-* 03:00:00 America/Toronto\n"));
    assert!(timer.contains("[Install]\nWantedBy=timers.target\n"));
}

#[test]
fn the_confined_caddy_unit_and_policy_ship() {
    // W657 (D-102): confined Caddy edge unit, SELinux module, immutable root.
    assert!(MODULES.contains(&"rustiron_caddy"));
    assert!(
        STATE_DIRECTORIES
            .iter()
            .any(|(path, _)| *path == "etc/rustiron-caddy")
    );
    assert_eq!(mode("usr/lib/systemd/system/rustiron-caddy.service"), 0o644);
    assert_eq!(mode("usr/share/rustiron/selinux/rustiron_caddy.pp"), 0o644);
    assert_contains_all(
        &read("packaging/systemd/rustiron-caddy.service"),
        &[
            "User=rustiron-caddy\n",
            "Group=rustiron-caddy\n",
            "CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n",
            "AmbientCapabilities=CAP_NET_BIND_SERVICE\n",
            "NoNewPrivileges=yes\n",
            "ProtectSystem=strict\n",
            "PrivateTmp=yes\n",
            "ConditionPathIsSymbolicLink=/etc/rustiron-caddy/current\n",
        ],
        "rustiron-caddy.service",
    );
    let te = rules(&read("packaging/selinux/rustiron_caddy.te"));
    assert_contains_all(
        &te,
        &[
            "allow rustiron_caddy_t http_port_t:tcp_socket name_bind;",
            "allow rustiron_caddy_t http_port_t:udp_socket name_bind;",
            "read_files_pattern(rustiron_caddy_t, rustiron_tls_t, rustiron_tls_t)",
        ],
        "rustiron_caddy.te",
    );
    // Zero outbound HTTP, database, or shell execution.
    for forbidden in [
        "http_port_t:tcp_socket name_connect",
        "corenet_tcp_connect_http_port",
        "mysqld_port_t",
        "postgresql_port_t",
        "corecmd_exec_bin",
        "httpd_sys_rw_content_t",
    ] {
        assert!(!te.contains(forbidden), "{forbidden}");
    }
    let stage = stage();
    assert!(stage.contains("rustiron_caddy") && stage.contains("rustiron-caddy.service"));
}

#[test]
fn postgresql_templates_and_app_database_domains() {
    // W658 (D-102 C2): loopback and SCRAM-SHA-256 templates, narrow app DB domains.
    let config = read("packaging/postgres/zz-rustiron-loopback.conf");
    assert!(config.contains("listen_addresses = '127.0.0.1'"));
    assert!(config.contains("password_encryption = 'scram-sha-256'"));
    let hba = read("packaging/postgres/pg_hba.conf");
    let entries: Vec<&str> = hba
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    assert_eq!(entries.len(), 4);
    for entry in entries {
        assert!(!entry.contains("trust") && !entry.contains("md5") && !entry.contains("0.0.0.0/0"));
    }
    let te = rules(&read("packaging/selinux/rustiron_app.te"));
    assert_contains_all(
        &te,
        &[
            "policy_module(rustiron_app, 0.2.1)",
            "mcs_constrained(rustiron_app_t)",
            "mcs_constrained(rustiron_app_mariadb_t)",
            "mcs_constrained(rustiron_app_pg_t)",
            "corenet_tcp_connect_mysqld_port(rustiron_app_mariadb_t)",
            "corenet_tcp_connect_postgresql_port(rustiron_app_pg_t)",
        ],
        "rustiron_app.te",
    );
    for forbidden in [
        "corenet_tcp_connect_mysqld_port(rustiron_app_t)",
        "corenet_tcp_connect_postgresql_port(rustiron_app_t)",
        "corenet_tcp_connect_mysqld_port(rustiron_app_domain)",
        "corenet_tcp_connect_postgresql_port(rustiron_app_domain)",
        "corenet_tcp_connect_http_port",
        "corecmd_exec_bin",
    ] {
        assert!(!te.contains(forbidden), "{forbidden}");
    }
}

#[test]
fn the_fullstack_slot_units_are_hardened_and_staged() {
    // W659 (D-102 slice 5): standby slot B and dual-SSR frontend templates.
    let stage = stage();
    for unit in [
        "rustiron-app-b@.service",
        "rustiron-app-web@.service",
        "rustiron-app-web-b@.service",
    ] {
        assert_eq!(mode(&format!("etc/systemd/system/{unit}")), 0o644);
        assert!(stage.contains(unit), "{unit}");
        assert_contains_all(
            &read(&format!("packaging/systemd/{unit}")),
            &[
                "User=%i\n",
                "Group=%i\n",
                "NoNewPrivileges=yes\n",
                "ProtectSystem=strict\n",
                "ReadWritePaths=/srv/sites/%i/data /srv/sites/%i/tmp\n",
                "IPAddressDeny=any\n",
                "IPAddressAllow=localhost\n",
            ],
            unit,
        );
    }
}

#[test]
fn the_mail_relay_plugin_policy_and_units_keep_their_boundary() {
    // W610 (D-071): the mu-plugin speaks SMTP over a Unix socket and never executes.
    let php = read("packaging/mail/rustiron-mail-relay.php");
    assert!(php.contains("stream_socket_client('unix://' . $socket"));
    assert!(php.contains("$this->Mailer = 'smtp';"));
    for forbidden in [
        r"\bexec\s*\(",
        r"\bshell_exec\s*\(",
        r"\bproc_open\s*\(",
        r"\bpopen\s*\(",
        r"\bpassthru\s*\(",
        r"\bsystem\s*\(",
        // `wp_mail(` has no word boundary before `mail`, so it stays allowed.
        r"\bmail\s*\(",
    ] {
        assert!(
            !Regex::new(forbidden).unwrap().is_match(&php),
            "{forbidden}"
        );
    }
    let te = read("packaging/selinux/rustiron_mail_relay.te");
    assert_contains_all(
        &te,
        &[
            "policy_module(rustiron_mail_relay",
            "rustiron_mail_relay_t",
            "postfix_master_t:unix_stream_socket connectto",
        ],
        "rustiron_mail_relay.te",
    );
    for forbidden in ["tcp_socket", "udp_socket", "execute"] {
        assert!(!te.contains(forbidden), "{forbidden}");
    }
    assert_contains_all(
        &read("packaging/systemd/rustiron-mail-relay@.service"),
        &[
            "RestrictAddressFamilies=AF_UNIX",
            "NoNewPrivileges=yes",
            "DynamicUser=yes",
        ],
        "rustiron-mail-relay@.service",
    );
    assert_contains_all(
        &read("packaging/systemd/rustiron-mail-relay@.socket"),
        &[
            "ListenStream=/run/rustiron-mail/%i/smtp",
            "SocketGroup=%i",
            "SocketMode=0660",
            "DirectoryMode=0750",
        ],
        "rustiron-mail-relay@.socket",
    );
}
