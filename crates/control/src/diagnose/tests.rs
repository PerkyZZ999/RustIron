//! W850 (item 79): the unit tests of `diagnose`.

use super::*;

const NOW: u64 = 2_000_000_000;
const DAY: u64 = 86_400;

fn matrix() -> Value {
    json!({
        "reviewed_unix": NOW - DAY, "review_days": 120, "warn_before_end_days": 180,
        "components": [
            {"name": "os", "label": "AlmaLinux", "series": "10", "minimum": "10.2",
             "end_of_life_unix": NOW + 3000 * DAY},
            {"name": "openlitespeed", "label": "OpenLiteSpeed", "series": "1.9",
             "minimum": "1.9.4", "end_of_life_unix": null},
            {"name": "php", "label": "PHP (lsphp84)", "series": "8.4", "minimum": "8.4.27",
             "end_of_life_unix": NOW + 700 * DAY},
            {"name": "mariadb", "label": "MariaDB", "series": "10.11", "minimum": "10.11.18",
             "end_of_life_unix": NOW + 400 * DAY},
        ],
    })
}

/// The fixed test matrix keeps these tests independent of real dates.
fn diagnose(merged: &Value, now: u64) -> Value {
    diagnose_with(merged, now, &matrix())
}

fn healthy() -> Value {
    json!({
        "sites": [{"site_id": "blog1", "state": "succeeded", "ejected": false}],
        "captures": [{"site_id": "blog1", "state": "succeeded", "finished_at": NOW - 3600}],
        "certificates": [{"site_id": "blog1", "not_after": NOW + 60 * 86400, "finding": null}],
        "machine": {
            "observed_at": NOW,
            "clock": {"synchronized": true, "offset_us": 120},
            "selinux": "enforcing",
            "ssh": {"readable": true, "permit_root_login": "prohibit-password",
                    "password_authentication": "no", "kbd_interactive_authentication": "no"},
            "firewall": {"readable": true, "state": "running"},
            "disk": {"path": "/", "total_bytes": 100, "available_bytes": 60,
                     "inode_total": 100, "inode_available": 90},
            "memory": {"total_bytes": 100, "available_bytes": 50},
            "cpu": {"count": 4, "load": [0.5, 0.5, 0.5]},
            "services": [
                {"unit": "lshttpd.service", "load": "loaded", "active": "active"},
                {"unit": "mariadb.service", "load": "loaded", "active": "active"},
                {"unit": "rustiron-executor.service", "load": "loaded", "active": "active"},
                {"unit": "rustiron-s02-lab-executor.service", "load": "not-found", "active": "inactive"},
                {"unit": "rustiron-site-php@rs_blog1.service", "load": "loaded", "active": "inactive"},
                {"unit": "logrotate.timer", "load": "loaded", "active": "active", "last_trigger": NOW - 3600},
            ],
            "failed_units": {"readable": true, "units": []},
            "database": {"ping": "responding"},
            "os": {"version": "10.2"},
            "stack": {"openlitespeed": "1.9.4", "mariadb": "10.11.18",
                      "php": ["8.3.9", "8.4.27"]},
        },
    })
}

fn states(diagnosis: &Value, check: &str) -> Vec<String> {
    diagnosis["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["check"] == check)
        .map(|finding| finding["state"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn a_healthy_host_is_ok_and_absent_units_are_skipped() {
    let diagnosis = diagnose(&healthy(), NOW);
    assert_eq!(diagnosis["summary"], "ok", "{diagnosis:#}");
    assert_eq!(diagnosis["schema"], SCHEMA);
    assert!(
        !diagnosis.to_string().contains("rustiron-s02-lab-executor"),
        "a unit absent on this host is not a finding"
    );
}

/// W575 (D-095): one finding per proxy port; a stopped service or one
/// beyond loopback warns, unreadable tables are unknown, and a proxy
/// site has no backup finding.
#[test]
fn proxy_ports_warn_when_stopped_or_beyond_loopback() {
    let mut host = healthy();
    host["sites"].as_array_mut().unwrap().push(
        json!({"site_id": "ytproxy", "state": "succeeded", "ejected": false,
                     "proxy_ports": [3100, 3101, 3102]}),
    );
    let diagnosis = diagnose(&host, NOW);
    assert_eq!(states(&diagnosis, "proxy"), ["unknown"]);
    assert_eq!(states(&diagnosis, "backup"), ["ok"], "blog1 only");
    host["sites"][1]["proxy"] = json!([
        {"port": 3100, "listening": 1, "beyond_loopback": 0},
        {"port": 3101, "listening": 0, "beyond_loopback": 0},
        {"port": 3102, "listening": 1, "beyond_loopback": 1},
    ]);
    let diagnosis = diagnose(&host, NOW);
    assert_eq!(states(&diagnosis, "proxy"), ["ok", "warn", "warn"]);
    assert_eq!(diagnosis["summary"], "warn");
    let subjects: Vec<_> = diagnosis["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["check"] == "proxy")
        .map(|finding| finding["subject"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        subjects,
        [
            "ytproxy port 3100",
            "ytproxy port 3101",
            "ytproxy port 3102"
        ]
    );
    // A quarantined proxy site is not served, so it is not checked.
    host["sites"][1]["state"] = json!("quarantined");
    assert!(states(&diagnose(&host, NOW), "proxy").is_empty());
}

/// D-073 (W487): the PHP health of each managed site.
#[test]
fn a_site_whose_php_does_not_answer_as_its_account_fails() {
    assert_eq!(
        states(&diagnose(&healthy(), NOW), "php"),
        Vec::<String>::new()
    );
    let mut host = healthy();
    let with = |host: &mut Value, health: Value| host["sites"][0]["php_health"] = health;
    with(&mut host, json!({"status": 200, "account_matches": true}));
    assert_eq!(states(&diagnose(&host, NOW), "php"), ["ok"]);
    for broken in [
        json!({"status": 500, "account_matches": false}),
        json!({"status": 200, "account_matches": false}),
        json!({"status": 503}),
        // W487-F1: a hung pool gives no answer at all.
        json!({"status": null, "account_matches": false}),
    ] {
        with(&mut host, broken.clone());
        let diagnosis = diagnose(&host, NOW);
        assert_eq!(states(&diagnosis, "php"), ["fail"], "{broken}");
        assert_eq!(diagnosis["summary"], "fail");
    }
    // W487: without the context, a site's own forced-HTTPS rule answers.
    for missing in [404, 301, 302] {
        with(
            &mut host,
            json!({"status": missing, "account_matches": false}),
        );
        assert_eq!(
            states(&diagnose(&host, NOW), "php"),
            ["unknown"],
            "{missing}"
        );
    }
}

/// D-083 (P05): pressure and unknown facts do not alert; failures and
/// the listed warnings do, failures first, cut and percent-encoded.
#[test]
fn the_alert_query_is_up_only_without_an_alerting_finding() {
    let up = json!({"findings": [
        {"check": "ssh", "state": "unknown", "subject": "sshd"},
        {"check": "pressure", "state": "warn", "subject": "load"},
        {"check": "clock", "state": "ok", "subject": "x"},
    ]});
    assert_eq!(alert_query(&up), "status=up&msg=ok&ping=");
    let down = json!({"findings": [
        {"check": "backup", "state": "warn", "subject": "blog1"},
        {"check": "capture", "state": "fail", "subject": "op_x"},
    ]});
    assert_eq!(
        alert_query(&down),
        "status=down&msg=fail%20capture%20op_x%3B%20warn%20backup%20blog1&ping="
    );
    let many = json!({"findings": (0..60)
        .map(|n| json!({"check": "php", "state": "fail", "subject": format!("site{n}")}))
        .collect::<Vec<_>>()});
    let query = alert_query(&many);
    assert!(query.starts_with("status=down&msg=") && query.contains("%20...&ping="));
    assert!(query.len() < 3 * 310 + 40);
    assert!(!alert_query(&json!({})).contains("down"));
}

#[test]
fn an_unsettled_capture_fails_and_a_running_one_does_not() {
    let mut host = healthy();
    host["captures"] = json!([
        {"site_id": "blog1", "state": "succeeded", "finished_at": NOW - 3600, "operation_id": "op_ok", "started_at": NOW - 3700},
        {"site_id": "blog1", "state": "running", "started_at": NOW - 60, "operation_id": "op_now"},
    ]);
    assert!(states(&diagnose(&host, NOW), "capture").is_empty());
    host["captures"][1]["started_at"] = json!(NOW - 16 * 60);
    let diagnosis = diagnose(&host, NOW);
    assert_eq!(states(&diagnosis, "capture"), ["fail"]);
    assert_eq!(diagnosis["summary"], "fail");
    let finding = diagnosis["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["check"] == "capture")
        .unwrap();
    assert_eq!(finding["subject"], "op_now");
    assert!(
        finding["action"]
            .as_str()
            .unwrap()
            .contains("--settle-unclaimed")
    );
}

/// W600 (P04 / P03): refused, failed, and unclaimed capture attempts,
/// COMPLIANCE retention evidence, D-021 unmatched consistency, and restore
/// probe failures/incomplete cleanup produce actionable findings.
#[test]
fn p03_backup_observations_diagnose_refusals_retention_consistency_and_probes() {
    let mut host = healthy();
    let ok_cap = json!({
        "operation_id": "op_ok",
        "site_id": "blog1",
        "state": "succeeded",
        "started_at": NOW - 7200,
        "finished_at": NOW - 7000,
        "retention_days": 30,
        "retention": {
            "status": "recorded",
            "before_days": 30,
            "after_days": 30,
            "objects": 4,
            "earliest_retain_until": NOW + 29 * DAY,
            "latest_retain_until": NOW + 30 * DAY,
        },
        "consistency": {"label": "matched", "reason": null},
        "unclaimed_snapshot_id": null,
        "refusal": null,
    });
    host["captures"] = json!([ok_cap]);
    let clean = diagnose(&host, NOW);
    assert_eq!(clean["summary"], "ok", "{clean:#}");
    assert_eq!(states(&clean, "backup"), ["ok", "ok"]);

    // Newer failed capture with refusal code fails and alerts even while RPO is fresh.
    host["captures"].as_array_mut().unwrap().push(json!({
        "operation_id": "op_refused",
        "site_id": "blog1",
        "state": "failed",
        "started_at": NOW - 300,
        "finished_at": NOW - 290,
        "refusal": "LOCK_RETENTION_TOO_SHORT",
        "unclaimed_snapshot_id": null,
    }));
    let refused = diagnose(&host, NOW);
    assert_eq!(states(&refused, "capture"), ["fail"]);
    assert!(alert_query(&refused).contains("fail%20capture%20blog1%20op_refused"));

    // Settled failed capture with unclaimed snapshot warns and alerts.
    host["captures"][1] = json!({
        "operation_id": "op_unclaimed",
        "site_id": "blog1",
        "state": "failed",
        "started_at": NOW - 200,
        "finished_at": NOW - 190,
        "refusal": null,
        "unclaimed_snapshot_id": "ab".repeat(32),
    });
    let unclaimed = diagnose(&host, NOW);
    assert_eq!(states(&unclaimed, "capture"), ["warn"]);
    assert!(alert_query(&unclaimed).contains("warn%20capture%20blog1%20op_unclaimed"));

    // Degraded retention + unmatched consistency + probe failures.
    host["captures"] = json!([{
        "operation_id": "op_ok2",
        "site_id": "blog1",
        "state": "succeeded",
        "started_at": NOW - 3600,
        "finished_at": NOW - 3500,
        "retention_days": 30,
        "retention": {
            "status": "recorded",
            "before_days": 30,
            "after_days": 7,
            "objects": 4,
            "earliest_retain_until": NOW + 6 * DAY,
            "latest_retain_until": NOW + 7 * DAY,
        },
        "consistency": {"label": "unmatched", "reason": "freeze_not_held"},
        "unclaimed_snapshot_id": null,
        "refusal": null,
    }]);
    host["probes"] = json!([
        {"operation_id": "op_probe_dirty", "site_id": "blog1", "state": "cleanup_incomplete", "started_at": NOW - 500},
        {"operation_id": "op_probe_fail", "site_id": "blog1", "state": "failed", "started_at": NOW - 100},
    ]);
    let bad = diagnose(&host, NOW);
    // backup findings: age ok, retention warn, consistency warn, cleanup_incomplete fail, newest probe failed warn.
    assert_eq!(
        states(&bad, "backup"),
        ["ok", "warn", "warn", "fail", "warn"]
    );
    assert_eq!(bad["summary"], "fail");

    // Policy retention_days without lock evidence reports unknown (not silent pass).
    host["captures"] = json!([{
        "operation_id": "op_nolock",
        "site_id": "blog1",
        "state": "succeeded",
        "started_at": NOW - 3600,
        "finished_at": NOW - 3500,
        "retention_days": 30,
        "retention": null,
        "consistency": {"label": "matched", "reason": null},
    }]);
    host["probes"] = json!([]);
    let nolock = diagnose(&host, NOW);
    assert_eq!(states(&nolock, "backup"), ["ok", "unknown"]);
}

/// W510: the packaged check-in runs this binary's alert line and pushes
/// only a query it produced; its unit runs only with the push link.
#[test]
fn the_packaged_check_in_pushes_the_alert_line() {
    let script = include_str!("../../../../packaging/alert/rustiron-alert-checkin");
    let unit = include_str!("../../../../packaging/systemd/rustiron-alert-checkin.service");
    let stage = include_str!("../../../../packaging/stage-product.sh");
    assert!(script.contains("/usr/libexec/rustiron/rustiron-control --merge-observation"));
    assert!(script.contains("--diagnose --alert-line"));
    // W510-F1: a system service cannot use `systemd-run --pipe`.
    assert!(!script.contains("systemd-run --wait"));
    assert!(script.contains(
        "\nif /usr/libexec/rustiron/rustiron-executor observe > \"$observation\"; then\n"
    ));
    assert!(script.contains("link_file=/etc/rustiron/alert-push.url"));
    assert!(script.contains("| curl -fsS -m 20 --retry 2 --retry-delay 5 -o /dev/null -K -"));
    assert!(unit.contains("\nExecStart=/usr/libexec/rustiron/alert-checkin\n"));
    assert!(unit.contains("\nConditionPathExists=/etc/rustiron/alert-push.url\n"));
    assert!(stage.contains("packaging/alert/rustiron-alert-checkin \"$libexec/alert-checkin\""));
    for query in [
        alert_query(&json!({})),
        alert_query(
            &json!({"findings": [{"check": "capture", "state": "fail", "subject": "a\"b c"}]}),
        ),
    ] {
        assert!(query.starts_with("status=up&msg=") || query.starts_with("status=down&msg="));
        assert!(
            query
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-._~%&=".contains(&byte))
        );
    }
}

/// W485 (W484-F2): duplicate packages fail with the forward repair;
/// a host status without the fact adds no finding.
#[test]
fn duplicate_packages_fail_with_the_forward_repair() {
    assert_eq!(
        states(&diagnose(&healthy(), NOW), "packages"),
        Vec::<String>::new()
    );
    let mut host = healthy();
    host["machine"]["packages"] = json!({"readable": true, "duplicates": [], "truncated": false});
    assert_eq!(states(&diagnose(&host, NOW), "packages"), ["ok"]);
    host["machine"]["packages"]["duplicates"] = json!(["lsphp84.x86_64", "lsphp84-pdo.x86_64"]);
    let diagnosis = diagnose(&host, NOW);
    assert_eq!(states(&diagnosis, "packages"), ["fail"]);
    assert_eq!(diagnosis["summary"], "fail");
    let text = diagnosis.to_string();
    assert!(
        text.contains("lsphp84.x86_64, lsphp84-pdo.x86_64"),
        "{text}"
    );
    assert!(text.contains("dnf remove --duplicates"), "{text}");
    host["machine"]["packages"] =
        json!({"readable": false, "duplicates": null, "truncated": false});
    assert_eq!(states(&diagnose(&host, NOW), "packages"), ["unknown"]);
}

/// W483-F1: a replaced ssh-keygen fails the host with the enrollment
/// action; an observation without the fact adds no finding.
#[test]
fn a_changed_signature_verifier_fails_with_its_action() {
    assert_eq!(
        states(&diagnose(&healthy(), NOW), "verifier"),
        Vec::<String>::new()
    );
    let mut host = healthy();
    host["host"]["signature_verifier"] = json!({"matches_enrollment": true});
    assert_eq!(states(&diagnose(&host, NOW), "verifier"), ["ok"]);
    host["host"]["signature_verifier"]["matches_enrollment"] = json!(false);
    let diagnosis = diagnose(&host, NOW);
    assert_eq!(diagnosis["summary"], "fail");
    assert_eq!(states(&diagnosis, "verifier"), ["fail"]);
    assert!(diagnosis.to_string().contains("rpm -V openssh-clients"));
    host["host"]["signature_verifier"]["matches_enrollment"] = json!("yes");
    assert_eq!(states(&diagnose(&host, NOW), "verifier"), ["unknown"]);
}

/// The P04 fault cases: disk pressure, clock, failed service and
/// database, missing backup, and certificate failure.
#[test]
fn injected_faults_become_findings_with_actions() {
    let mut host = healthy();
    host["machine"]["clock"]["synchronized"] = json!(false);
    host["machine"]["disk"]["available_bytes"] = json!(5);
    host["machine"]["services"][1]["active"] = json!("failed");
    host["machine"]["services"][4]["active"] = json!("failed");
    host["machine"]["database"]["ping"] = json!("not_responding");
    host["captures"] = json!([]);
    host["certificates"][0]["not_after"] = json!(NOW - 1);
    let diagnosis = diagnose(&host, NOW);
    assert_eq!(diagnosis["summary"], "fail");
    assert_eq!(states(&diagnosis, "clock"), ["fail"]);
    assert_eq!(states(&diagnosis, "storage"), ["fail", "ok"]);
    assert!(states(&diagnosis, "service").contains(&"fail".to_owned()));
    assert_eq!(states(&diagnosis, "database"), ["fail"]);
    assert_eq!(states(&diagnosis, "backup"), ["warn"]);
    // W569 (W558-F1): MariaDB beyond loopback fails; loopback only is ok.
    let mut exposed = healthy();
    exposed["machine"]["database"]["listeners_beyond_loopback"] = json!(2);
    assert_eq!(states(&diagnose(&exposed, NOW), "database"), ["ok", "fail"]);
    exposed["machine"]["database"]["listeners_beyond_loopback"] = json!(0);
    assert_eq!(states(&diagnose(&exposed, NOW), "database"), ["ok", "ok"]);
    assert_eq!(states(&diagnosis, "certificate"), ["fail"]);
    for finding in diagnosis["findings"].as_array().unwrap() {
        if finding["state"] != "ok" {
            assert_ne!(finding["action"], "None.", "{finding}");
        }
    }
    let mut renewal = healthy();
    renewal["certificates"][0]["finding"] = json!("renewal_failed");
    assert_eq!(states(&diagnose(&renewal, NOW), "certificate"), ["warn"]);
    let mut ejected = healthy();
    ejected["certificates"][0]["renewed_by"] = json!("operator");
    ejected["certificates"][0]["not_after"] = json!(NOW + 86400);
    let found = diagnose(&ejected, NOW);
    assert_eq!(states(&found, "certificate"), ["warn"]);
    assert!(found.to_string().contains("no longer renews it"));
    let mut soon = healthy();
    soon["certificates"][0]["not_after"] = json!(NOW + 86400);
    assert_eq!(states(&diagnose(&soon, NOW), "certificate"), ["warn"]);
    assert!(
        !diagnose(&soon, NOW)
            .to_string()
            .contains("last renewal failed")
    );
    soon["certificates"][0]["last_renewal_failed"] = json!(true);
    assert!(
        diagnose(&soon, NOW)
            .to_string()
            .contains("and the last renewal failed"),
        "W473-F1: a failed renewal is not hidden by the expiry warning"
    );
    let mut old = healthy();
    old["captures"][0]["finished_at"] = json!(NOW - 27 * 3600);
    assert_eq!(states(&diagnose(&old, NOW), "backup"), ["warn"]);
}

/// Unreadable facts are unknown, never a silent pass.
#[test]
fn unknowns_are_reported_not_passed() {
    let mut host = healthy();
    host["machine"]["clock"]["synchronized"] = Value::Null;
    host["machine"]["selinux"] = Value::Null;
    host["machine"]["ssh"]["readable"] = json!(false);
    host["machine"]["firewall"]["readable"] = json!(false);
    host["machine"]["disk"]["total_bytes"] = Value::Null;
    host["machine"]["failed_units"]["readable"] = json!(false);
    host["machine"]["database"]["ping"] = json!("unknown");
    let diagnosis = diagnose(&host, NOW);
    assert_eq!(diagnosis["summary"], "unknown");
    for check in ["clock", "selinux", "ssh", "firewall", "database"] {
        assert_eq!(states(&diagnosis, check), ["unknown"], "{check}");
    }
    assert_eq!(
        states(
            &diagnose(&json!({"machine": healthy()["machine"]}), NOW),
            "backup"
        ),
        ["unknown"]
    );
}

#[test]
fn the_human_text_is_redacted_and_says_nothing_changed() {
    let mut host = healthy();
    host["sites"][0]["site_id"] = json!("blog1\u{1b}[31m");
    host["captures"] = json!([]);
    let text = human(&diagnose(&host, NOW));
    assert!(!text.contains('\u{1b}'), "{text}");
    assert!(text.starts_with("WARN    backup      rustiron "), "{text}");
    assert!(text.ends_with("Nothing was changed.\n"), "{text}");
}

#[test]
fn the_built_in_matrix_reads_and_passes_the_reviewed_stack() {
    let built_in: Value = serde_json::from_str(SUPPORT_MATRIX).unwrap();
    let now = built_in["reviewed_unix"].as_u64().unwrap() + DAY;
    let mut host = healthy();
    host["machine"]["stack"]["php"] = json!(["8.4.27"]);
    let diagnosis = diagnose_with(&host, now, &built_in);
    assert_eq!(states(&diagnosis, "support"), ["ok"; 4], "{diagnosis:#}");
    assert_eq!(built_in["schema"], "rustiron-support-matrix/1");
}

#[test]
fn unsupported_old_or_ending_versions_are_findings() {
    let mut host = healthy();
    host["machine"]["os"]["version"] = json!("9.6");
    host["machine"]["stack"]["openlitespeed"] = json!("1.9.3");
    host["machine"]["stack"]["php"] = json!(["8.3.9"]);
    host["machine"]["stack"]["mariadb"] = json!("11.4.2");
    let diagnosis = diagnose(&host, NOW);
    assert_eq!(
        states(&diagnosis, "support"),
        ["fail", "fail", "unknown", "fail"]
    );
    // A newer patch in the series is supported.
    let mut newer = healthy();
    newer["machine"]["stack"]["openlitespeed"] = json!("1.9.10");
    assert_eq!(states(&diagnose(&newer, NOW), "support"), ["ok"; 4]);
    // Near and past the end of life; an overdue review.
    assert_eq!(
        states(&diagnose(&healthy(), NOW + 300 * DAY), "support"),
        ["warn", "ok", "ok", "ok", "warn"]
    );
    assert_eq!(
        states(&diagnose(&healthy(), NOW + 550 * DAY), "support"),
        ["warn", "ok", "ok", "warn", "fail"]
    );
    // W562: PowerDNS only where it is installed.
    let mut with_dns = matrix();
    with_dns["components"].as_array_mut().unwrap().push(json!({
        "name": "powerdns", "label": "PowerDNS Authoritative", "series": "5.1",
        "minimum": "5.1.5", "end_of_life_unix": NOW + 500 * DAY, "when_installed": true}));
    assert_eq!(
        states(&diagnose_with(&healthy(), NOW, &with_dns), "support"),
        ["ok"; 4]
    );
    let mut dns_host = healthy();
    dns_host["machine"]["stack"]["powerdns"] = json!("5.1.5");
    assert_eq!(
        states(&diagnose_with(&dns_host, NOW, &with_dns), "support"),
        ["ok"; 5]
    );
    dns_host["machine"]["stack"]["powerdns"] = json!("5.0.7");
    assert_eq!(
        states(&diagnose_with(&dns_host, NOW, &with_dns), "support"),
        ["ok", "ok", "ok", "ok", "fail"]
    );
    // W651: Node.js and Bun optional runtimes are checked when installed.
    let mut with_runtimes = with_dns.clone();
    with_runtimes["components"]
        .as_array_mut()
        .unwrap()
        .push(json!({
        "name": "nodejs", "label": "Node.js", "series": "22",
        "minimum": "22.23.4", "end_of_life_unix": NOW + 500 * DAY, "when_installed": true}));
    with_runtimes["components"]
        .as_array_mut()
        .unwrap()
        .push(json!({
        "name": "bun", "label": "Bun", "series": "1",
        "minimum": "1.4.2", "end_of_life_unix": null, "when_installed": true}));
    let mut app_host = healthy();
    app_host["machine"]["stack"]["nodejs"] = json!("22.23.4");
    app_host["machine"]["stack"]["bun"] = json!("1.4.5");
    assert_eq!(
        states(&diagnose_with(&app_host, NOW, &with_runtimes), "support"),
        ["ok"; 6]
    );
    app_host["machine"]["stack"]["nodejs"] = json!("22.10.0");
    assert_eq!(
        states(&diagnose_with(&app_host, NOW, &with_runtimes), "support"),
        ["ok", "ok", "ok", "ok", "fail", "ok"]
    );
    let broken = diagnose_with(&healthy(), NOW, &Value::Null);
    assert_eq!(states(&broken, "support"), ["unknown"]);
}

#[test]
fn w633_app_unit_confinement_diagnosis_checks_effective_hardening() {
    let mut host = healthy();
    // Weakened hardening (no network restriction) -> warn
    host["sites"] = json!([{
        "site_id": "app_weak",
        "hostname": "weak.example.test",
        "state": "succeeded",
        "app_runtime": "node_22_v1",
        "app_active_release": "rel_1",
        "app_unit": {
            "unit": "rustiron-app@rs_app_weak.service",
            "active_state": "active",
            "no_new_privileges": "yes",
            "protect_system": "strict",
            "ip_address_deny": null,
            "private_network": "no",
            "selinux_context": null
        }
    }]);
    assert_eq!(states(&diagnose(&host, NOW), "app"), ["warn"]);

    // Systemd fs + network hardening present without dedicated SELinux MCS -> ok with truthful wording
    host["sites"][0]["app_unit"]["ip_address_deny"] = json!("any");
    let d_no_mac = diagnose(&host, NOW);
    assert_eq!(states(&d_no_mac, "app"), ["ok"]);
    let reason_no_mac = d_no_mac["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == "app")
        .unwrap()["reason"]
        .as_str()
        .unwrap();
    assert!(reason_no_mac.contains("no dedicated SELinux MCS app domain"));

    // Full systemd (including real systemd CIDR expansion of IPAddressDeny=any)
    // + dedicated SELinux MCS context -> verified (W640-F1)
    host["sites"][0]["app_unit"]["ip_address_deny"] = json!("0.0.0.0/0 ::/0");
    host["sites"][0]["app_unit"]["selinux_context"] =
        json!("system_u:system_r:rustiron_app_t:s0:c205");
    let d_full = diagnose(&host, NOW);
    assert_eq!(states(&d_full, "app"), ["ok"]);
    let reason_full = d_full["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == "app")
        .unwrap()["reason"]
        .as_str()
        .unwrap();
    assert!(reason_full.contains("SELinux MCS confinement"));

    // Unconfined SELinux context must not claim SELinux MCS confinement
    host["sites"][0]["app_unit"]["selinux_context"] =
        json!("system_u:system_r:unconfined_service_t:s0");
    let d_unconfined = diagnose(&host, NOW);
    let reason_unconfined = d_unconfined["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == "app")
        .unwrap()["reason"]
        .as_str()
        .unwrap();
    assert!(reason_unconfined.contains("no dedicated SELinux MCS app domain"));
}

#[test]
fn w656_diagnoses_postgresql_18_caddy_static_spa_and_app_db_selinux_subtypes() {
    let mut host = healthy();
    host["machine"]["stack"]["caddy"] = json!("2.10.2");
    host["machine"]["stack"]["postgresql"] = json!("18.7");
    host["machine"]["postgresql"] = json!({
        "installed": true,
        "ping": "responding",
        "listeners_beyond_loopback": 0,
    });
    host["machine"]["caddy"] = json!({
        "installed": true,
        "admin_port_listeners": 0,
    });
    host["sites"] = json!([
        {
            "site_id": "docs1",
            "hostname": "docs.example.test",
            "state": "succeeded",
            "app_runtime": "static_v1",
            "app_active_release": "rel_1"
        },
        {
            "site_id": "pgapp",
            "hostname": "pg.example.test",
            "state": "succeeded",
            "app_runtime": "bun_1_v1",
            "app_active_release": "rel_1",
            "app_unit": {
                "unit": "rustiron-app@rs_pgapp.service",
                "active_state": "active",
                "no_new_privileges": "yes",
                "protect_system": "strict",
                "ip_address_deny": "0.0.0.0/0 ::/0",
                "private_network": "no",
                "selinux_context": "system_u:system_r:rustiron_app_pg_t:s0:c240"
            }
        }
    ]);
    let diag = super::diagnose(&host, 1_795_478_400);
    assert_eq!(states(&diag, "caddy"), ["ok"]);
    assert_eq!(states(&diag, "app"), ["ok", "ok"]);
    let findings = diag["findings"].as_array().unwrap();
    assert!(
        findings
            .iter()
            .any(|f| f["check"] == "support" && f["subject"] == "PostgreSQL" && f["state"] == "ok")
    );
    assert!(
        findings
            .iter()
            .any(|f| f["check"] == "support" && f["subject"] == "Caddy" && f["state"] == "ok")
    );
    assert!(findings.iter().any(|f| {
        f["check"] == "app"
            && f["subject"] == "pgapp"
            && f["reason"]
                .as_str()
                .unwrap()
                .contains("SELinux MCS confinement")
    }));

    // Exposed PostgreSQL 5432, exposed Caddy 2019, and PostgreSQL 18.6 (< 18.7 floor) must fail.
    host["machine"]["stack"]["postgresql"] = json!("18.6");
    host["machine"]["postgresql"]["listeners_beyond_loopback"] = json!(1);
    host["machine"]["caddy"]["admin_port_listeners"] = json!(1);
    let bad = super::diagnose(&host, 1_795_478_400);
    assert_eq!(states(&bad, "caddy"), ["fail"]);
    let bad_findings = bad["findings"].as_array().unwrap();
    assert!(bad_findings.iter().any(|f| {
        f["check"] == "database" && f["subject"] == "PostgreSQL 18 network" && f["state"] == "fail"
    }));
    assert!(bad_findings.iter().any(|f| {
        f["check"] == "support" && f["subject"] == "PostgreSQL" && f["state"] == "fail"
    }));
}
