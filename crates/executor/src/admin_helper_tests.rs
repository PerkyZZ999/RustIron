use super::*;

fn request(step: AdminStep) -> AdminRequest {
    AdminRequest {
        operation_id: Id::try_from("op_w171".to_owned()).unwrap(),
        step,
    }
}

#[test]
fn every_step_round_trips() {
    for step in AdminStep::ALL {
        let bytes = request(step).encode();
        assert_eq!(AdminRequest::parse(&bytes), Ok(request(step)));
    }
}

#[test]
fn ols_status_is_one_exact_line_and_not_a_step() {
    assert!(is_ols_status(b"v1 ols_status\n"));
    for bytes in [
        &b"v1 ols_status"[..],
        b"v1 ols_status \n",
        b"V1 ols_status\n",
        b"v1 op_w202 ols_status\n",
        b"v1 ols_status\0\n",
    ] {
        assert!(!is_ols_status(bytes), "{bytes:?}");
    }
    assert!(
        AdminStep::ALL
            .iter()
            .all(|step| step.name() != "ols_status")
    );
    assert_eq!(
        AdminRequest::parse(b"v1 op_w202 ols_status\n"),
        Err(ExecutorError::InvalidRequest)
    );
}

#[test]
fn step_names_are_unique() {
    let mut names: Vec<_> = AdminStep::ALL.iter().map(|s| s.name()).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), AdminStep::ALL.len());
}

#[test]
fn rejects_anything_but_the_exact_form() {
    let long_id = format!("v1 {} account_reserve\n", "a".repeat(65));
    let oversized = format!(
        "v1 op_w171 account_reserve\n{}",
        " ".repeat(MAX_ADMIN_REQUEST_BYTES)
    );
    let cases: [&[u8]; 16] = [
        b"",
        b"v1 op_w171 account_reserve",
        b"v1 op_w171 account_reserve\r\n",
        b"v1 op_w171 account_reserve\n\n",
        b"v2 op_w171 account_reserve\n",
        b"v1  op_w171 account_reserve\n",
        b"v1 op_w171 account_reserve /srv/sites/x\n",
        b"v1 op_w171 account_reserve --uid=0\n",
        b"v1 op_w171\n",
        b"v1 op_w171 ACCOUNT_RESERVE\n",
        b"v1 op_w171 useradd\n",
        b"v1 ../etc account_reserve\n",
        b"v1 op_w171 launch_enrolled_job SELinuxContext=unconfined_t\n",
        b"v1 op_w171 account_reserve\xff\n",
        long_id.as_bytes(),
        oversized.as_bytes(),
    ];
    for case in cases {
        assert_eq!(
            AdminRequest::parse(case),
            Err(ExecutorError::InvalidRequest),
            "accepted {:?}",
            String::from_utf8_lossy(case)
        );
    }
}

#[test]
fn verb_step_table_is_closed() {
    use AdminStep as S;
    let allowed = |verb| -> Vec<AdminStep> {
        AdminStep::ALL
            .into_iter()
            .filter(|s| step_allowed(verb, *s))
            .collect()
    };
    // W457: an import's scrub runs under its provision; W501: a clone's;
    // W508: the retirement of a quarantined provision.
    assert_eq!(
        allowed(Verb::SiteProvision),
        [
            S::ProvisionStep,
            S::ImportScrub,
            S::CloneScrub,
            S::SiteRetire,
            S::SiteDelete,
            S::UpdateInventory,
            S::SiteQuotaSet
        ]
    );
    // W462: a certificate issuance asks for its one step; W464: a renewal
    // under its grant asks for the renewal step (the record decides).
    assert_eq!(
        allowed(Verb::CertificateIssue),
        [S::CertificateIssue, S::CertificateRenew]
    );
    assert_eq!(allowed(Verb::RestoreProbe), [S::ProbeRun]);
    // W516: an update asks for its open step or its open rollback.
    assert_eq!(
        allowed(Verb::SiteUpdate),
        [S::UpdateStep, S::UpdateRollback]
    );
    assert_eq!(allowed(Verb::BackupCapture), [S::CaptureRun]);
    // W543: a restore asks only for the open step of its open attempt.
    assert_eq!(allowed(Verb::SiteRestore), [S::RestoreStep]);
    // W563: a zone import asks for its one step; W565: once done, the read
    // of the zone it owns.
    assert_eq!(allowed(Verb::DnsZoneImport), [S::DnsImport, S::DnsZoneRead]);
    assert_eq!(allowed(Verb::DnsChange), [S::DnsChange]);
    assert_eq!(
        allowed(Verb::SiteCredentialRotate),
        [S::SiteCredentialRotate, S::SiteCredentialVerify]
    );
    let ols = [
        S::OlsPreflight,
        S::OlsConfigTest,
        S::OlsReload,
        S::OlsVerify,
        S::OlsStart,
        S::OlsStop,
        S::PageCacheInstall,
        S::PageCacheRemove,
        S::OlsBootstrapConfirm,
    ];
    assert_eq!(allowed(Verb::ConfigActivate), ols);
    // W387: only an ejection stops or restores the site's Rustiron PHP.
    let mut eject = ols.to_vec();
    eject.extend([S::EjectPhpStop, S::EjectPhpRestore]);
    assert_eq!(allowed(Verb::SiteEject), eject);
}

#[test]
fn ols_steps_have_exact_wire_names() {
    for (step, name) in [
        (AdminStep::OlsPreflight, "ols_preflight"),
        (AdminStep::OlsConfigTest, "ols_config_test"),
        (AdminStep::OlsReload, "ols_reload"),
        (AdminStep::OlsVerify, "ols_verify"),
        (AdminStep::OlsStart, "ols_start"),
        (AdminStep::OlsStop, "ols_stop"),
        (AdminStep::PageCacheInstall, "page_cache_install"),
        (AdminStep::PageCacheRemove, "page_cache_remove"),
        (AdminStep::OlsBootstrapConfirm, "ols_bootstrap_confirm"),
        (AdminStep::EjectPhpStop, "eject_php_stop"),
        (AdminStep::EjectPhpRestore, "eject_php_restore"),
    ] {
        let line = format!("v1 op_w200 {name}\n");
        assert_eq!(
            AdminRequest::parse(line.as_bytes()).map(|r| r.step),
            Ok(step)
        );
    }
    for hostile in [
        &b"v1 op_w200 ols_reload lshttpd.service\n"[..],
        b"v1 op_w200 ols_verify --address=10.0.0.1:80\n",
        b"v1 op_w200 ols_config_test;sh\n",
        b"v1 op_w200 OLS_PREFLIGHT\n",
        b"v1 op_w200 ols_restart\n",
        b"v1 op_w355 ols_start lshttpd.service\n",
        b"v1 op_w355 ols_reload_or_restart\n",
        b"v1 op_w355 OLS_START\n",
        b"v1 op_w413 boot-restore-ejected-php\n",
    ] {
        assert_eq!(
            AdminRequest::parse(hostile),
            Err(ExecutorError::InvalidRequest)
        );
    }
}

const ADMIN_TE: &str = include_str!("../../../policy/selinux/rustiron_admin.te");

fn rules(te: &str) -> String {
    te.lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(rustiron_lab_records)]
#[test]
fn the_helper_unit_reaches_only_the_ols_listener_address() {
    let unit = include_str!("../../../lab/s10/rustiron-s10-lab-admin-helper.service");
    let lines: Vec<&str> = unit.lines().map(str::trim).collect();
    assert!(!lines.iter().any(|l| l.starts_with("PrivateNetwork=")));
    assert!(lines.contains(&"IPAddressDeny=any"));
    let allow: Vec<_> = lines
        .iter()
        .filter(|l| l.starts_with("IPAddressAllow="))
        .collect();
    assert_eq!(allow, [&"IPAddressAllow=192.168.122.186/32"]);
    assert!(lines.contains(&"RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET"));
}

#[cfg(rustiron_lab_records)]
#[test]
fn only_the_helper_reads_proc_net_and_connects_to_one_ols_port() {
    let admin = rules(ADMIN_TE);
    // W200: exactly one TCP connect grant, to the one lab listener port type.
    assert_eq!(admin.matches("name_connect").count(), 1);
    assert!(admin.contains("allow rustiron_admin_t rustiron_ols_port_t:tcp_socket name_connect;"));
    // The one local port label C07 accepts.
    assert_eq!(
        include_str!("../../../lab/s10/c07_ports.txt").trim(),
        "rustiron_ols_port_t tcp 8090"
    );
    assert!(admin.contains("kernel_read_network_state(rustiron_admin_t)"));
    for broad in [
        "unreserved_port_t",
        "http_port_t",
        "corenet_tcp_connect_all",
        "corenet_tcp_connect_generic",
        "name_bind",
        "node_bind",
        "udp_socket",
        "rawip_socket",
        "kernel_read_system_state",
        "rustiron_ols_generation_t:dir { write",
        "manage_files_pattern(rustiron_admin_t, rustiron_ols_generation_t",
    ] {
        assert!(!admin.contains(broad), "admin policy grants {broad}");
    }
    let executor = rules(EXECUTOR_TE);
    for word in [
        "proc_net",
        "network_state",
        "tcp_socket",
        "name_connect",
        "rustiron_ols_port_t",
    ] {
        assert!(!executor.contains(word), "executor policy grants {word}");
    }
}

/// W358: on a clean AlmaLinux 10.2 host, `quotaon` runs in the base
/// `quota_t` domain and was refused the write to the stdout file that PID 1
/// opened in the helper's runtime directory, so the W335 readiness check
/// always answered `quota_state_unknown`. The helper's metadata check of
/// `quotaon` (`quota_exec_t`) was refused too. The rules stay as narrow as
/// the W318 reader rules: write to that one file type, no open or create.
#[test]
fn quota_tools_can_write_their_unit_output_and_nothing_more() {
    let admin = rules(ADMIN_TE);
    assert!(admin.contains("allow quota_t rustiron_admin_run_t:file { getattr write append };"));
    assert!(admin.contains("dontaudit quota_t rustiron_admin_run_t:file ioctl;"));
    assert!(admin.contains("allow rustiron_admin_t quota_exec_t:file getattr;"));
    // systemd-run's access(X_OK) probe of quotaon: refused and not audited.
    assert!(admin.contains("dontaudit rustiron_admin_t quota_exec_t:file execute;"));
    for broad in [
        "quota_t rustiron_admin_run_t:file { getattr open",
        "quota_t rustiron_admin_run_t:dir",
        "manage_files_pattern(quota_t",
        "domtrans_pattern(rustiron_admin_t, quota_exec_t",
        "quota_exec_t:file { getattr execute",
    ] {
        assert!(!admin.contains(broad), "admin policy grants {broad}");
    }
    // The executor domain keeps no quota authority; the helper runs the tools.
    assert!(!rules(EXECUTOR_TE).contains("quota"));
}

/// W361: `systemctl is-enabled -- mariadb.service` in the provision Verify
/// step (`serving_survives_boot`) stats the vendor unit file
/// (`mysqld_unit_file_t`) before it asks PID 1. PID 1 answers the state over
/// D-Bus, and W358 recorded `enabled` with the stat refused, so the stat
/// result is unused. The helper gets no access to that type; the refusal is
/// kept out of the audit log.
#[test]
fn mariadb_unit_file_stat_is_refused_without_audit() {
    let admin = rules(ADMIN_TE);
    assert!(admin.contains("dontaudit rustiron_admin_t mysqld_unit_file_t:file getattr;"));
    assert!(admin.contains("policy_module(rustiron_admin, 0.5.6)"));
    for broad in [
        "allow rustiron_admin_t mysqld_unit_file_t",
        "mysqld_unit_file_t:service",
        "systemd_read_all_unit_files",
        "systemd_getattr_all_unit_files",
    ] {
        assert!(!admin.contains(broad), "admin policy grants {broad}");
    }
}

/// W566 (W564-F5): the helper may read `pdns_control`'s metadata for
/// systemd-run's check; it never executes it.
#[test]
fn pdns_control_is_checked_by_metadata_only() {
    let admin = rules(ADMIN_TE);
    assert!(admin.contains("allow rustiron_admin_t pdns_control_exec_t:file getattr;"));
    assert!(admin.contains("dontaudit rustiron_admin_t pdns_control_exec_t:file execute;"));
    for broad in [
        "allow rustiron_admin_t pdns_control_exec_t:file { getattr execute",
        "allow rustiron_admin_t pdns_control_exec_t:file execute",
        "pdns_control_t",
        "pdns_var_lib_t",
    ] {
        assert!(!admin.contains(broad), "admin policy grants {broad}");
    }
}

/// W370: the page-cache removal lists the site's cache storage (`usr_t`,
/// created by OLS) before and after the purge job. The base `domain` rules
/// already allow that listing (W370 VM `sesearch`), so the module adds no
/// `usr_t` rule; the job deletes as the OLS account in its own unit.
#[test]
fn cache_storage_is_never_written_by_the_helper() {
    let admin = rules(ADMIN_TE);
    for broad in [
        "files_list_usr",
        "files_manage_usr",
        "files_delete_usr",
        "files_rw_usr",
        "files_manage_generic_usr",
        "usr_t:dir { write",
        "usr_t:file",
    ] {
        assert!(!admin.contains(broad), "admin policy grants {broad}");
    }
}

const EXECUTOR_TE: &str = include_str!("../../../policy/selinux/rustiron_executor.te");

#[test]
fn executor_policy_holds_no_administrative_authority() {
    let forbidden = [
        "seutil_",
        "semanage",
        "usermanage_",
        "useradd",
        "load_policy",
        "setfiles",
        "systemd_config_all_services",
        "systemd_start",
        "init_start",
        "init_stop",
        "unconfined_domain",
        "permissive ",
        "etc_t",
    ];
    let rules = EXECUTOR_TE
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n")
        // The one SELinux-utility read the executor keeps (W173): the
        // generated local rules file, for category allocation.
        .replace("seutil_read_file_contexts(rustiron_executor_t)", "");
    for word in forbidden {
        assert!(!rules.contains(word), "executor policy grants {word}");
    }
}

#[path = "admin_helper_tests/authorize.rs"]
mod authorize;

/// W186: request lines are read concurrently and within a whole deadline;
/// decisions stay on the one thread that owns the helper.
#[path = "admin_helper_tests/serving.rs"]
mod serving;
