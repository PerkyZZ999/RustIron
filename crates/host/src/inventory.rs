//! Exact inventories for installer preflight staging roots.

use std::{collections::BTreeMap, io};

use rustiron_host::staged_payload::StagedPayload;

pub(crate) const HOST_TOOL: &str = "usr/libexec/rustiron/rustiron-host";

pub(crate) fn management_inventory(
    stage: &StagedPayload,
) -> io::Result<BTreeMap<&'static str, u32>> {
    let mut expected = management_files();
    // The published v0.4 management payload predates this executable.
    if stage.digest(HOST_TOOL).is_none() {
        expected.remove(HOST_TOOL);
    }
    stage.verify_inventory(&expected)?;
    Ok(expected)
}

pub(crate) fn valid_site_account(account: &str) -> bool {
    let Some(site) = account.strip_prefix("rs_") else {
        return false;
    };
    let mut bytes = site.bytes();
    site.len() <= 32
        && bytes.next().is_some_and(|first| first.is_ascii_lowercase())
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

pub(crate) fn management_files() -> BTreeMap<&'static str, u32> {
    BTreeMap::from([
        ("etc/my.cnf.d/zz-rustiron-loopback.cnf", 0o644),
        ("etc/sudoers.d/rustiron-mcp", 0o440),
        (
            "etc/systemd/journald.conf.d/50-rustiron-persistent.conf",
            0o644,
        ),
        (
            "etc/systemd/system/lshttpd.service.d/50-rustiron-killmode.conf",
            0o644,
        ),
        (
            "etc/systemd/system/lshttpd.service.d/51-rustiron-boot-guard.conf",
            0o644,
        ),
        ("etc/systemd/system/rustiron-app-b@.service", 0o644),
        ("etc/systemd/system/rustiron-app-web-b@.service", 0o644),
        ("etc/systemd/system/rustiron-app-web@.service", 0o644),
        ("etc/systemd/system/rustiron-app-worker@.service", 0o644),
        ("etc/systemd/system/rustiron-app@.service", 0o644),
        ("etc/systemd/system/rustiron-site-php@.service", 0o644),
        ("etc/systemd/system/rustiron-site-php@.socket", 0o644),
        (
            "etc/systemd/system/rustiron-site-sandbox-check@.service",
            0o644,
        ),
        (
            "etc/systemd/system/rustiron-site-sandbox-check@.timer",
            0o644,
        ),
        ("usr/bin/rustiron", 0o755),
        (
            "usr/lib/systemd/system/rustiron-admin-helper.service",
            0o644,
        ),
        (
            "usr/lib/systemd/system/rustiron-alert-checkin.service",
            0o644,
        ),
        ("usr/lib/systemd/system/rustiron-alert-checkin.timer", 0o644),
        ("usr/lib/systemd/system/rustiron-caddy.service", 0o644),
        ("usr/lib/systemd/system/rustiron-coordinator.service", 0o644),
        ("usr/lib/systemd/system/rustiron-executor.service", 0o644),
        ("usr/lib/systemd/system/rustiron-mail-relay@.service", 0o644),
        ("usr/lib/systemd/system/rustiron-mail-relay@.socket", 0o644),
        (
            "usr/lib/systemd/system/rustiron-ols-boot-guard.service",
            0o644,
        ),
        (
            "usr/lib/systemd/system/rustiron-scheduled-capture-check.service",
            0o644,
        ),
        (
            "usr/lib/systemd/system/rustiron-scheduled-capture-check.timer",
            0o644,
        ),
        (
            "usr/lib/systemd/system/rustiron-scheduled-capture.service",
            0o644,
        ),
        (
            "usr/lib/systemd/system/rustiron-scheduled-capture.timer",
            0o644,
        ),
        ("usr/lib/systemd/system/rustiron-site-cron.service", 0o644),
        ("usr/lib/systemd/system/rustiron-site-cron.timer", 0o644),
        ("usr/lib/systemd/system/rustiron-store-netns.service", 0o644),
        (
            "usr/lib/systemd/system/rustiron-store-relay@.service",
            0o644,
        ),
        ("usr/lib/systemd/system/rustiron-store-relay@.socket", 0o644),
        ("usr/lib/sysusers.d/rustiron-coordinator.conf", 0o644),
        ("usr/libexec/rustiron/alert-checkin", 0o755),
        ("usr/libexec/rustiron/check-site-sandbox", 0o755),
        ("usr/libexec/rustiron/jobs/capture-manifest", 0o755),
        ("usr/libexec/rustiron/jobs/migration-inventory", 0o755),
        ("usr/libexec/rustiron/jobs/restore-inventory", 0o755),
        ("usr/libexec/rustiron/mail-relay", 0o755),
        ("usr/libexec/rustiron/rustiron-admin-helper", 0o755),
        ("usr/libexec/rustiron/rustiron-control", 0o755),
        ("usr/libexec/rustiron/rustiron-executor", 0o755),
        (HOST_TOOL, 0o755),
        ("usr/libexec/rustiron/rustiron-mcp", 0o755),
        ("usr/libexec/rustiron/store-netns", 0o755),
        ("usr/share/doc/rustiron/README.md", 0o644),
        ("usr/share/licenses/rustiron/LICENSE", 0o644),
        ("usr/share/rustiron/ols/httpd_config.conf", 0o644),
        ("usr/share/rustiron/ols/php-health.php", 0o644),
        ("usr/share/rustiron/postgres/pg_hba.conf", 0o644),
        (
            "usr/share/rustiron/postgres/zz-rustiron-loopback.conf",
            0o644,
        ),
        ("usr/share/rustiron/rustiron-mail-relay.php", 0o644),
        ("usr/share/rustiron/selinux/rustiron_admin.pp", 0o644),
        ("usr/share/rustiron/selinux/rustiron_app.pp", 0o644),
        ("usr/share/rustiron/selinux/rustiron_caddy.pp", 0o644),
        ("usr/share/rustiron/selinux/rustiron_capture.pp", 0o644),
        ("usr/share/rustiron/selinux/rustiron_coordinator.pp", 0o644),
        ("usr/share/rustiron/selinux/rustiron_executor.pp", 0o644),
        (
            "usr/share/rustiron/selinux/rustiron_job_credential.pp",
            0o644,
        ),
        ("usr/share/rustiron/selinux/rustiron_mail_relay.pp", 0o644),
        ("usr/share/rustiron/selinux/rustiron_php.pp", 0o644),
        ("usr/share/rustiron/selinux/rustiron_store_relay.pp", 0o644),
    ])
}

pub(crate) fn job_files() -> BTreeMap<&'static str, u32> {
    BTreeMap::from([
        ("usr/libexec/rustiron/jobs/mariadb", 0o755),
        ("usr/libexec/rustiron/jobs/mariadb-dump", 0o755),
        ("usr/libexec/rustiron/jobs/restic", 0o755),
    ])
}

pub(crate) const STATE_DIRECTORIES: &[(&str, u32)] = &[
    ("etc/rustiron", 0o700),
    ("etc/rustiron/credentials", 0o700),
    ("etc/rustiron/credentials/sites", 0o700),
    ("etc/rustiron/receipt-key", 0o700),
    ("var/lib/rustiron", 0o700),
    ("var/lib/rustiron/executor", 0o700),
    ("var/lib/rustiron/admission", 0o700),
    ("var/lib/rustiron/scratch", 0o700),
    ("var/lib/rustiron/manifests", 0o2700),
    ("var/lib/rustiron/recipes", 0o755),
    ("var/lib/rustiron/ols-package", 0o700),
    ("var/lib/rustiron/migration-intake", 0o700),
    ("var/lib/rustiron/update-intake", 0o700),
    ("var/lib/rustiron/dns-intake", 0o700),
    ("etc/rustiron-ols", 0o755),
    ("etc/rustiron-ols/generations", 0o755),
    ("etc/rustiron-caddy", 0o755),
    ("etc/rustiron-caddy/generations", 0o755),
    ("etc/rustiron-ejected", 0o755),
    ("srv/sites", 0o755),
    ("srv/restore-probes", 0o755),
];

pub(crate) const MODULES: &[&str] = &[
    "rustiron_admin",
    "rustiron_app",
    "rustiron_caddy",
    "rustiron_capture",
    "rustiron_coordinator",
    "rustiron_executor",
    "rustiron_job_credential",
    "rustiron_mail_relay",
    "rustiron_php",
    "rustiron_store_relay",
];

pub(crate) const SYSUSERS: &str = "usr/lib/sysusers.d/rustiron-coordinator.conf";
pub(crate) const SYSUSERS_USERS: &[&str] =
    &["rustiron-coordinator", "rustiron-acme", "rustiron-caddy"];
pub(crate) const SYSUSERS_GROUPS: &[&str] = &[
    "rustiron-coordinator",
    "rustiron-requesters",
    "rustiron-agents",
    "rustiron-acme",
    "rustiron-caddy",
];
pub(crate) const LSPHP: &str = "usr/local/lsws/lsphp84/bin/lsphp";
pub(crate) const PARENT_TEMPLATE: &str = "usr/share/rustiron/ols/httpd_config.conf";
