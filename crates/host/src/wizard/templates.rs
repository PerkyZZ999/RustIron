//! Install wizard file paths and fixed service content.

use super::config::Config;

pub(super) const SSH: &str = "etc/ssh/sshd_config.d/01-rustiron-ssh.conf";
pub(super) const LISTENER_DROPINS: [&str; 2] = [
    "etc/systemd/system/rustiron-admin-helper.service.d/10-ols-listener.conf",
    "etc/systemd/system/rustiron-site-cron.service.d/10-ols-listener.conf",
];
pub(super) const CONSOLE_ENV: &str = "etc/rustiron-console/env";
pub(super) const CONSOLE_UNIT: &str = "etc/systemd/system/rustiron-console.service";
const OBSERVATION: &str = "/var/lib/rustiron-console/observe/observation.json";
pub(super) const CONSOLE_FILES: [(&str, &str, u32); 7] = [
    (CONSOLE_UNIT, CONSOLE_SERVICE, 0o644),
    (
        "usr/local/libexec/rustiron-console/rustiron-console-observe",
        include_str!("../../../../packaging/console/rustiron-console-observe"),
        0o755,
    ),
    (
        "etc/systemd/system/rustiron-console-observe.service",
        OBSERVE_SERVICE,
        0o644,
    ),
    (
        "etc/systemd/system/rustiron-console-observe.timer",
        OBSERVE_TIMER,
        0o644,
    ),
    (
        "usr/local/libexec/rustiron-console/rustiron-console-backup",
        include_str!("../../../../packaging/console/rustiron-console-backup"),
        0o755,
    ),
    (
        "etc/systemd/system/rustiron-console-backup.service",
        BACKUP_SERVICE,
        0o644,
    ),
    (
        "etc/systemd/system/rustiron-console-backup.timer",
        BACKUP_TIMER,
        0o644,
    ),
];

pub(super) fn ssh(cfg: &Config) -> String {
    format!(
        "# Rustiron SSH hardening (overrides cloud-init 50-cloud-init.conf).\nPort {}\n\
         PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin prohibit-password\n",
        cfg.ssh_port
    )
}

pub(super) fn listener(cfg: &Config) -> String {
    format!(
        "# Rustiron enrolled OLS listener IP allowlist (W646).\n[Service]\nIPAddressAllow={}/32\n",
        cfg.public_ipv4
    )
}

pub(super) fn console_env(cfg: &Config, token: &str) -> String {
    use std::fmt::Write;
    let mut text = format!(
        "NODE_ENV=production\nRUSTIRON_CONSOLE_NO_FIXTURE=1\nRUSTIRON_CONSOLE_AUTH_REQUIRED=1\n\
         RUSTIRON_CONSOLE_PORT={}\nRUSTIRON_COORDINATOR_SOCKET=/run/rustiron-coordinator/control.sock\n\
         RUSTIRON_OBSERVATION={OBSERVATION}\nRUSTIRON_CONSOLE_AUTH_DB=/var/lib/rustiron-console/auth.sqlite\n\
         RUSTIRON_CONSOLE_MAIL_DB=/var/lib/rustiron-console/mail.sqlite\nRUSTIRON_CONSOLE_SETUP_TOKEN={token}\n",
        cfg.console_port
    );
    if let Some(domain) = cfg.console_domain() {
        let _ = writeln!(text, "RUSTIRON_CONSOLE_ORIGIN=https://{domain}");
    }
    text
}

const CONSOLE_SERVICE: &str = r"[Unit]
Description=Rustiron Console Admin Panel (loopback only, D-090 hardened)
After=network.target rustiron-coordinator.service

[Service]
Type=simple
User=rustiron-coordinator
Group=rustiron-coordinator
SupplementaryGroups=systemd-journal
WorkingDirectory=/opt/rustiron/console
EnvironmentFile=/etc/rustiron-console/env
ExecStart=/usr/local/bin/bun src/server.ts
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=read-only
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
LockPersonality=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
StateDirectory=rustiron-console
StateDirectoryMode=0700

[Install]
WantedBy=multi-user.target
";

const OBSERVE_SERVICE: &str = r"[Unit]
Description=Rustiron Console observation feed (journal + host status)
After=rustiron-executor.service
ConditionPathExists=/var/lib/rustiron/executor/fixture-journal.sqlite

[Service]
Type=oneshot
ExecStart=/usr/local/libexec/rustiron-console/rustiron-console-observe /var/lib/rustiron-console/observe/observation.json
Nice=10
UMask=0077
PrivateTmp=yes
";

const OBSERVE_TIMER: &str = r"[Unit]
Description=Refresh the Rustiron Console observation every 30 s

[Timer]
OnBootSec=30s
OnUnitActiveSec=30s
AccuracySec=5s

[Install]
WantedBy=timers.target
";

const BACKUP_SERVICE: &str = r"[Unit]
Description=Rustiron Console state backup (auth and mail SQLite)
ConditionPathExists=/var/lib/rustiron-console/auth.sqlite

[Service]
Type=oneshot
ExecStart=/usr/local/libexec/rustiron-console/rustiron-console-backup /var/lib/rustiron-console-backups
Nice=10
UMask=0077
PrivateTmp=yes
";

const BACKUP_TIMER: &str = r"[Unit]
Description=Back up the Rustiron Console state daily

[Timer]
OnCalendar=daily
RandomizedDelaySec=30m
Persistent=true

[Install]
WantedBy=timers.target
";
