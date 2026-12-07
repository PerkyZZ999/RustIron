//! Phases of the read-only AlmaLinux setup blueprint.

use std::fmt::Write;

use serde_json::{Value, json};

use crate::command::shell_quote;

use super::{
    config::{Config, Ingress},
    inspection::Facts,
    templates,
};

pub(super) fn build(config: &Config, facts: &Facts) -> Value {
    let mut steps = Vec::new();
    dependencies(&mut steps, config, facts);
    host_preparation(&mut steps, config, facts);
    installation_and_enrollment(&mut steps, config);
    console(&mut steps, config);
    json!({
        "schema": "rustiron-install-wizard-plan/1",
        "experimental": true,
        "private_keys_on_host": false,
        "config": config,
        "host_inspection": facts,
        "steps": steps,
    })
}

fn dependencies(steps: &mut Vec<Value>, config: &Config, facts: &Facts) {
    steps.push(json!({
        "id": "os_update_and_packages",
        "title": "Update AlmaLinux 10 and install pinned hosting dependencies",
        "automated_in_apply": false,
        "commands": BASE_PACKAGES,
    }));
    if config.enable_postgres {
        steps.push(json!({
            "id": "postgresql_18_setup",
            "title": "Install and harden PostgreSQL 18 (18.7+ PGDG EL-10, loopback + SCRAM-SHA-256)",
            "automated_in_apply": false,
            "already_installed": facts.postgres_installed(),
            "commands": POSTGRES_PACKAGES,
        }));
    }
}

fn host_preparation(steps: &mut Vec<Value>, config: &Config, facts: &Facts) {
    steps.push(json!({
        "id": "ssh_hardening",
        "title": "Enforce key-only SSH overriding cloud-init defaults",
        "automated_in_apply": true,
        "target_file": format!("/{}", templates::SSH),
        "content_preview": templates::ssh(config),
        "commands": ["sshd -t && systemctl reload sshd"],
    }));
    steps.push(json!({
        "id": "selinux_enforcing",
        "title": "Ensure SELinux Enforcing mode (reboot with /.autorelabel if disabled)",
        "automated_in_apply": true,
        "reboot_required": facts.selinux_reboot_needed,
        "commands": [
            "sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config",
            "touch /.autorelabel && systemctl reboot",
        ],
    }));
    let size = config.sites_xfs_loopback_gib;
    if size > 0 {
        steps.push(json!({
            "id": "sites_xfs_usrquota",
            "title": format!("Provision dedicated {size} GiB XFS usrquota volume for /srv/sites"),
            "automated_in_apply": false,
            "already_mounted": facts.sites_usrquota_mounted,
            "commands": [
                format!("truncate -s {size}G /var/lib/rustiron-sites.img"),
                "mkfs.xfs /var/lib/rustiron-sites.img".to_owned(),
                "mkdir -p /srv/sites && chmod 0755 /srv/sites".to_owned(),
                "echo '/var/lib/rustiron-sites.img /srv/sites xfs loop,usrquota 0 0' >> /etc/fstab".to_owned(),
                "mount -a && restorecon -v /srv/sites".to_owned(),
            ],
        }));
    }
}

fn installation_and_enrollment(steps: &mut Vec<Value>, config: &Config) {
    let profile = shell_quote(&config.job_profile);
    let host = "target/product-staging/release/rustiron-host";
    let signers = "--release-signers <RELEASE_SIGNERS> --release-signer-id <RELEASE_SIGNER_ID>";
    let roots = "<MANAGEMENT_ROOT> <HOST_JOB_ROOT>";
    steps.push(json!({
        "id": "stage_and_install_rustiron",
        "title": "Stage, verify off-host release signature (rustiron-release-v1), and install Rustiron",
        "automated_in_apply": false,
        "commands": [
            "cargo run --locked -q -p rustiron-build -- sqlite prepare --fetch".to_owned(),
            "sh packaging/stage-product.sh /var/tmp/rustiron-stage".to_owned(),
            format!("{host} stage-job-tools {profile} /var/tmp/rustiron-jobs"),
            "# Off-host on operator workstation: sign MANAGEMENT_ROOT/SHA256SUMS in namespace rustiron-release-v1".to_owned(),
            format!("{host} install-preflight {roots} {profile} {signers}"),
            format!("{host} assemble-install-root {roots} {profile} /root/rustiron-root"),
            format!("{host} install-product <INSTALL_ROOT> {roots} {profile} {signers}"),
        ],
    }));
    steps.push(json!({
        "id": "host_enrollment_and_dropins",
        "title": "Write enrolled policy.json, allowed_signers, and OLS listener drop-ins",
        "automated_in_apply": true,
        "dropin_files": templates::LISTENER_DROPINS.map(|path| format!("/{path}")),
        "dropin_content": templates::listener(config),
        "commands": [
            enrollment_command(config, host),
            format!("{host} enrollment-policy allowed-signers --out /etc/rustiron/allowed_signers --issuer {} --public-key <OPERATOR_PLAN_SIGNER_PUB>", shell_quote(&config.issuer)),
            "chmod 0400 /etc/rustiron/policy.json /etc/rustiron/allowed_signers".to_owned(),
            "restorecon -R -v /etc/rustiron".to_owned(),
            "systemctl daemon-reload && systemctl enable --now rustiron-admin-helper rustiron-executor rustiron-coordinator rustiron-site-cron.timer".to_owned(),
        ],
    }));
    steps.push(json!({
        "id": "firewall_zone",
        "title": "Apply enrolled rustiron firewalld zone",
        "automated_in_apply": false,
        "commands": [
            format!("{host} firewall-zone --apply"),
            format!("{host} firewall-zone --check"),
        ],
    }));
}

fn enrollment_command(cfg: &Config, host: &str) -> String {
    let ols = cfg.public_ipv4;
    let edge = cfg.ingress_mode == Ingress::CaddyEdgeOverOls;
    let upstream = format!("127.0.0.1:{}", cfg.ols_loopback_port);
    let http = if edge {
        upstream.clone()
    } else {
        format!("{ols}:{}", cfg.ols_http_port)
    };
    let mut command = format!(
        "{host} enrollment-policy policy --out /etc/rustiron/policy.json \
         --host-id {} --host-epoch {} --profile-digest <PROFILE_DIGEST_SHA256> \
         --requester rustiron_coordinator --requester-uid $(id -u rustiron-coordinator) \
         --issuer {} --signer-policy-epoch {} --verifier-sha256 $(sha256sum /usr/bin/ssh-keygen | awk '{{print $1}}') \
         --wordpress-sha256 <WORDPRESS_713_SHA256> --uid-range {} --category-range {} \
         --quota-block-hard-kib {} --quota-inode-hard {} --ols-listener {} --ols-address {http}",
        cfg.host_id,
        cfg.host_epoch,
        cfg.issuer,
        cfg.signer_policy_epoch,
        cfg.uid_range,
        cfg.category_range,
        cfg.quota_block_hard_kib,
        cfg.quota_inode_hard,
        cfg.ols_listener,
    );
    if !edge {
        let _ = write!(command, " --ols-tls-address {ols}:{}", cfg.ols_tls_port);
    }
    let _ = write!(
        command,
        " --ols-parent-sha256 <OLS_PARENT_SHA256_FROM_INSTALL> --ols-webadmin-port {}",
        cfg.ols_webadmin_port
    );
    let caddy_mode = match cfg.ingress_mode {
        Ingress::OlsOnly => None,
        Ingress::CaddyOnly => Some("caddy_only"),
        Ingress::CaddyMultiIp => Some("caddy_multi_ip"),
        Ingress::CaddyEdgeOverOls => Some("caddy_edge_over_ols"),
    };
    if let Some(mode) = caddy_mode {
        let ip = cfg.caddy_ipv4.unwrap_or(ols);
        let _ = write!(
            command,
            " --caddy-mode {mode} --caddy-http-address {ip}:80 --caddy-https-address {ip}:443 \
              --caddy-binary-sha256 $(sha256sum /usr/local/bin/caddy | awk '{{print $1}}')"
        );
        if edge {
            let _ = write!(command, " --caddy-ols-upstream {upstream}");
        }
    }
    let _ = write!(
        command,
        " --acme-directory {} --firewall-ssh-port {} --blast-radius-window-seconds {} \
          --blast-radius-max-admissions {} --blast-radius-max-ols-reloads {} --blast-radius-max-served-sites {}",
        shell_quote(&cfg.acme_directory),
        cfg.ssh_port,
        cfg.blast_window_seconds,
        cfg.blast_max_admissions,
        cfg.blast_max_ols_reloads,
        cfg.blast_max_served_sites,
    );
    if cfg.dhcpv6_client {
        command.push_str(" --firewall-dhcpv6-client");
    }
    command
}

fn console(steps: &mut Vec<Value>, config: &Config) {
    if !config.enable_console {
        return;
    }
    let mut notes = vec![
        "Install Bun binary to /usr/local/bin/bun (0755 root:root, SELinux bin_t) so systemd init_t can exec it.".to_owned(),
        "RUSTIRON_CONSOLE_AUTH_REQUIRED=1 blocks /api/observation until initial Admin setup completes with RUSTIRON_CONSOLE_SETUP_TOKEN.".to_owned(),
    ];
    if let Some(domain) = config.console_domain() {
        notes.push(format!(
            "Publish https://{domain} via signed proxy_site_provision -> 127.0.0.1:{}, \
             config_activate, certificate_issue, and HTTPS config_activate.",
            config.console_port
        ));
    }
    steps.push(json!({
        "id": "console_admin_panel",
        "title": "Install loopback D-090 Console Admin Panel with fail-closed Setup Token",
        "automated_in_apply": true,
        "target_unit": format!("/{}", templates::CONSOLE_UNIT),
        "target_env": format!("/{}", templates::CONSOLE_ENV),
        "notes": notes,
        "commands": [
            "systemctl daemon-reload && systemctl enable --now rustiron-console.service",
            "systemctl enable --now rustiron-console-observe.timer",
            "systemctl enable --now rustiron-console-backup.timer",
        ],
    }));
}

const BASE_PACKAGES: &[&str] = &[
    "dnf -y upgrade",
    "dnf -y install epel-release policycoreutils-python-utils selinux-policy-devel firewalld audit mariadb-server certbot restic nodejs xfsprogs",
    "dnf -y --enablerepo=crb install selinux-policy-targeted-extra",
    "rpm -Uvh https://rpms.litespeedtech.com/centos/litespeed-repo-1.3-1.el10.noarch.rpm",
    "dnf -y install openlitespeed lsphp84 lsphp84-common lsphp84-mysqlnd lsphp84-gd lsphp84-intl lsphp84-mbstring lsphp84-opcache lsphp84-xml lsphp84-zip lsphp84-curl",
];

const POSTGRES_PACKAGES: &[&str] = &[
    "curl -fsSL https://download.postgresql.org/pub/repos/yum/keys/PGDG-RPM-GPG-KEY-RHEL -o /etc/pki/rpm-gpg/PGDG-RPM-GPG-KEY-RHEL",
    "(cd /etc/pki/rpm-gpg && sha256sum -c /opt/rustiron/packaging/repos/pgdg-keys.sha256)",
    "install -m 0644 packaging/repos/rustiron-pgdg-18.repo /etc/yum.repos.d/rustiron-pgdg-18.repo",
    "dnf -y install postgresql18-server postgresql18 postgresql18-libs",
    "restorecon -RF /usr/pgsql-18/bin",
    "/usr/pgsql-18/bin/postgresql-18-setup initdb",
    "install -d -m 0700 -o postgres -g postgres /var/lib/pgsql/18/data/conf.d",
    "install -m 0600 -o postgres -g postgres /usr/share/rustiron/postgres/zz-rustiron-loopback.conf /var/lib/pgsql/18/data/conf.d/zz-rustiron-loopback.conf",
    "install -m 0600 -o postgres -g postgres /usr/share/rustiron/postgres/pg_hba.conf /var/lib/pgsql/18/data/pg_hba.conf",
    r#"grep -qxF "include_dir = 'conf.d'" /var/lib/pgsql/18/data/postgresql.conf || echo "include_dir = 'conf.d'" >> /var/lib/pgsql/18/data/postgresql.conf"#,
    "systemctl enable --now postgresql-18.service",
];
