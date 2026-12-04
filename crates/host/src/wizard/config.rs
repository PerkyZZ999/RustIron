//! Install wizard inputs and validation against the enrollment contract.

use std::{
    io::{self, BufRead, Write},
    net::Ipv4Addr,
};

use clap::{Args, ValueEnum};
use serde::Serialize;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
#[value(rename_all = "snake_case")]
pub(super) enum Ingress {
    OlsOnly,
    CaddyOnly,
    CaddyMultiIp,
    CaddyEdgeOverOls,
}

#[derive(Args, Serialize)]
pub(super) struct Config {
    #[arg(long, default_value = "rustiron_host_1")]
    pub host_id: String,
    #[arg(long, default_value = "epoch_1")]
    pub host_epoch: String,
    #[arg(long, default_value = "203.0.113.10")]
    pub public_ipv4: Ipv4Addr,
    #[arg(long, default_value_t = 22)]
    pub ssh_port: u16,
    #[arg(skip = true)]
    pub dhcpv6_client: bool,
    #[arg(long, default_value = "RustironPublic")]
    pub ols_listener: String,
    #[arg(long, default_value_t = 80)]
    pub ols_http_port: u16,
    #[arg(long, default_value_t = 443)]
    pub ols_tls_port: u16,
    #[arg(long, default_value_t = 7080)]
    pub ols_webadmin_port: u16,
    #[arg(long, default_value = "operator_signer")]
    pub issuer: String,
    #[arg(long, default_value = "policy_1")]
    pub signer_policy_epoch: String,
    #[arg(long, default_value = "https://acme-v02.api.letsencrypt.org/directory")]
    pub acme_directory: String,
    #[arg(long, default_value = "3001-3099")]
    pub uid_range: String,
    #[arg(long, default_value = "201-299")]
    pub category_range: String,
    #[arg(long, default_value_t = 5 * 1024 * 1024)]
    pub quota_block_hard_kib: u64,
    #[arg(long, default_value_t = 500_000)]
    pub quota_inode_hard: u64,
    #[arg(long, default_value_t = 40)]
    pub sites_xfs_loopback_gib: u16,
    #[arg(skip = 3600_u32)]
    pub blast_window_seconds: u32,
    #[arg(skip = 64_u32)]
    pub blast_max_admissions: u32,
    #[arg(skip = 16_u32)]
    pub blast_max_ols_reloads: u32,
    #[arg(skip = 16_u32)]
    pub blast_max_served_sites: u32,
    #[arg(skip = true)]
    pub enable_console: bool,
    #[arg(long, default_value_t = 4319)]
    pub console_port: u16,
    #[arg(long)]
    pub console_domain: Option<String>,
    #[arg(
        long,
        default_value = "packaging/profiles/alma10-epel-el10_3-job-tools.toml"
    )]
    pub job_profile: String,
    #[arg(long, value_enum, default_value = "ols_only")]
    pub ingress_mode: Ingress,
    #[arg(long)]
    pub caddy_ipv4: Option<Ipv4Addr>,
    #[arg(long, default_value_t = 8080)]
    pub ols_loopback_port: u16,
    #[arg(long)]
    pub enable_postgres: bool,
}

impl Config {
    pub(super) fn validate(&self) -> io::Result<()> {
        self.validate_enrollment()?;
        self.validate_network()?;
        if self.sites_xfs_loopback_gib > 4096 {
            return Err(refuse("--sites-xfs-loopback-gib must be 0..4096"));
        }
        if self.enable_console {
            if self.console_port < 1024 || self.console_port == 3306 {
                return Err(refuse("--console-port must be 1024..65535 and never 3306"));
            }
            if self
                .console_domain()
                .is_some_and(|domain| !valid_domain(&domain))
            {
                return Err(refuse("--console-domain must be an FQDN"));
            }
        }
        Ok(())
    }

    fn validate_enrollment(&self) -> io::Result<()> {
        for (name, value) in [
            ("--host-id", &self.host_id),
            ("--host-epoch", &self.host_epoch),
            ("--issuer", &self.issuer),
            ("--signer-policy-epoch", &self.signer_policy_epoch),
        ] {
            if !(1..=64).contains(&value.len())
                || !value
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
            {
                return Err(refuse(format!(
                    "{name} must be 1..64 ASCII letters, digits, '_' or '-'"
                )));
            }
        }
        if self.issuer == "rustiron_coordinator" {
            return Err(refuse(
                "--issuer must differ from requester rustiron_coordinator",
            ));
        }
        let listener = self.ols_listener.as_bytes();
        if !(1..=29).contains(&listener.len())
            || !listener[0].is_ascii_alphabetic()
            || !listener
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || *c == b'_')
        {
            return Err(refuse(
                "--ols-listener must start with a letter and be 1..29 ASCII alphanumerics/_",
            ));
        }
        check_range("--uid-range", &self.uid_range, 2000, 59_999)?;
        check_range("--category-range", &self.category_range, 1, 1023)?;
        if !(64 * 1024..=16 * 1024 * 1024 * 1024).contains(&self.quota_block_hard_kib) {
            return Err(refuse(
                "--quota-block-hard-kib is outside allowed site quota bounds",
            ));
        }
        if !(1_000..=100_000_000).contains(&self.quota_inode_hard) {
            return Err(refuse(
                "--quota-inode-hard is outside allowed site inode bounds",
            ));
        }

        let directory = &self.acme_directory;
        if directory.len() > 256
            || !directory
                .bytes()
                .all(|c| (33..=126).contains(&c) && !matches!(c, b'"' | b'\\' | b'\'' | b'`'))
            || !directory
                .strip_prefix("https://")
                .is_some_and(|host| !host.is_empty() && !host.starts_with('/'))
        {
            return Err(refuse(
                "--acme-directory must be a plain ASCII https:// URL with a host (<= 256 chars)",
            ));
        }
        Ok(())
    }

    fn validate_network(&self) -> io::Result<()> {
        if !unicast(self.public_ipv4) {
            return Err(refuse("--public-ipv4 must be a unicast IPv4 address"));
        }
        if matches!(self.ssh_port, 0 | 53 | 80 | 443) {
            return Err(refuse("--ssh-port must be 1..65535 and not 53, 80, or 443"));
        }
        let (http, tls, admin) = (
            self.ols_http_port,
            self.ols_tls_port,
            self.ols_webadmin_port,
        );
        if [http, tls, admin].contains(&0) || http == tls || http == admin || tls == admin {
            return Err(refuse(
                "OLS HTTP, TLS, and WebAdmin ports must be distinct valid ports",
            ));
        }
        if self.ingress_mode == Ingress::CaddyMultiIp {
            let ip = self
                .caddy_ipv4
                .ok_or_else(|| refuse("--caddy-ipv4 is required with caddy_multi_ip"))?;
            if !unicast(ip) || ip == self.public_ipv4 {
                return Err(refuse(
                    "--caddy-ipv4 must be a distinct unicast IPv4 address",
                ));
            }
        } else if self.caddy_ipv4.is_some() {
            return Err(refuse("--caddy-ipv4 is only valid with caddy_multi_ip"));
        }
        if self.ingress_mode == Ingress::CaddyEdgeOverOls
            && (self.ols_loopback_port < 1024
                || [2019, 3306, 5432, admin].contains(&self.ols_loopback_port))
        {
            return Err(refuse(
                "--ols-loopback-port must be an unprivileged port other than 2019, 3306, 5432, or WebAdmin",
            ));
        }
        Ok(())
    }

    pub(super) fn console_domain(&self) -> Option<String> {
        self.console_domain
            .as_ref()
            .map(|domain| domain.trim().to_ascii_lowercase())
    }

    pub(super) fn prompt(
        &mut self,
        input: &mut impl BufRead,
        output: &mut impl Write,
    ) -> io::Result<()> {
        writeln!(
            output,
            "\nRustIron Installation Wizard (AlmaLinux 10 x86_64 — Experimental Pre-Release)"
        )?;
        writeln!(output, "Private signing keys stay off-host.\n")?;
        let mut ask = |label, default: &str| ask(input, output, label, default);
        self.host_id = ask("Host ID", &self.host_id)?;
        self.host_epoch = ask("Host epoch", &self.host_epoch)?;
        self.public_ipv4 = parse_answer(
            "Host public IPv4 address",
            &ask("Host public IPv4 address", &self.public_ipv4.to_string())?,
        )?;
        self.ssh_port = parse_answer(
            "SSH port",
            &ask(
                "SSH port (must not be 53/80/443)",
                &self.ssh_port.to_string(),
            )?,
        )?;
        self.issuer = ask("Off-host plan signer issuer ID", &self.issuer)?;
        self.signer_policy_epoch = ask("Signer policy epoch", &self.signer_policy_epoch)?;
        self.acme_directory = ask("ACME directory URL", &self.acme_directory)?;
        self.sites_xfs_loopback_gib = parse_answer(
            "Loopback XFS usrquota size",
            &ask(
                "Loopback XFS usrquota size for /srv/sites in GiB (0 = existing disk)",
                &self.sites_xfs_loopback_gib.to_string(),
            )?,
        )?;
        self.enable_console = match ask(
            "Configure loopback Console Admin Panel? (yes/no)",
            if self.enable_console { "yes" } else { "no" },
        )?
        .to_ascii_lowercase()
        .as_str()
        {
            "y" | "yes" => true,
            "n" | "no" => false,
            _ => return Err(refuse("Console setup expects yes or no")),
        };
        if self.enable_console {
            let domain = ask(
                "Optional HTTPS hostname for Console (leave blank for SSH tunnel only)",
                self.console_domain.as_deref().unwrap_or_default(),
            )?;
            self.console_domain = (!domain.is_empty()).then_some(domain);
        }
        Ok(())
    }
}

fn refuse(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn unicast(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast()
}

fn check_range(name: &str, value: &str, min: u64, max: u64) -> io::Result<()> {
    fn number(value: &str) -> Option<u64> {
        (value.len() <= 10 && value.bytes().all(|c| c.is_ascii_digit()))
            .then(|| value.parse().ok())
            .flatten()
    }
    let (start, end) = value
        .split_once('-')
        .and_then(|(a, b)| Some((number(a)?, number(b)?)))
        .ok_or_else(|| refuse(format!("{name} must be MIN-MAX")))?;
    if !(min <= start && start <= end && end <= max) {
        return Err(refuse(format!("{name} must be ordered inside {min}-{max}")));
    }
    Ok(())
}

fn valid_domain(domain: &str) -> bool {
    domain.len() <= 253
        && domain.contains('.')
        && domain.split('.').all(|part| {
            let bytes = part.as_bytes();
            (1..=63).contains(&bytes.len())
                && bytes[0].is_ascii_alphanumeric()
                && bytes[bytes.len() - 1].is_ascii_alphanumeric()
                && bytes
                    .iter()
                    .all(|c| c.is_ascii_alphanumeric() || *c == b'-')
        })
}

fn ask(
    input: &mut impl BufRead,
    output: &mut impl Write,
    label: &str,
    default: &str,
) -> io::Result<String> {
    write!(output, "{label} [{default}]: ")?;
    output.flush()?;
    let mut line = String::new();
    if input.read_line(&mut line)? == 0 {
        return Err(refuse(
            "interactive input ended before all choices were read",
        ));
    }
    let value = line.trim();
    Ok(if value.is_empty() { default } else { value }.to_owned())
}

fn parse_answer<T: std::str::FromStr>(label: &str, answer: &str) -> io::Result<T> {
    answer
        .parse()
        .map_err(|_| refuse(format!("invalid {label}")))
}
