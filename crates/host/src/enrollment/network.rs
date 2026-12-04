//! Validate and render listener, certificate, and firewall enrollment sections.

mod dns;

pub(super) use dns::Dns;

use std::{
    io,
    net::{IpAddr, SocketAddr},
};

use clap::Args;
use serde_json::{Value, json};

use super::{digest, missing_required};

#[derive(Args)]
pub(super) struct Ols {
    #[arg(long)]
    ols_listener: Option<String>,
    #[arg(long)]
    ols_address: Option<String>,
    #[arg(long)]
    ols_parent_sha256: Option<String>,
    #[arg(long, allow_negative_numbers = true)]
    ols_webadmin_port: Option<i64>,
    #[arg(long)]
    ols_tls_address: Option<String>,
}

impl Ols {
    pub(super) fn render(&self) -> io::Result<Option<Value>> {
        let (name, http, parent, admin) = (
            self.ols_listener.as_deref(),
            self.ols_address.as_deref(),
            self.ols_parent_sha256.as_deref(),
            self.ols_webadmin_port,
        );
        if matches!(
            (name, http, parent, admin, &self.ols_tls_address),
            (None, None, None, None, None)
        ) {
            return Ok(None);
        }
        let (Some(name), Some(http), Some(parent), Some(admin)) = (name, http, parent, admin)
        else {
            return Err(io::Error::other(
                "the ols section needs the listener, address, parent digest and WebAdmin port",
            ));
        };
        if !name
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic())
            || name.len() > 32
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return Err(io::Error::other(
                "--ols-listener must start with a letter: 1-32 letters, digits or '_'",
            ));
        }
        let (_, port) = address("--ols-address", http)?;
        if !(1..=65_535).contains(&admin) || admin == i64::from(port) {
            return Err(io::Error::other(
                "--ols-webadmin-port must be a port other than the listener port",
            ));
        }
        let mut section = json!({
            "listener": name, "address": http, "adopted": [], "lscache": [],
            "parent_sha256": digest("--ols-parent-sha256", parent)?, "webadmin_port": admin,
        });
        if let Some(https) = &self.ols_tls_address {
            let (_, tls_port) = address("--ols-tls-address", https)?;
            if tls_port == port || i64::from(tls_port) == admin {
                return Err(io::Error::other(
                    "--ols-tls-address must use a port other than the listener and WebAdmin",
                ));
            }
            if name.len() > 29 {
                return Err(io::Error::other(
                    "--ols-listener must be at most 29 characters with --ols-tls-address",
                ));
            }
            section["tls_address"] = json!(https);
        }
        Ok(Some(section))
    }
}

pub(super) fn address(flag: &str, value: &str) -> io::Result<(IpAddr, u16)> {
    let address = value
        .parse::<SocketAddr>()
        .ok()
        .filter(|address| address.port() != 0)
        .ok_or_else(|| io::Error::other(format!("{flag} must be IP:PORT")))?;
    Ok((address.ip(), address.port()))
}

#[derive(Args)]
#[group(skip)]
pub(super) struct Firewall {
    #[arg(long, allow_negative_numbers = true)]
    firewall_ssh_port: Option<i64>,
    #[arg(long)]
    firewall_dhcpv6_client: bool,
}

impl Firewall {
    pub(super) fn missing_required(&self) -> Option<&'static str> {
        self.firewall_ssh_port
            .is_none()
            .then_some("--firewall-ssh-port")
    }

    pub(super) fn render(&self) -> io::Result<Option<Value>> {
        let Some(port) = self.firewall_ssh_port else {
            if self.firewall_dhcpv6_client {
                return Err(io::Error::other(
                    "--firewall-dhcpv6-client needs --firewall-ssh-port",
                ));
            }
            return Ok(None);
        };
        if !(1..=65_535).contains(&port) || matches!(port, 53 | 80 | 443) {
            return Err(io::Error::other(
                "--firewall-ssh-port must be a port other than 53, 80 and 443",
            ));
        }
        Ok(Some(
            json!({"ssh_port": port, "dhcpv6_client": self.firewall_dhcpv6_client}),
        ))
    }
}

#[derive(Args)]
#[group(skip)]
pub(super) struct Acme {
    #[arg(long)]
    acme_directory: Option<String>,
    #[arg(long)]
    acme_ca_bundle: Option<String>,
}

impl Acme {
    pub(super) fn missing_required(&self) -> Option<&'static str> {
        self.acme_directory.is_none().then_some("--acme-directory")
    }

    pub(super) fn render(&self) -> io::Result<Option<Value>> {
        let Some(directory) = self.acme_directory.as_deref() else {
            if self.acme_ca_bundle.is_some() {
                return Err(io::Error::other("--acme-ca-bundle needs --acme-directory"));
            }
            return Ok(None);
        };
        if !plain(directory, 256) || !directory.starts_with("https://") {
            return Err(io::Error::other(
                "--acme-directory must be a plain ASCII https:// URL (<= 256 chars)",
            ));
        }
        let rest = &directory["https://".len()..];
        if rest.is_empty() || rest.starts_with('/') {
            return Err(io::Error::other(
                "--acme-directory must name a host after https://",
            ));
        }
        let mut section = json!({"directory": directory});
        if let Some(bundle) = &self.acme_ca_bundle {
            let prefix = "/var/lib/rustiron-acme/";
            let relative = bundle
                .strip_prefix(prefix)
                .filter(|_| plain(bundle, 128))
                .ok_or_else(|| {
                    io::Error::other(format!(
                        "--acme-ca-bundle must be a plain ASCII path under {prefix} (<= 128 chars)"
                    ))
                })?;
            if relative
                .split('/')
                .any(|part| matches!(part, "" | "." | ".."))
            {
                return Err(io::Error::other(
                    "--acme-ca-bundle must be a normalized path under /var/lib/rustiron-acme/",
                ));
            }
            section["ca_bundle"] = json!(bundle);
        }
        Ok(Some(section))
    }
}

fn plain(text: &str, limit: usize) -> bool {
    (1..=limit).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !b"\"\\'`".contains(&byte))
}

#[derive(Args)]
#[group(skip)]
pub(super) struct Caddy {
    #[arg(long)]
    caddy_mode: Option<String>,
    #[arg(long)]
    caddy_http_address: Option<String>,
    #[arg(long)]
    caddy_https_address: Option<String>,
    #[arg(long)]
    caddy_ols_upstream: Option<String>,
    #[arg(long)]
    caddy_binary_sha256: Option<String>,
}

impl Caddy {
    pub(super) fn missing_required(&self) -> Option<&'static str> {
        missing_required(&[
            (self.caddy_mode.is_some(), "--caddy-mode"),
            (self.caddy_http_address.is_some(), "--caddy-http-address"),
            (self.caddy_https_address.is_some(), "--caddy-https-address"),
            (self.caddy_binary_sha256.is_some(), "--caddy-binary-sha256"),
        ])
    }

    pub(super) fn render(&self, ols: Option<&Value>) -> io::Result<Option<Value>> {
        let (mode, http, https, digest_value, upstream) = (
            self.caddy_mode.as_deref(),
            self.caddy_http_address.as_deref(),
            self.caddy_https_address.as_deref(),
            self.caddy_binary_sha256.as_deref(),
            self.caddy_ols_upstream.as_deref(),
        );
        if matches!(
            (mode, http, https, digest_value, upstream),
            (None, None, None, None, None)
        ) {
            return Ok(None);
        }
        let (Some(mode), Some(http), Some(https), Some(digest_value)) =
            (mode, http, https, digest_value)
        else {
            return Err(io::Error::other(
                "the caddy section needs --caddy-mode, --caddy-http-address, --caddy-https-address, and --caddy-binary-sha256",
            ));
        };
        let (_, http_port) = address("--caddy-http-address", http)?;
        let (_, https_port) = address("--caddy-https-address", https)?;
        if http_port == https_port {
            return Err(io::Error::other(
                "--caddy-http-address and --caddy-https-address must use distinct ports",
            ));
        }
        if forbidden_port(http_port) || forbidden_port(https_port) {
            return Err(io::Error::other(
                "Caddy listener ports must not be 2019, 3306, or 5432",
            ));
        }
        let mut section = json!({"mode": mode, "http_address": http, "https_address": https,
            "binary_sha256": digest("--caddy-binary-sha256", digest_value)?});
        match mode {
            "caddy_edge_over_ols" => {
                let upstream = upstream.ok_or_else(|| {
                    io::Error::other(
                        "--caddy-ols-upstream is required when --caddy-mode is caddy_edge_over_ols",
                    )
                })?;
                let (host, port) = address("--caddy-ols-upstream", upstream)?;
                if forbidden_port(port) {
                    return Err(io::Error::other(
                        "--caddy-ols-upstream must not use port 2019, 3306, or 5432",
                    ));
                }
                if !host.is_loopback() {
                    return Err(io::Error::other(
                        "--caddy-ols-upstream must be a loopback IP:PORT (e.g. 127.0.0.1:8080)",
                    ));
                }
                if ols.and_then(|value| value["address"].as_str()) != Some(upstream) {
                    return Err(io::Error::other(
                        "--caddy-ols-upstream must match enrolled ols.address",
                    ));
                }
                section["ols_upstream"] = json!(upstream);
            }
            "caddy_only" | "caddy_multi_ip" => {
                if upstream.is_some() {
                    return Err(io::Error::other(
                        "--caddy-ols-upstream is only allowed with --caddy-mode caddy_edge_over_ols",
                    ));
                }
                if mode == "caddy_multi_ip"
                    && ols.is_some_and(|value| {
                        ["address", "tls_address"]
                            .iter()
                            .filter_map(|property| value[*property].as_str())
                            .any(|address| address == http || address == https)
                    })
                {
                    return Err(io::Error::other(
                        "caddy_multi_ip addresses must not collide with ols listener addresses",
                    ));
                }
            }
            _ => {
                return Err(io::Error::other(
                    "--caddy-mode must be one of caddy_only, caddy_multi_ip, caddy_edge_over_ols",
                ));
            }
        }
        Ok(Some(section))
    }
}

fn forbidden_port(port: u16) -> bool {
    matches!(port, 2019 | 3306 | 5432)
}
