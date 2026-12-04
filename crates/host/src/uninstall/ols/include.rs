//! Read the active OpenLiteSpeed generation and its host maps.

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    net::IpAddr,
};

use serde::Serialize;

use super::files;
use crate::{target::Target, uninstall::units::valid_site_account};

const INCLUDE: &str = "etc/rustiron-ols";
pub(super) const EJECTED: &str = "etc/rustiron-ejected";

#[derive(Default)]
pub(super) struct Active {
    pub(super) sites: Vec<Site>,
    pub(super) ports: BTreeSet<u16>,
    pub(super) http: Option<Listener>,
    pub(super) https: Option<Listener>,
}

#[derive(Serialize)]
pub(super) struct Site {
    pub(super) account: String,
    config: String,
    pub(super) ejected: bool,
    pub(super) hostname: Option<String>,
    pub(super) tls_hostname: Option<String>,
    pub(super) standalone: bool,
    pub(super) tls: bool,
    pub(super) static_names: Option<usize>,
}

#[derive(Serialize)]
pub(super) struct Listener {
    pub(super) name: String,
    pub(super) address: String,
}

#[derive(Default)]
struct ListenerBlock {
    name: String,
    address: Option<String>,
    secure: bool,
    maps: BTreeMap<String, String>,
}

impl Active {
    pub(super) fn read(target: &Target) -> io::Result<Self> {
        let current = format!("{INCLUDE}/current");
        let Some(destination) = files::link(target, &current)? else {
            return Ok(Self::default());
        };
        if !destination
            .strip_prefix("generations/")
            .is_some_and(valid_label)
        {
            return Err(io::Error::other(format!(
                "/{current} does not name a generation"
            )));
        }
        let name = format!("{INCLUDE}/{destination}/vhosts.conf");
        let bytes = files::root_file(target, &name, 1024 * 1024)?;
        parse(std::str::from_utf8(&bytes).map_err(io::Error::other)?)
    }
}

fn parse(text: &str) -> io::Result<Active> {
    let mut active = Active::default();
    let mut site = None;
    let mut known_accounts = BTreeSet::new();
    let mut blocks = Vec::<ListenerBlock>::new();
    let mut listener: Option<&mut ListenerBlock> = None;
    for line in text.lines() {
        let mut words = line.split_whitespace();
        let tokens = [words.next(), words.next(), words.next(), words.next()];
        match tokens {
            [Some("virtualHost"), Some(account), Some("{"), None] => {
                if !valid_site_account(account) || !known_accounts.insert(account) || site.is_some()
                {
                    return Err(io::Error::other(format!(
                        "invalid or duplicate virtual host {account}"
                    )));
                }
                site = Some(account);
            }
            [Some("configFile"), Some(config), None, None] => {
                if let Some(account) = site.take() {
                    active.sites.push(Site {
                        account: account.to_owned(),
                        config: config.to_owned(),
                        ejected: config == format!("/{EJECTED}/{account}/vhost.conf"),
                        hostname: None,
                        tls_hostname: None,
                        standalone: false,
                        tls: false,
                        static_names: None,
                    });
                }
            }
            [Some("listener"), Some(name), Some("{"), None] => {
                blocks.push(ListenerBlock {
                    name: name.to_owned(),
                    ..ListenerBlock::default()
                });
                listener = blocks.last_mut();
            }
            [Some("address"), Some(address), None, None] => {
                if let Some(port) = address
                    .rsplit_once(':')
                    .and_then(|(_, port)| port.parse::<u16>().ok())
                {
                    active.ports.insert(port);
                    if let Some(block) = &mut listener {
                        block.address.get_or_insert_with(|| address.to_owned());
                    }
                }
            }
            [Some("secure"), Some("1"), None, None] => {
                if let Some(block) = &mut listener {
                    block.secure = true;
                }
            }
            [Some("map"), Some(account), Some(hostnames), None] => {
                if let Some(block) = &mut listener
                    && block
                        .maps
                        .insert(account.to_owned(), hostnames.to_owned())
                        .is_some()
                {
                    return Err(io::Error::other(format!(
                        "duplicate listener map for {account}"
                    )));
                }
            }
            [Some("}"), None, None, None] => {
                listener = None;
                if site.is_some() {
                    return Err(io::Error::other(
                        "virtual host has no configFile in the active include",
                    ));
                }
            }
            _ => (),
        }
    }
    if site.is_some() || listener.is_some() {
        return Err(io::Error::other(
            "unfinished virtual host or listener in the active include",
        ));
    }
    let (http, https): (Vec<_>, Vec<_>) = blocks.into_iter().partition(|block| !block.secure);
    if let ([http], [] | [_]) = (http.as_slice(), https.as_slice()) {
        active.http = http.listener();
        if active.http.is_some() {
            for site in &mut active.sites {
                site.hostname = http.maps.get(&site.account).cloned();
            }
        }
    }
    if let [https] = https.as_slice() {
        active.https = https.listener();
        for site in &mut active.sites {
            site.tls_hostname = https.maps.get(&site.account).cloned();
        }
    }
    Ok(active)
}

impl ListenerBlock {
    fn listener(&self) -> Option<Listener> {
        self.address.as_ref().map(|address| Listener {
            name: self.name.clone(),
            address: address.clone(),
        })
    }
}

impl Listener {
    pub(super) fn valid(&self) -> bool {
        !self.name.is_empty()
            && self.name.len() <= 64
            && self
                .name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            && self.address.rsplit_once(':').is_some_and(|(host, port)| {
                (host == "*" || self.ip().is_some())
                    && port.parse::<u16>().is_ok_and(|port| port != 0)
            })
    }

    pub(super) fn loopback(&self) -> bool {
        self.ip().is_some_and(|ip| ip.is_loopback())
    }

    fn ip(&self) -> Option<IpAddr> {
        self.address.rsplit_once(':').and_then(|(host, _)| {
            if let Some(inner) = host
                .strip_prefix('[')
                .and_then(|host| host.strip_suffix(']'))
            {
                inner.parse::<std::net::Ipv6Addr>().ok().map(IpAddr::V6)
            } else {
                host.parse::<std::net::Ipv4Addr>().ok().map(IpAddr::V4)
            }
        })
    }
}

fn valid_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_include_binds_each_listener_map_to_its_own_port() {
        let text = "virtualHost rs_a {\n configFile /etc/rustiron-ejected/rs_a/vhost.conf\n}\nlistener Plain {\n address 127.0.0.1:8090\n map rs_a a.example.test\n}\nlistener Tls {\n address [::1]:8443\n secure 1\n map rs_a a.example.test\n}\n";
        let active = parse(text).unwrap();
        assert_eq!(active.ports, BTreeSet::from([8090, 8443]));
        assert!(active.sites[0].ejected);
        assert_eq!(active.sites[0].hostname.as_deref(), Some("a.example.test"));
        assert_eq!(
            active.sites[0].tls_hostname.as_deref(),
            Some("a.example.test")
        );
        assert!(active.https.unwrap().loopback());
        assert!(
            parse(&text.replace(
                " map rs_a a.example.test\n",
                " map rs_a a.example.test\n map rs_a extra.example.test\n"
            ))
            .is_err()
        );
    }
}
