//! Resolve the serving disposition for an uninstallation preview.

mod effects;
mod files;
mod include;
mod probe;
mod render;
mod tls;

pub(super) use effects::apply;

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
};

use serde::Serialize;

use self::{
    files::{ConfigDir, PACKAGE_COPY, VHOST_LIMIT, VHOSTS},
    include::{Active, EJECTED, Listener, Site},
    tls::{Chain, TLS, ssl_block},
};
use super::record::Record;
use crate::{conflicts::OLS_PARENT, inventory::PARENT_TEMPLATE, target::Target, update};

#[derive(Serialize)]
pub(super) struct Report {
    sites: Vec<Site>,
    pub(super) listener_ports: BTreeSet<u16>,
    http: Option<Listener>,
    https: Option<Listener>,
    pub(super) package_parent: Option<Parent>,
    pub(super) standalone: Vec<Copy>,
}

#[derive(Serialize)]
pub(super) struct Parent {
    package_sha256: String,
    pub(super) selected_sha256: String,
    pub(super) already_restored: bool,
    #[serde(skip)]
    pub(super) standalone_config: Option<String>,
}

#[derive(Serialize)]
pub(super) struct Copy {
    pub(super) account: String,
    pub(super) sha256: String,
    pub(super) leaf_sha256: Option<String>,
}

struct Vhost {
    bytes: String,
    static_names: Option<usize>,
    tls: bool,
}

impl Report {
    pub(super) fn http_listener(&self) -> Option<(&str, &str)> {
        self.http
            .as_ref()
            .map(|listener| (listener.name.as_str(), listener.address.as_str()))
    }

    pub(super) fn print(&self) {
        for site in &self.sites {
            let disposition = if self.package_parent.is_none() {
                "SERVES"
            } else if site.standalone {
                "STANDALONE"
            } else {
                "UNSERVED"
            };
            println!("{disposition} {}", site.account);
        }
        if let Some(parent) = &self.package_parent {
            println!("OLS parent sha256={}", parent.selected_sha256);
        }
        for site in &self.standalone {
            println!(
                "OLS standalone vhost {} sha256={}",
                site.account, site.sha256
            );
        }
    }
}

pub(super) fn inspect(
    target: &Target,
    record: &Record,
    keep: bool,
    leave_managed: bool,
    unserve: bool,
    problems: &mut Vec<String>,
) -> io::Result<Report> {
    let mut active = Active::read(target)?;
    let mut vhosts = BTreeMap::new();
    let mut invalid = Vec::new();
    for site in active.sites.iter_mut().filter(|site| site.ejected) {
        match Vhost::read(target, &site.account) {
            Ok(vhost) => {
                site.standalone = true;
                site.static_names = vhost.static_names;
                site.tls = vhost.tls;
                vhosts.insert(site.account.clone(), vhost);
            }
            Err(error) => invalid.push(error.to_string()),
        }
    }

    let mut standalone = Vec::new();
    let mut parent = None;
    if keep {
        let managed = accounts(active.sites.iter().filter(|site| !site.ejected));
        if !managed.is_empty() && !leave_managed {
            problems.push(format!(
                "sites served and not ejected: {managed}. Eject them, or pass --leave-managed-sites to leave them served as-is by the Rustiron-rendered include"
            ));
        }
    } else {
        let unserved = accounts(active.sites.iter().filter(|site| !site.standalone));
        if !unserved.is_empty() && !unserve {
            problems.push(format!(
                "sites served by the Rustiron include: {unserved}. The package parent stops serving them; pass --unserve-sites to accept that"
            ));
            problems.extend(invalid);
        }
        let directory = ConfigDir::open(target)?;
        let before_standalone = problems.len();
        if !vhosts.is_empty() {
            standalone = handover(target, &directory, &active, &vhosts, problems)?;
        }
        let trusted = problems.len() == before_standalone;
        parent = Some(check_parent(
            target, record, &directory, &active, trusted, problems,
        )?);
    }

    Ok(Report {
        sites: active.sites,
        listener_ports: active.ports,
        http: active.http,
        https: active.https,
        package_parent: parent,
        standalone,
    })
}

fn accounts<'a>(sites: impl Iterator<Item = &'a Site>) -> String {
    sites
        .map(|site| site.account.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

impl Vhost {
    fn read(target: &Target, account: &str) -> io::Result<Self> {
        let path = format!("{EJECTED}/{account}/vhost.conf");
        let bytes = files::root_file(target, &path, VHOST_LIMIT)?;
        let text = String::from_utf8(bytes).map_err(io::Error::other)?;
        let static_names = match text.split('\n').next() {
            Some("# Standalone single-name static vhost") => Some(1),
            Some("# Standalone static vhost") => Some(2),
            _ => None,
        };
        let installed = ssl_block(&format!("/{TLS}/{account}/live"));
        let tls = text.ends_with(&installed);
        let body = text.strip_suffix(&installed).unwrap_or(&text);
        let lines: BTreeSet<_> = body.lines().map(str::trim).collect();
        let standalone = static_names.is_some()
            || (lines.contains(format!("extUser {account}").as_str())
                && lines.contains(format!("extGroup {account}").as_str()));
        let links_rustiron = lines.iter().any(|line| {
            !(static_names.is_some() && line.starts_with("vhDomain "))
                && line.to_ascii_lowercase().contains("rustiron")
        });
        if !standalone || links_rustiron {
            return Err(io::Error::other(format!(
                "{account} was ejected before W387; its vhost uses the Rustiron PHP unit"
            )));
        }
        if static_names.is_some()
            && lines.iter().any(|line| {
                line.split(|character: char| !character.is_ascii_alphanumeric() && character != '_')
                    .next()
                    .is_some_and(|word| word.eq_ignore_ascii_case("vhssl"))
            })
        {
            return Err(io::Error::other(format!(
                "{account} has an unexpected standalone TLS block"
            )));
        }
        let bytes = if tls {
            format!("{body}{}", ssl_block(&format!("/{VHOSTS}/{account}")))
        } else {
            text
        };
        Ok(Self {
            bytes,
            static_names,
            tls,
        })
    }
}

fn handover(
    target: &Target,
    directory: &ConfigDir,
    active: &Active,
    vhosts: &BTreeMap<String, Vhost>,
    problems: &mut Vec<String>,
) -> io::Result<Vec<Copy>> {
    if !active.http.as_ref().is_some_and(Listener::valid) {
        problems.push("the include defines no single listener for the standalone sites".into());
    }
    if vhosts.values().any(|vhost| vhost.tls) && !active.https.as_ref().is_some_and(Listener::valid)
    {
        problems.push("the include defines no single TLS listener for the standalone sites".into());
    }
    let destination = directory.vhosts()?;
    let mut copies = Vec::new();
    for site in active.sites.iter().filter(|site| site.standalone) {
        let account = &site.account;
        let vhost = &vhosts[account];
        if !valid_maps(active, site, vhost) {
            problems.push(format!(
                "{account} has no valid listener map in the include"
            ));
        }
        let chain = if site.tls {
            match Chain::read(target, account, site.static_names.is_some()) {
                Ok(chain) => Some(chain),
                Err(error) => {
                    problems.push(format!("{account}: {error}"));
                    None
                }
            }
        } else {
            None
        };
        let mut expected = vec![("vhconf.conf", vhost.bytes.as_bytes())];
        if let Some(chain) = &chain {
            expected.extend([
                ("fullchain.pem", chain.certificates.as_slice()),
                ("key.pem", chain.key.as_slice()),
            ]);
        }
        if let Err(error) = directory.existing_vhost(&destination, account, &expected) {
            problems.push(format!("/{VHOSTS}/{account} exists and is not the standalone vhost of a failed run: {error}"));
        }
        copies.push(Copy {
            account: account.clone(),
            sha256: update::hash_bytes(vhost.bytes.as_bytes()),
            leaf_sha256: chain.map(|chain| chain.leaf_sha256),
        });
    }
    Ok(copies)
}

fn valid_maps(active: &Active, site: &Site, vhost: &Vhost) -> bool {
    let Some(http) = site.hostname.as_deref() else {
        return false;
    };
    let names = http.split(',').collect::<Vec<_>>();
    if names.len() != site.static_names.unwrap_or(1)
        || names.iter().collect::<BTreeSet<_>>().len() != names.len()
        || !names.iter().all(|name| valid_hostname(name))
        || (site.tls && site.tls_hostname.as_deref() != Some(http))
    {
        return false;
    }
    if let Some(count) = site.static_names {
        let primary = names[0];
        let domains = vhost
            .bytes
            .lines()
            .filter_map(|line| {
                let mut words = line.split_whitespace();
                words
                    .next()
                    .filter(|key| key.eq_ignore_ascii_case("vhDomain"))?;
                Some(words.collect::<Vec<_>>())
            })
            .collect::<Vec<_>>();
        if domains != [vec![primary]] || !active.http.as_ref().is_some_and(Listener::loopback) {
            return false;
        }
        return if site.tls {
            active.https.as_ref().is_some_and(Listener::loopback)
        } else {
            count == 1 && site.tls_hostname.is_none()
        };
    }
    true
}

fn valid_hostname(name: &str) -> bool {
    let alnum = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    name.len() <= 253
        && name.as_bytes().first().is_some_and(alnum)
        && name.as_bytes().last().is_some_and(alnum)
        && name
            .as_bytes()
            .iter()
            .all(|byte| alnum(byte) || matches!(byte, b'.' | b'-'))
}

fn check_parent(
    target: &Target,
    record: &Record,
    directory: &ConfigDir,
    active: &Active,
    standalone_valid: bool,
    problems: &mut Vec<String>,
) -> io::Result<Parent> {
    let recorded = record
        .package_parent
        .as_ref()
        .ok_or_else(|| io::Error::other("the install record has no package parent to restore"))?;
    let package = files::root_file(target, PACKAGE_COPY, VHOST_LIMIT)?;
    let package_sha256 = update::hash_bytes(&package);
    if package_sha256 != recorded.sha256 {
        problems.push(format!(
            "/{PACKAGE_COPY} differs from the recorded package parent"
        ));
    }
    let current = directory
        .current_parent()
        .map_err(|error| io::Error::other(format!("unreadable /{OLS_PARENT}: {error}")))?;
    let found = update::hash_bytes(&current);
    let sites: Vec<_> = active.sites.iter().filter(|site| site.standalone).collect();
    let standalone_config = if standalone_valid
        && !sites.is_empty()
        && let Some(http) = &active.http
    {
        let template = if found == record.shipped_parent_sha256 {
            current
        } else {
            files::root_file(target, PARENT_TEMPLATE, VHOST_LIMIT)?
        };
        if update::hash_bytes(&template) != record.shipped_parent_sha256 {
            return Err(io::Error::other(
                "the shipped parent text is not available to render the standalone parent",
            ));
        }
        Some(render::parent(
            &template,
            sites,
            http,
            active.https.as_ref(),
        )?)
    } else {
        None
    };
    let selected_sha256 = standalone_config.as_ref().map_or_else(
        || recorded.sha256.clone(),
        |text| update::hash_bytes(text.as_bytes()),
    );
    let already_restored = found == selected_sha256;
    if found != record.shipped_parent_sha256 && !already_restored {
        problems.push(format!(
            "/{OLS_PARENT} is not the shipped parent; restore refused"
        ));
    }
    Ok(Parent {
        package_sha256,
        selected_sha256,
        already_restored,
        standalone_config,
    })
}
