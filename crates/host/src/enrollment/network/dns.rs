//! Render reviewed PowerDNS enrollment values without touching the DNS service.

use std::{collections::BTreeSet, io, net::IpAddr};

use clap::Args;
use serde_json::{Value, json};

use crate::enrollment::missing_required;

#[derive(Args)]
#[group(skip)]
pub(in crate::enrollment) struct Dns {
    #[arg(long)]
    dns_listen: Option<String>,
    #[arg(long)]
    dns_name_servers: Option<String>,
    #[arg(long)]
    dns_hostmaster: Option<String>,
    #[arg(long)]
    dns_secondaries: Option<String>,
    #[arg(long)]
    dns_tsig_key: Option<String>,
    #[arg(long)]
    dns_soa: Option<String>,
}

impl Dns {
    fn fields(&self) -> [(Option<&str>, &'static str); 6] {
        [
            (self.dns_listen.as_deref(), "--dns-listen"),
            (self.dns_name_servers.as_deref(), "--dns-name-servers"),
            (self.dns_hostmaster.as_deref(), "--dns-hostmaster"),
            (self.dns_secondaries.as_deref(), "--dns-secondaries"),
            (self.dns_tsig_key.as_deref(), "--dns-tsig-key"),
            (self.dns_soa.as_deref(), "--dns-soa"),
        ]
    }

    pub(in crate::enrollment) fn missing_required(&self) -> Option<&'static str> {
        missing_required(&self.fields().map(|(value, flag)| (value.is_some(), flag)))
    }

    pub(in crate::enrollment) fn render(&self) -> io::Result<Option<Value>> {
        let fields = self.fields().map(|(value, _)| value);
        if fields.iter().all(Option::is_none) {
            return Ok(None);
        }
        let [
            Some(listen),
            Some(names),
            Some(hostmaster),
            Some(secondaries),
            Some(key),
            Some(soa),
        ] = fields
        else {
            return Err(io::Error::other(
                "the dns section needs the listen addresses, name servers, hostmaster, secondaries, TSIG key name and SOA timers",
            ));
        };
        let names = names
            .split(',')
            .map(|name| host_name("--dns-name-servers", name))
            .collect::<io::Result<Vec<_>>>()?;
        if !(2..=4).contains(&names.len())
            || names.iter().collect::<BTreeSet<_>>().len() != names.len()
        {
            return Err(io::Error::other(
                "--dns-name-servers must list 2 to 4 distinct host names",
            ));
        }
        if !(1..=63).contains(&key.len()) || !key.split('.').all(label) {
            return Err(io::Error::other(
                "--dns-tsig-key must be lowercase labels of letters, digits and inner hyphens",
            ));
        }
        Ok(Some(json!({
            "listen": addresses("--dns-listen", listen, 1, 4)?,
            "name_servers": names,
            "hostmaster": host_name("--dns-hostmaster", hostmaster)?,
            "secondaries": addresses("--dns-secondaries", secondaries, 0, 8)?,
            "tsig_key": key,
            "soa": soa_timers(soa)?,
        })))
    }
}

fn host_name<'a>(flag: &str, name: &'a str) -> io::Result<&'a str> {
    if name.len() > 253 || !name.contains('.') || !name.split('.').all(label) {
        return Err(io::Error::other(format!(
            "{flag} must be a lowercase host name with at least two labels"
        )));
    }
    Ok(name)
}

fn label(text: &str) -> bool {
    let valid = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    text.len() <= 63
        && text.as_bytes().first().is_some_and(valid)
        && text.as_bytes().last().is_some_and(valid)
        && text
            .as_bytes()
            .iter()
            .all(|byte| valid(byte) || *byte == b'-')
}

fn addresses(flag: &str, text: &str, low: usize, high: usize) -> io::Result<Vec<String>> {
    let parsed = text
        .split(',')
        .filter(|item| !item.is_empty())
        .map(str::parse::<IpAddr>)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| io::Error::other(format!("{flag} must list IP addresses")))?;
    if !(low..=high).contains(&parsed.len())
        || parsed.iter().collect::<BTreeSet<_>>().len() != parsed.len()
        || parsed
            .iter()
            .any(|item| item.is_unspecified() || item.is_multicast())
    {
        return Err(io::Error::other(format!(
            "{flag} must list {low} to {high} distinct unicast addresses"
        )));
    }
    Ok(parsed
        .into_iter()
        .map(|address| {
            if let IpAddr::V6(v6) = address
                && v6.to_ipv4_mapped().is_some()
            {
                let parts = v6.segments();
                format!("::ffff:{:x}:{:x}", parts[6], parts[7])
            } else {
                address.to_string()
            }
        })
        .collect())
}

fn soa_timers(text: &str) -> io::Result<Value> {
    let values = text
        .split(',')
        .map(|part| part.trim().parse::<i64>())
        .collect::<Result<Vec<_>, _>>();
    let values = values
        .ok()
        .and_then(|values| <[i64; 4]>::try_from(values).ok());
    let Some([refresh, retry, expire, negative]) = values else {
        return Err(io::Error::other(
            "--dns-soa must be REFRESH,RETRY,EXPIRE,NEGATIVE_TTL",
        ));
    };
    if !(1200..=86_400).contains(&refresh)
        || !(300..refresh).contains(&retry)
        || !(604_800..=2_419_200).contains(&expire)
        || !(60..=86_400).contains(&negative)
    {
        return Err(io::Error::other("--dns-soa is outside the RFC 1912 ranges"));
    }
    Ok(json!({"refresh": refresh, "retry": retry, "expire": expire, "negative_ttl": negative}))
}
