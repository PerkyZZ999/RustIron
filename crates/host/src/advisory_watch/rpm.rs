//! Filter AlmaLinux security errata by watched name and observed RPM EVR.

use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    io,
    sync::LazyLock,
};

use regex::Regex;
use serde_json::Value;

use super::{Finding, decimal_order, feeds::Feed, sanitize, severity, string, summary};

pub(super) const WATCHED: &[&str] = &[
    "almalinux-release",
    "caddy",
    "dovecot",
    "firewalld",
    "glibc",
    "kernel",
    "mariadb",
    "mariadb-server",
    "nodejs",
    "openssh",
    "openssh-clients",
    "openssh-server",
    "openssl",
    "openssl-libs",
    "postfix",
    "postgresql18",
    "postgresql18-libs",
    "postgresql18-server",
    "restic",
    "selinux-policy",
    "selinux-policy-targeted",
    "systemd",
];

static SEGMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"~|\^|[0-9]+|[A-Za-z]+").expect("valid RPM token pattern"));

pub(super) fn check(feed: &mut impl Feed, observation: Option<&Value>) -> io::Result<Vec<Finding>> {
    let answer = feed.almalinux()?;
    let entries = answer
        .as_array()
        .or_else(|| answer["data"].as_array())
        .ok_or_else(|| io::Error::other("malformed AlmaLinux errata feed"))?;
    let installed = observed(observation);
    let mut findings = Vec::new();
    for entry in entries {
        let kind = entry["type"]
            .as_str()
            .ok_or_else(|| io::Error::other("AlmaLinux erratum is missing its type"))?;
        if !kind.eq_ignore_ascii_case("security") {
            continue;
        }
        let id = entry["id"]
            .as_str()
            .or_else(|| entry["updateinfo_id"].as_str())
            .filter(|id| !id.is_empty())
            .ok_or_else(|| {
                io::Error::other("AlmaLinux security erratum is missing its identifier")
            })?;
        let packages = entry["packages"]
            .as_array()
            .or_else(|| entry["pkglist"]["packages"].as_array())
            .ok_or_else(|| {
                io::Error::other("AlmaLinux security erratum is missing its packages")
            })?;
        let matched = affected(packages, &installed);
        if matched.is_empty() {
            continue;
        }
        let (severity, sla_hours) = severity(&entry["severity"]);
        let outline = summary(&entry["title"], &entry["description"]);
        for (name, fixed) in matched {
            findings.push(Finding {
                source: "almalinux_errata",
                component: name.to_owned(),
                installed_version: sanitize(installed.get(name).copied().unwrap_or("watched_stack_rpm"), 64),
                advisory_id: sanitize(id, 64),
                severity,
                sla_hours,
                fixed_version: (!fixed.is_empty()).then(|| sanitize(&fixed, 64)),
                summary: outline.clone(),
                next_action: "Verify fixed RPM on AlmaLinux 10, rehearse update on disposable VM, and schedule owner-approved maintenance.",
            });
        }
    }
    Ok(findings)
}

fn observed(observation: Option<&Value>) -> BTreeMap<&str, &str> {
    observation
        .and_then(|obs| obs["host"]["packages"].as_array())
        .into_iter()
        .flatten()
        .filter_map(|package| Some((package["name"].as_str()?, package["version"].as_str()?)))
        .collect()
}

fn affected<'a>(
    packages: &'a [Value],
    installed: &BTreeMap<&str, &str>,
) -> BTreeSet<(&'a str, String)> {
    let mut matched = BTreeSet::new();
    for package in packages {
        let name = string(&package["name"]);
        if WATCHED.binary_search(&name).is_err()
            || !matches!(
                package["arch"].as_str(),
                None | Some("x86_64" | "x86_64_v2" | "noarch")
            )
        {
            continue;
        }
        let epoch = match &package["epoch"] {
            Value::Number(epoch) => epoch.to_string(),
            value => string(value).trim().to_owned(),
        };
        let version = string_or_number(&package["version"]);
        let release = string_or_number(&package["release"]);
        let label = if version.is_empty() || release.is_empty() {
            version
        } else {
            format!("{version}-{release}")
        };
        let fixed = if !epoch.is_empty() && !label.is_empty() {
            format!("{epoch}:{label}")
        } else {
            label.clone()
        };
        if !fixed.is_empty()
            && installed
                .get(name)
                .is_some_and(|current| older(current, &fixed) == Some(false))
        {
            continue;
        }
        matched.insert((name, if epoch == "0" { label } else { fixed }));
    }
    matched
}

fn string_or_number(value: &Value) -> String {
    match value {
        Value::Number(number) => number.to_string(),
        value => string(value).trim().to_owned(),
    }
}

fn evr(text: &str) -> Option<(&str, &str, &str)> {
    let text = text.trim();
    let text = text.rsplit_once('.').map_or(text, |(label, suffix)| {
        if matches!(
            suffix,
            "x86_64" | "x86_64_v2" | "aarch64" | "noarch" | "i686" | "s390x" | "ppc64le"
        ) {
            label
        } else {
            text
        }
    });
    let (epoch, text) = text.split_once(':').unwrap_or(("0", text));
    let (version, release) = text.split_once('-').unwrap_or((text, ""));
    (!epoch.is_empty() && epoch.bytes().all(|byte| byte.is_ascii_digit()) && !version.is_empty())
        .then_some((epoch, version, release))
}

fn older(installed: &str, fixed: &str) -> Option<bool> {
    let (a_epoch, a_version, a_release) = evr(installed)?;
    let (b_epoch, b_version, b_release) = evr(fixed)?;
    let order = decimal_order(a_epoch, b_epoch).then_with(|| compare_label(a_version, b_version));
    Some(match order {
        Ordering::Less => true,
        Ordering::Greater => false,
        Ordering::Equal => {
            !b_release.is_empty() && compare_label(a_release, b_release) == Ordering::Less
        }
    })
}

fn compare_label(left: &str, right: &str) -> Ordering {
    let mut left = SEGMENT.find_iter(left).map(|item| item.as_str());
    let mut right = SEGMENT.find_iter(right).map(|item| item.as_str());
    loop {
        let order = match (left.next(), right.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some("~")) => Ordering::Greater,
            (Some("~"), None) => Ordering::Less,
            (Some(_), None) => Ordering::Greater,
            (None, Some(_)) => Ordering::Less,
            (Some(left), Some(right)) => compare_segment(left, right),
        };
        if order != Ordering::Equal {
            return order;
        }
    }
}

fn compare_segment(left: &str, right: &str) -> Ordering {
    let order = |segment: &str| match segment {
        "~" => 0,
        "^" => 1,
        _ if segment.as_bytes()[0].is_ascii_digit() => 3,
        _ => 2,
    };
    match (order(left), order(right)) {
        (3, 3) => decimal_order(left, right),
        (2, 2) => left.cmp(right),
        (left, right) => left.cmp(&right),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpm_order_checks_epoch_release_and_already_fixed_hosts() {
        assert_eq!(
            older("0:10.11.18-1.el10_2.x86_64", "10.11.18-2.el10"),
            Some(true)
        );
        assert_eq!(
            older("0:10.11.18-2.el10.x86_64", "10.11.18-2.el10"),
            Some(false)
        );
        assert_eq!(
            older("0:10.11.18-2.el10.x86_64", "1:10.11.18-1.el10"),
            Some(true)
        );
        assert_eq!(older("1.0~rc-1", "1.0-1"), Some(true));
        assert_eq!(older("1.0", "1.0^next"), Some(true));
        assert_eq!(older("not_an_epoch:1.0", "1:1.0-2"), None);
    }
}
