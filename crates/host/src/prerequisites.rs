//! Host profile and supported version checks.

use std::{
    collections::BTreeMap,
    fs, io,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use rustix::fs::{self as sys, Access};
use serde::Deserialize;

use crate::command::{HOST_TIMEOUT, output, query};

const RPM: &str = "/usr/bin/rpm";
const SUPPORT_MATRIX: &str = include_str!("../../control/support-matrix.json");
const REQUIRED_PACKAGES: &[&str] = &[
    "-q",
    "openlitespeed",
    "lsphp84",
    "lsphp84-mysqlnd",
    "lsphp84-process",
    "mariadb-server",
    "quota",
    "lsphp84-xml",
    "lsphp84-gd",
    "lsphp84-opcache",
    "lsphp84-sodium",
    "lsphp84-bcmath",
    "certbot",
];
const COMMANDS: &[&str] = &[
    "/usr/bin/systemctl",
    "/usr/bin/systemd-run",
    "/usr/bin/systemd-sysusers",
    "/usr/bin/seinfo",
    "/usr/bin/ssh-keygen",
    "/usr/sbin/semanage",
    "/usr/sbin/restorecon",
    "/usr/bin/chattr",
    "/usr/local/lsws/lsphp84/bin/lsphp",
    "/usr/local/lsws/bin/openlitespeed",
    "/usr/bin/cmp",
];
const STACK_PACKAGES: &[(&str, &str)] = &[
    ("openlitespeed", "openlitespeed"),
    ("php", "lsphp84"),
    ("mariadb", "mariadb-server"),
    ("powerdns", "pdns"),
    ("caddy", "caddy"),
    ("postgresql", "postgresql18-server"),
];

#[derive(Deserialize)]
struct Matrix {
    schema: String,
    reviewed: String,
    reviewed_unix: u64,
    review_days: u64,
    components: Vec<Component>,
}

#[derive(Deserialize)]
struct Component {
    name: String,
    label: String,
    series: String,
    minimum: String,
    end_of_life: Option<String>,
    end_of_life_unix: Option<u64>,
    #[serde(default)]
    when_installed: bool,
}

pub(crate) fn verify() -> io::Result<()> {
    let version = almalinux_version()?;
    if std::env::consts::ARCH != "x86_64" {
        return Err(io::Error::other("requires x86_64"));
    }
    if fs::read_to_string("/proc/1/comm")?.trim() != "systemd" {
        return Err(io::Error::other("requires systemd as PID 1"));
    }
    if query("/usr/sbin/getenforce", &[], HOST_TIMEOUT)?.trim() != "Enforcing" {
        return Err(io::Error::other("requires enforcing SELinux"));
    }
    for name in COMMANDS {
        if !Path::new(name).is_file() || sys::access(*name, Access::EXEC_OK).is_err() {
            return Err(io::Error::other(format!(
                "required executable unavailable: {name}"
            )));
        }
    }
    query(RPM, REQUIRED_PACKAGES, HOST_TIMEOUT)?;
    check_support(&version)
}

pub(crate) fn verify_update_stack() -> io::Result<()> {
    check_support(&almalinux_version()?)
}

fn almalinux_version() -> io::Result<String> {
    let os_release = match fs::read_to_string("/etc/os-release") {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::read_to_string("/usr/lib/os-release")?
        }
        result => result?,
    };
    let version = release_value(&os_release, "VERSION_ID").unwrap_or_default();
    if release_value(&os_release, "ID") != Some("almalinux")
        || version.split('.').next() != Some("10")
    {
        return Err(io::Error::other("requires AlmaLinux 10"));
    }
    Ok(version.to_owned())
}

fn release_value<'a>(release: &'a str, name: &str) -> Option<&'a str> {
    release
        .lines()
        .filter_map(|line| line.split_once('='))
        .rev()
        .find(|(key, _)| *key == name)
        .and_then(|(_, value)| match value.as_bytes().first() {
            Some(b'"') => value.strip_prefix('"')?.strip_suffix('"'),
            Some(b'\'') => value.strip_prefix('\'')?.strip_suffix('\''),
            _ => Some(value),
        })
}

fn check_support(version: &str) -> io::Result<()> {
    let matrix: Matrix = serde_json::from_str(SUPPORT_MATRIX).map_err(io::Error::other)?;
    if matrix.schema != "rustiron-support-matrix/1" {
        return Err(io::Error::other("unrecognized support matrix"));
    }
    let mut versions = BTreeMap::from([("os", version.to_owned())]);
    for (name, package) in STACK_PACKAGES {
        let (status, result) = output(RPM, &["-q", "--qf", "%{VERSION}", package], HOST_TIMEOUT)?;
        if status.success() {
            versions.insert(*name, result.trim().to_owned());
        }
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs();
    let problems = support_problems(&matrix, &versions, now);
    if problems.is_empty() {
        return Ok(());
    }
    Err(io::Error::other(problems.join("; ")))
}

fn parts(text: &str) -> Option<Vec<u64>> {
    text.split('.')
        .map(|part| {
            part.bytes()
                .all(|byte| byte.is_ascii_digit())
                .then(|| part.parse().ok())
                .flatten()
        })
        .collect()
}

fn support_problems(matrix: &Matrix, versions: &BTreeMap<&str, String>, now: u64) -> Vec<String> {
    let mut problems = Vec::new();
    if now.saturating_sub(matrix.reviewed_unix) > matrix.review_days.saturating_mul(86_400) {
        problems.push(format!(
            "support matrix reviewed {} is past its review date",
            matrix.reviewed
        ));
    }
    for component in &matrix.components {
        let installed = versions.get(component.name.as_str()).map(String::as_str);
        if let Some(problem) = component.problem(installed, now) {
            problems.push(problem);
        }
    }
    problems
}

impl Component {
    fn problem(&self, installed: Option<&str>, now: u64) -> Option<String> {
        let label = &self.label;
        let series = &self.series;
        let minimum = &self.minimum;
        let Some(version) = installed else {
            return (!self.when_installed)
                .then(|| format!("{label}: installed version unreadable"));
        };
        if version != series.as_str() && !version.starts_with(&format!("{series}.")) {
            return Some(format!(
                "{label} {version} is not in the supported series {series}"
            ));
        }
        if parts(version).is_none_or(|found| parts(minimum).is_none_or(|required| found < required))
        {
            return Some(format!(
                "{label} {version} is older than the reviewed minimum {minimum}"
            ));
        }
        if let (Some(end), Some(date)) = (self.end_of_life_unix, &self.end_of_life)
            && now >= end
        {
            return Some(format!("{label} {series} reached its end of life {date}"));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn required_packages_cover_site_php_quota_and_wordpress_extensions() {
        // W358: verify.php calls posix_getpwuid (lsphp84-process) and mysqli
        // (lsphp84-mysqlnd); the quota step runs the quota tools. W453
        // (D-054): mbstring and intl need another repository and stay optional.
        for package in [
            "openlitespeed",
            "lsphp84",
            "lsphp84-mysqlnd",
            "lsphp84-process",
            "mariadb-server",
            "quota",
            "lsphp84-xml",
            "lsphp84-gd",
            "lsphp84-opcache",
            "lsphp84-sodium",
            "lsphp84-bcmath",
        ] {
            assert!(REQUIRED_PACKAGES.contains(&package), "{package}");
        }
        assert!(!REQUIRED_PACKAGES.contains(&"lsphp84-mbstring"));
        assert!(!REQUIRED_PACKAGES.contains(&"lsphp84-intl"));
        assert!(
            include_str!("../../executor/src/provision_assets/verify.php")
                .contains("posix_getpwuid")
        );
        assert!(COMMANDS.contains(&"/usr/bin/cmp"));
    }

    #[test]
    fn accepts_reviewed_minimums_and_ignores_uninstalled_optional_components() {
        let matrix: Matrix = serde_json::from_str(SUPPORT_MATRIX).unwrap();
        let versions = BTreeMap::from([
            ("os", "10.2".into()),
            ("openlitespeed", "1.9.4".into()),
            ("php", "8.4.27".into()),
            ("mariadb", "10.11.18".into()),
        ]);
        assert!(support_problems(&matrix, &versions, matrix.reviewed_unix).is_empty());
    }

    #[test]
    fn refuses_wrong_series_below_minimum_and_expired_support() {
        let matrix: Matrix = serde_json::from_str(SUPPORT_MATRIX).unwrap();
        let versions = BTreeMap::from([
            ("os", "10.1".into()),
            ("openlitespeed", "1.8.0".into()),
            ("php", "8.4.27".into()),
        ]);
        let problems = support_problems(&matrix, &versions, 1_861_833_600);
        assert_eq!(
            problems,
            [
                "support matrix reviewed 2026-11-17 is past its review date",
                "AlmaLinux 10.1 is older than the reviewed minimum 10.2",
                "OpenLiteSpeed 1.8.0 is not in the supported series 1.9",
                "PHP (lsphp84) 8.4 reached its end of life 2028-12-31",
                "MariaDB: installed version unreadable",
            ]
        );
    }
}
