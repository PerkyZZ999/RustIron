//! Fresh-host checks for existing Rustiron state and the vendor OLS unit.

use std::{
    collections::BTreeMap,
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use rustix::fs::{IFlags, fgetxattr, ioctl_getflags, lgetxattr, major, minor};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::command::{HOST_TIMEOUT, output, query};

pub(crate) const SITES_ROOT: &str = "srv/sites";
pub(crate) const OLS_PARENT: &str = "usr/local/lsws/conf/httpd_config.conf";
pub(crate) const PARENT_LIMIT: u64 = 256 * 1024;
pub(crate) const OLS_UNIT: &str = "lshttpd.service";
pub(crate) const OLS_EXPECTED: [(&str, &str); 3] = [
    ("FragmentPath", "/usr/lib/systemd/system/lshttpd.service"),
    ("DropInPaths", ""),
    ("NeedDaemonReload", "no"),
];
const OWNED_PATHS: &[&str] = &[
    "etc/rustiron",
    "etc/rustiron-ols",
    "etc/rustiron-caddy",
    "etc/rustiron-ejected",
    "var/lib/rustiron",
    "var/lib/rustiron-coordinator",
    "run/rustiron",
    "run/rustiron-admin",
    "run/rustiron-coordinator",
    "run/rustiron-sites",
    SITES_ROOT,
    "srv/restore-probes",
    "usr/libexec/rustiron",
    "usr/share/rustiron",
    "usr/share/doc/rustiron",
    "usr/share/licenses/rustiron",
    "etc/rustiron-s02-lab",
    "var/lib/rustiron-s02-lab",
    "var/lib/rustiron-s04-lab",
    "usr/local/libexec/rustiron-s02-lab",
    "usr/bin/rustiron",
    "etc/sudoers.d/rustiron-mcp",
    "etc/sysusers.d/rustiron-coordinator.conf",
    "run/sysusers.d/rustiron-coordinator.conf",
    "usr/local/lib/sysusers.d/rustiron-coordinator.conf",
    "usr/lib/sysusers.d/rustiron-coordinator.conf",
];
pub(crate) const UNIT_ROOTS: &[&str] = &[
    "etc/systemd/system",
    "etc/systemd/system.control",
    "run/systemd/system",
    "run/systemd/system.control",
    "usr/local/lib/systemd/system",
    "usr/lib/systemd/system",
];
const ACCOUNTS: &[(&str, &str, &str)] = &[
    ("user", "passwd", "rustiron-coordinator"),
    ("group", "group", "rustiron-coordinator"),
    ("group", "group", "rustiron-requesters"),
    ("user", "passwd", "rustiron-acme"),
    ("group", "group", "rustiron-acme"),
    ("user", "passwd", "rustiron-caddy"),
    ("group", "group", "rustiron-caddy"),
];

pub(crate) fn inspect() -> Vec<String> {
    let mut findings = Vec::new();
    let root = Path::new("/");
    for name in OWNED_PATHS {
        if let Err(error) = check_destination(root, Path::new(name), 0) {
            findings.push(error.to_string());
        }
    }
    for name in UNIT_ROOTS {
        if let Err(error) = inspect_unit_root(root, Path::new(name), 0, &mut findings) {
            findings.push(error.to_string());
        }
    }
    if let Err(error) = package_parent() {
        findings.push(error.to_string());
    }
    if let Err(error) = inspect_unit(&OLS_EXPECTED).map(|mismatches| findings.extend(mismatches)) {
        findings.push(format!("OLS unit {OLS_UNIT}: {error}"));
    }
    if let Err(error) = inspect_authority(&mut findings) {
        findings.push(format!("host conflicts: {error}"));
    }
    findings
}

pub(crate) fn metadata(path: &Path) -> io::Result<Option<Metadata>> {
    match path.symlink_metadata() {
        Ok(info) => Ok(Some(info)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn trusted_directory(root: &Path, relative: &Path, owner: u32) -> io::Result<bool> {
    let mut path = root.to_path_buf();
    if !check_trusted_directory(&path, owner, Path::new("."))? {
        return Ok(false);
    }
    for component in relative.components() {
        path.push(component);
        if !check_trusted_directory(
            &path,
            owner,
            path.strip_prefix(root).map_err(io::Error::other)?,
        )? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn check_trusted_directory(path: &Path, owner: u32, label: &Path) -> io::Result<bool> {
    let Some(info) = metadata(path)? else {
        return Ok(false);
    };
    if !info.is_dir() || info.uid() != owner || info.mode() & 0o022 != 0 {
        return Err(io::Error::other(format!(
            "untrusted destination parent /{}",
            label.display()
        )));
    }
    Ok(true)
}

fn check_destination(root: &Path, name: &Path, owner: u32) -> io::Result<()> {
    if !trusted_directory(root, name.parent().unwrap_or(Path::new("")), owner)? {
        return Ok(());
    }
    let Some(info) = metadata(&root.join(name))? else {
        return Ok(());
    };
    if name == Path::new(SITES_ROOT) {
        return check_sites_mount(&root.join(name), &info, owner);
    }
    Err(io::Error::other(format!(
        "existing path /{}",
        name.display()
    )))
}

fn check_sites_mount(path: &Path, info: &Metadata, owner: u32) -> io::Result<()> {
    let mountinfo = fs::read_to_string("/proc/self/mountinfo")?;
    verify_sites_mountinfo(&mountinfo, path, info)?;
    if (info.uid(), info.gid(), info.mode() & 0o7777) != (owner, owner, 0o755) {
        return Err(io::Error::other(format!(
            "existing mount /{SITES_ROOT} must be a 0755 directory owned by root"
        )));
    }
    if path.read_dir()?.next().transpose()?.is_some() {
        return Err(io::Error::other(format!(
            "existing mount /{SITES_ROOT} is not empty"
        )));
    }
    let found = selinux_type(path)?;
    if !matches!(found.as_str(), "var_t" | "httpd_sys_content_t") {
        return Err(io::Error::other(format!(
            "existing mount /{SITES_ROOT} has SELinux type {found}"
        )));
    }
    Ok(())
}

pub(crate) fn kept_sites_mount() -> io::Result<bool> {
    let path = Path::new("/srv/sites");
    let Some(info) = metadata(path)? else {
        return Ok(false);
    };
    check_sites_mount(path, &info, 0)?;
    Ok(true)
}

pub(crate) fn selinux_type(path: &Path) -> io::Result<String> {
    let mut label = [0; 4096];
    let len = lgetxattr(path, "security.selinux", &mut label[..])?;
    Ok(label_type(&label[..len]))
}

fn label_type(label: &[u8]) -> String {
    String::from_utf8_lossy(label)
        .split(':')
        .nth(2)
        .unwrap_or("unparsed")
        .to_owned()
}

fn verify_sites_mountinfo(mountinfo: &str, path: &Path, info: &Metadata) -> io::Result<()> {
    let target = path
        .to_str()
        .ok_or_else(|| io::Error::other("invalid sites mount path"))?;
    let child_path = format!("{target}/");
    let mut matches = mountinfo.lines().filter_map(|line| {
        let mut fields = line.split_whitespace();
        let device = fields.nth(2)?;
        let mount_root = fields.next()?;
        let location = fields.next()?;
        (location == target || location.starts_with(&child_path))
            .then_some((location, mount_root, device))
    });
    let first = matches.next();
    if !info.is_dir() || first.is_none() {
        return Err(io::Error::other(format!("existing path /{SITES_ROOT}")));
    }
    let device = format!("{}:{}", major(info.dev()), minor(info.dev()));
    if first != Some((target, "/", device.as_str())) || matches.next().is_some() {
        return Err(io::Error::other(format!(
            "existing mount /{SITES_ROOT} is not the root of one file system"
        )));
    }
    Ok(())
}

fn children(path: &Path) -> io::Result<Vec<PathBuf>> {
    let mut entries = path
        .read_dir()?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<io::Result<Vec<_>>>()?;
    entries.sort();
    Ok(entries)
}

fn rustiron_unit(path: &Path) -> bool {
    path.file_name()
        .is_some_and(|name| name.as_encoded_bytes().starts_with(b"rustiron-"))
}

fn inspect_unit_root(
    root: &Path,
    relative: &Path,
    owner: u32,
    findings: &mut Vec<String>,
) -> io::Result<()> {
    if !trusted_directory(root, relative, owner)? {
        return Ok(());
    }
    let mut record = |entry: &Path| -> io::Result<()> {
        let name = entry.strip_prefix(root).map_err(io::Error::other)?;
        findings.push(format!("existing unit path /{}", name.display()));
        Ok(())
    };
    for entry in children(&root.join(relative))? {
        if rustiron_unit(&entry) {
            record(&entry)?;
        } else if matches!(
            entry.extension().and_then(|ext| ext.to_str()),
            Some("wants" | "requires" | "upholds")
        ) {
            let name = entry.strip_prefix(root).map_err(io::Error::other)?;
            if trusted_directory(root, name, owner)? {
                for link in children(&entry)?.iter().filter(|link| rustiron_unit(link)) {
                    record(link)?;
                }
            }
        }
    }
    Ok(())
}

fn account(kind: &str, name: &str) -> io::Result<Option<String>> {
    let (status, result) = output("/usr/bin/getent", &[kind, name], HOST_TIMEOUT)?;
    match status.code() {
        Some(0) => Ok(Some(result)),
        Some(2) => Ok(None),
        _ => Err(io::Error::other(format!("getent {kind} returned {status}"))),
    }
}

pub(crate) fn account_id(kind: &str, name: &str) -> io::Result<Option<u32>> {
    account(kind, name)?
        .map(|line| {
            line.split(':')
                .nth(2)
                .and_then(|value| value.parse().ok())
                .ok_or_else(|| io::Error::other(format!("unrecognized account record for {name}")))
        })
        .transpose()
}

#[derive(PartialEq, Eq, Serialize)]
pub(crate) struct PackageParent {
    pub(crate) sha256: String,
    uid: u32,
    gid: u32,
    mode: u32,
    selinux_type: Option<String>,
    #[serde(skip)]
    pub(crate) contents: Vec<u8>,
}

pub(crate) fn package_parent() -> io::Result<PackageParent> {
    read_ols_parent(Path::new("/"), 0, account_id("passwd", "lsadm")?)
}

fn read_ols_parent(root: &Path, owner: u32, lsadm: Option<u32>) -> io::Result<PackageParent> {
    let missing = || io::Error::other(format!("missing OLS parent /{OLS_PARENT}"));
    if !trusted_directory(root, Path::new("usr/local/lsws"), owner)? {
        return Err(missing());
    }
    let conf = metadata(&root.join("usr/local/lsws/conf"))?.ok_or_else(missing)?;
    if !conf.is_dir()
        || (conf.uid() != owner && lsadm != Some(conf.uid()))
        || conf.mode() & 0o022 != 0
    {
        return Err(io::Error::other(
            "untrusted destination parent /usr/local/lsws/conf",
        ));
    }
    let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits().cast_signed())
        .open(root.join(OLS_PARENT));
    let file = match file {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Err(missing()),
        Err(error) => {
            return Err(io::Error::other(format!(
                "unreadable OLS parent /{OLS_PARENT}: {error}"
            )));
        }
        Ok(file) => file,
    };
    inspect_parent_contents(file)
}

fn inspect_parent_contents(file: File) -> io::Result<PackageParent> {
    let info = file.metadata()?;
    if !info.is_file() || info.nlink() != 1 {
        return Err(io::Error::other(format!(
            "OLS parent /{OLS_PARENT} is not a single-link regular file"
        )));
    }
    if ioctl_getflags(&file).is_ok_and(|flags| flags.contains(IFlags::IMMUTABLE)) {
        return Err(io::Error::other(format!(
            "existing Rustiron-managed OLS parent /{OLS_PARENT} (immutable)"
        )));
    }
    let mut label = [0; 4096];
    let selinux_type = fgetxattr(&file, "security.selinux", &mut label[..])
        .ok()
        .map(|len| label_type(&label[..len]));
    let mut bytes = Vec::new();
    file.take(PARENT_LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > PARENT_LIMIT {
        return Err(io::Error::other(format!(
            "OLS parent /{OLS_PARENT} is too large"
        )));
    }
    let include = "include /etc/rustiron-ols/current/*.conf";
    if String::from_utf8_lossy(&bytes)
        .lines()
        .any(|line| line.split_whitespace().eq(include.split_whitespace()))
    {
        return Err(io::Error::other(format!(
            "existing Rustiron-managed OLS parent /{OLS_PARENT} (Rustiron include)"
        )));
    }
    Ok(PackageParent {
        sha256: Sha256::digest(&bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
        uid: info.uid(),
        gid: info.gid(),
        mode: info.mode() & 0o7777,
        selinux_type,
        contents: bytes,
    })
}

pub(crate) fn inspect_unit(expected: &[(&str, &str)]) -> io::Result<Vec<String>> {
    let properties: Vec<_> = expected
        .iter()
        .map(|(name, _)| format!("--property={name}"))
        .collect();
    let mut args = vec!["show"];
    args.extend(properties.iter().map(String::as_str));
    args.push(OLS_UNIT);
    let raw = query("/usr/bin/systemctl", &args, HOST_TIMEOUT)?;
    let found = unit_properties(raw.trim(), expected)?;
    Ok(expected
        .iter()
        .filter_map(|(name, expected)| {
            let value = found.get(name)?;
            (value != expected)
                .then(|| format!("OLS unit {OLS_UNIT} {name}={value}, expected '{expected}'"))
        })
        .collect())
}

fn unit_properties<'a>(
    text: &'a str,
    expected: &[(&str, &str)],
) -> io::Result<BTreeMap<&'a str, &'a str>> {
    let invalid = || io::Error::other("unrecognized systemctl show output");
    let mut values = BTreeMap::new();
    for line in text.lines() {
        let (name, value) = line.split_once('=').ok_or_else(invalid)?;
        if values.insert(name, value).is_some() {
            return Err(invalid());
        }
    }
    if values.len() != expected.len() || expected.iter().any(|(name, _)| !values.contains_key(name))
    {
        return Err(invalid());
    }
    Ok(values)
}

fn inspect_authority(findings: &mut Vec<String>) -> io::Result<()> {
    for (kind, database, name) in ACCOUNTS {
        if account(database, name)?.is_some() {
            findings.push(format!("existing {kind} {name}"));
        }
    }
    let listing = query("/usr/sbin/semodule", &["-lfull"], HOST_TIMEOUT)?;
    if listing.trim().is_empty() {
        return Err(io::Error::other("empty SELinux module list"));
    }
    for line in listing.trim().lines() {
        let mut fields = line.split_whitespace();
        let priority = fields.next().unwrap_or_default();
        let name = fields.next().unwrap_or_default();
        if priority.is_empty()
            || name.is_empty()
            || !priority.bytes().all(|digit| digit.is_ascii_digit())
        {
            return Err(io::Error::other("unrecognized SELinux module list"));
        }
        if name.starts_with("rustiron_") {
            findings.push(format!("existing SELinux module {name}"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_the_effective_unit_properties_without_losing_empty_drop_ins() {
        let properties = unit_properties("NeedDaemonReload=no\nDropInPaths=\nFragmentPath=/usr/lib/systemd/system/lshttpd.service", &OLS_EXPECTED).unwrap();
        assert_eq!(properties, BTreeMap::from(OLS_EXPECTED));
    }

    #[test]
    fn refuses_duplicate_or_unexpected_unit_properties() {
        let duplicate = "NeedDaemonReload=no\nDropInPaths=\nDropInPaths=\nFragmentPath=/usr/lib/systemd/system/lshttpd.service";
        assert_eq!(
            unit_properties(duplicate, &OLS_EXPECTED)
                .unwrap_err()
                .to_string(),
            "unrecognized systemctl show output"
        );
        let unexpected =
            "NeedDaemonReload=no\nDropInPaths=\nOtherPath=/usr/lib/systemd/system/lshttpd.service";
        assert_eq!(
            unit_properties(unexpected, &OLS_EXPECTED)
                .unwrap_err()
                .to_string(),
            "unrecognized systemctl show output"
        );
    }
}
