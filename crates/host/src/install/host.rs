//! Fixed account, policy, service, and key setup after the payload copy.

use std::{
    fs, io,
    net::IpAddr,
    path::Path,
    process::{ExitStatus, Stdio},
    time::Duration,
};

use rustix::{
    fs::{self as sys, FileType, Mode, OFlags},
    process::{Gid, Uid},
};

use crate::{
    command::{self, HOST_TIMEOUT, query, trusted_regular},
    conflicts::{account_id, inspect_unit, selinux_type},
    inventory::{LSPHP, MODULES, SYSUSERS},
};

use super::Payload;

const ACME: &str = "rustiron-acme";
const ACME_ROOT: &str = "/var/lib/rustiron-acme";
const RECEIPT_DIR: &str = "/etc/rustiron/receipt-key";
const RECEIPT_PRIVATE: &str = "/etc/rustiron/receipt-key/ed25519";
const RECEIPT_PUBLIC: &str = "/etc/rustiron/receipt-key/ed25519.pub";
const RECEIPT_TYPE: &str = "rustiron_receipt_key_t";
const SYSTEMCTL: &str = "/usr/bin/systemctl";
const RESTORECON: &str = "/usr/sbin/restorecon";
const KEYGEN: &str = "/usr/bin/ssh-keygen";
const PDNS_CONTROL_TYPE: &str = "pdns_control_exec_t";
const OLS_INSTALLED: [(&str, &str); 4] = [
    ("FragmentPath", "/usr/lib/systemd/system/lshttpd.service"),
    (
        "DropInPaths",
        "/etc/systemd/system/lshttpd.service.d/50-rustiron-killmode.conf /etc/systemd/system/lshttpd.service.d/51-rustiron-boot-guard.conf",
    ),
    ("NeedDaemonReload", "no"),
    ("KillMode", "mixed"),
];
const RELABEL: &[&str] = &[
    "etc/rustiron",
    "etc/rustiron-ols",
    "etc/rustiron-caddy",
    "etc/rustiron-ejected",
    "var/lib/rustiron",
    "var/lib/rustiron-acme",
    "srv/sites",
    "srv/restore-probes",
    "usr/bin/rustiron",
    "usr/libexec/rustiron",
    "usr/share/rustiron",
    "usr/share/doc/rustiron",
    "usr/share/licenses/rustiron",
    SYSUSERS,
    "etc/my.cnf.d/zz-rustiron-loopback.cnf",
    "etc/sudoers.d/rustiron-mcp",
    LSPHP,
];

pub(super) fn require_install_policy() -> io::Result<()> {
    // The bundled rustiron_admin policy requires this type even on a host without PowerDNS.
    let report = query("/usr/bin/seinfo", &["-t", PDNS_CONTROL_TYPE], HOST_TIMEOUT)?;
    if !report
        .split_whitespace()
        .any(|word| word == PDNS_CONTROL_TYPE)
    {
        return Err(io::Error::other(format!(
            "the targeted SELinux policy must define {PDNS_CONTROL_TYPE} before installation"
        )));
    }
    Ok(())
}

pub(super) fn configure(payload: &Payload) -> io::Result<()> {
    run("/usr/bin/systemd-sysusers", &[&format!("/{SYSUSERS}")])?;
    prepare_acme()?;
    let modules: Vec<_> = MODULES
        .iter()
        .map(|name| format!("/usr/share/rustiron/selinux/{name}.pp"))
        .collect();
    let mut args = vec!["-i"];
    args.extend(modules.iter().map(String::as_str));
    run("/usr/sbin/semodule", &args)?;

    let paths: Vec<_> = RELABEL
        .iter()
        .copied()
        .chain(
            payload
                .keys()
                .copied()
                .filter(|name| name.contains("/systemd/system/")),
        )
        .map(|name| format!("/{name}"))
        .collect();
    let mut args = vec!["-R", "-v"];
    args.extend(paths.iter().map(String::as_str));
    run(RESTORECON, &args)?;
    run(SYSTEMCTL, &["mask", "--now", "certbot-renew.timer"])?;
    let reset = invoke(
        SYSTEMCTL,
        &["reset-failed", "certbot-renew.timer"],
        Duration::from_secs(60),
    )?;
    if !reset.success() {
        println!("WARN certbot timer failed-state reset returned {reset}");
    }
    run(SYSTEMCTL, &["daemon-reload"])?;
    run(SYSTEMCTL, &["restart", "systemd-journald.service"])?;
    run("/usr/bin/journalctl", &["--flush"])?;
    run(SYSTEMCTL, &["restart", "mariadb.service"])?;
    check_mariadb()?;
    let mismatches = inspect_unit(&OLS_INSTALLED)?;
    if !mismatches.is_empty() {
        return Err(io::Error::other(mismatches.join("\n")));
    }
    println!("PASS OLS unit has KillMode=mixed and both Rustiron drop-ins");
    Ok(())
}

pub(crate) fn prepare_acme() -> io::Result<()> {
    let uid = account_id("passwd", ACME)?.ok_or_else(|| io::Error::other("missing ACME user"))?;
    let gid = account_id("group", ACME)?.ok_or_else(|| io::Error::other("missing ACME group"))?;
    let root = Path::new(ACME_ROOT);
    create_acme_directory(root, uid, gid)?;
    for name in ["config", "work", "logs"] {
        create_acme_directory(&root.join(name), uid, gid)?;
    }
    Ok(())
}

fn create_acme_directory(path: &Path, uid: u32, gid: u32) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;

    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error),
    }
    let fd = sys::open(
        path,
        OFlags::DIRECTORY | OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let stat = sys::fstat(&fd)?;
    if !matches!((stat.st_uid, stat.st_gid), (0, 0)) && (stat.st_uid, stat.st_gid) != (uid, gid)
        || stat.st_mode & 0o022 != 0
    {
        return Err(io::Error::other(format!(
            "untrusted ACME directory {}",
            path.display()
        )));
    }
    sys::fchown(&fd, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid)))?;
    sys::fchmod(&fd, Mode::RWXU)?;
    println!("PREPARED {} mode=0700 owner={uid}:{gid}", path.display());
    Ok(())
}

pub(crate) fn check_mariadb() -> io::Result<()> {
    let report = query("/usr/sbin/ss", &["-Htln", "sport = :3306"], HOST_TIMEOUT)?;
    for line in report.lines() {
        let listener = line
            .split_whitespace()
            .nth(3)
            .ok_or_else(|| io::Error::other("invalid MariaDB listener report"))?;
        if !is_loopback(listener) {
            return Err(io::Error::other(format!(
                "MariaDB listens beyond loopback on {listener}"
            )));
        }
    }
    Ok(())
}

fn is_loopback(listener: &str) -> bool {
    let Some((host, _)) = listener.rsplit_once(':') else {
        return false;
    };
    let host = host.trim_matches(['[', ']']);
    let host = host.split('%').next().unwrap_or_default();
    host.parse::<IpAddr>()
        .is_ok_and(|address| address.to_canonical().is_loopback())
}

pub(super) fn receipt_key() -> io::Result<()> {
    for path in [RECEIPT_PRIVATE, RECEIPT_PUBLIC] {
        if crate::conflicts::metadata(Path::new(path))?.is_some() {
            return Err(io::Error::other(format!("receipt key {path} exists")));
        }
    }
    run(
        KEYGEN,
        &[
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-C",
            "rustiron-receipt",
            "-f",
            RECEIPT_PRIVATE,
        ],
    )?;
    set_key_mode(RECEIPT_PRIVATE, 0o400)?;
    set_key_mode(RECEIPT_PUBLIC, 0o444)?;
    let bytes = trusted_regular(Path::new(RECEIPT_PUBLIC), 1024)?;
    let public = std::str::from_utf8(&bytes).map_err(io::Error::other)?;
    let mut words = public.split_whitespace();
    let (Some("ssh-ed25519"), Some(key)) = (words.next(), words.next()) else {
        return Err(io::Error::other("unexpected receipt public key"));
    };
    let details = query(
        KEYGEN,
        &["-l", "-E", "sha256", "-f", RECEIPT_PUBLIC],
        HOST_TIMEOUT,
    )?;
    let fingerprint = details
        .split_whitespace()
        .nth(1)
        .filter(|word| word.starts_with("SHA256:"))
        .ok_or_else(|| io::Error::other("invalid receipt fingerprint"))?;
    println!("receipt_key.public=ssh-ed25519 {key}");
    println!("receipt_key.fingerprint={fingerprint}");

    run(RESTORECON, &["-R", "-v", RECEIPT_DIR])?;
    for path in [RECEIPT_DIR, RECEIPT_PRIVATE, RECEIPT_PUBLIC] {
        if selinux_type(Path::new(path))? != RECEIPT_TYPE {
            return Err(io::Error::other(format!(
                "unexpected SELinux label for {path}"
            )));
        }
    }
    println!("PASS receipt key {RECEIPT_PRIVATE} root:root 0400 {RECEIPT_TYPE}");
    Ok(())
}

fn set_key_mode(path: &str, mode: u32) -> io::Result<()> {
    let fd = sys::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let stat = sys::fstat(&fd)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || stat.st_nlink != 1
        || stat.st_uid != 0
        || stat.st_gid != 0
    {
        return Err(io::Error::other(format!(
            "unexpected receipt key file at {path}"
        )));
    }
    sys::fchmod(&fd, Mode::from_raw_mode(mode))?;
    Ok(())
}

pub(crate) fn run(executable: &str, args: &[&str]) -> io::Result<()> {
    let status = invoke(executable, args, Duration::from_secs(600))?;
    if !status.success() {
        return Err(io::Error::other(format!("{executable} returned {status}")));
    }
    Ok(())
}

fn invoke(executable: &str, args: &[&str], timeout: Duration) -> io::Result<ExitStatus> {
    println!("RUN {executable} {}", args.join(" "));
    let mut child = command::fixed_command(executable)
        .args(args)
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()?;
    command::wait(&mut child, timeout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relabels_only_the_package_lsphp_in_the_server_root() {
        // W358: the rustiron_php module labels the package lsphp as the site PHP
        // entry point; without a relabel it kept bin_t on a clean host.
        assert!(RELABEL.contains(&LSPHP));
        let fc = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../lab/s03/selinux/rustiron_php.fc");
        if let Ok(rules) = std::fs::read_to_string(fc) {
            assert!(rules.contains(
                "/usr/local/lsws/lsphp84/bin/lsphp\t--\tgen_context(system_u:object_r:rustiron_php_exec_t,s0)"
            ));
        }
        assert!(
            RELABEL
                .iter()
                .all(|name| !name.starts_with("usr/local/lsws") || name.ends_with("/bin/lsphp"))
        );
    }

    #[test]
    fn accepts_only_local_database_listeners() {
        assert!(is_loopback("127.0.0.1:3306"));
        assert!(is_loopback("[::1]:3306"));
        assert!(is_loopback("[::ffff:127.2.3.4]:3306"));
        assert!(!is_loopback("0.0.0.0:3306"));
        assert!(!is_loopback("[::]:3306"));
    }
}
