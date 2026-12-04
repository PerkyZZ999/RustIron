//! Preserve the vendor OLS parent and seal the reviewed replacement.

use std::{
    ffi::OsStr,
    fs::File,
    io::{self, Read},
    path::Path,
    thread,
    time::{Duration, Instant},
};

use rustiron_host::staged_payload::sha256;
use rustix::fs::{self, FileType, IFlags, Mode, OFlags, ioctl_getflags};
use sha2::{Digest, Sha256};

use crate::{
    conflicts::{
        OLS_PARENT, OLS_UNIT, PARENT_LIMIT, PackageParent, account_id, package_parent, selinux_type,
    },
    inventory::PARENT_TEMPLATE,
};

use crate::target::{Target, remove_temp, write_new};

use super::host::run;

const PACKAGE_COPY: &str = "var/lib/rustiron/ols-package/httpd_config.conf";
const CONFIG_DIR: &str = "/usr/local/lsws/conf";
const CONFIG: &str = "httpd_config.conf";
const STAGED: &str = "httpd_config.conf.rustiron-new";
const TCP_TABLES: [&str; 2] = ["/proc/net/tcp", "/proc/net/tcp6"];
const PACKAGE_PORTS: [u16; 2] = [7080, 8088];

pub(super) fn replace_and_seal(
    target: &Target,
    original: &PackageParent,
    digest: &str,
) -> io::Result<()> {
    if &package_parent()? != original {
        return Err(io::Error::other("OLS parent changed during installation"));
    }
    target.write_new(PACKAGE_COPY, &original.contents, 0o400)?;
    println!("KEPT /{PACKAGE_COPY} sha256={}", original.sha256);
    let template = read_template(digest)?;
    let directory = fs::open(
        CONFIG_DIR,
        OFlags::DIRECTORY | OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let stat = fs::fstat(&directory)?;
    if stat.st_mode & 0o022 != 0
        || (stat.st_uid != 0 && account_id("passwd", "lsadm")? != Some(stat.st_uid))
    {
        return Err(io::Error::other("untrusted OLS configuration directory"));
    }
    write_new(&directory, OsStr::new(STAGED), &template, 0o644)?;
    let result = (|| {
        if &package_parent()? != original {
            return Err(io::Error::other("OLS parent changed during installation"));
        }
        fs::renameat(&directory, STAGED, &directory, CONFIG)?;
        fs::fsync(&directory)?;
        Ok(())
    })();
    if let Err(error) = result {
        remove_temp(&directory, STAGED).map_err(|cleanup| {
            io::Error::other(format!(
                "{error}. Removing the staged OLS parent failed: {cleanup}"
            ))
        })?;
        return Err(error);
    }
    println!("INSTALLED /{OLS_PARENT}");
    seal(digest)
}

fn read_template(digest: &str) -> io::Result<Vec<u8>> {
    let file = open_regular(&format!("/{PARENT_TEMPLATE}"), 0o644)?;
    let mut bytes = Vec::new();
    file.take(PARENT_LIMIT + 1).read_to_end(&mut bytes)?;
    let found: String = Sha256::digest(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if bytes.len() as u64 > PARENT_LIMIT || found != digest {
        return Err(io::Error::other(format!(
            "installed bytes differ for {PARENT_TEMPLATE}"
        )));
    }
    Ok(bytes)
}

fn open_regular(path: &str, mode: u32) -> io::Result<File> {
    let fd = fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let stat = fs::fstat(&fd)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || (
            stat.st_uid,
            stat.st_gid,
            stat.st_mode & 0o7777,
            stat.st_nlink,
        ) != (0, 0, mode, 1)
    {
        return Err(io::Error::other(format!(
            "unexpected owner, mode, or links for {path}"
        )));
    }
    Ok(File::from(fd))
}

fn check_parent(path: &str, digest: &str, immutable: bool) -> io::Result<()> {
    let parent = open_regular(path, 0o644)?;
    if immutable && !ioctl_getflags(&parent)?.contains(IFlags::IMMUTABLE) {
        return Err(io::Error::other(format!("{path} is not immutable")));
    }
    if sha256(parent)? != digest {
        return Err(io::Error::other(format!(
            "{path} differs from the shipped parent"
        )));
    }
    Ok(())
}

fn seal(digest: &str) -> io::Result<()> {
    let path = format!("/{OLS_PARENT}");
    check_parent(&path, digest, false)?;
    run("/usr/sbin/restorecon", &["-v", &path])?;
    if selinux_type(Path::new(&path))? != "usr_t" {
        return Err(io::Error::other(format!(
            "unexpected SELinux label for {path}"
        )));
    }
    run("/usr/bin/chattr", &["+i", &path])?;
    check_parent(&path, digest, true)?;
    config_test()?;
    run("/usr/bin/systemctl", &["stop", OLS_UNIT])?;
    wait_closed(&PACKAGE_PORTS, Duration::from_secs(60))?;
    println!(
        "PASS OLS parent pinned. lshttpd remains stopped until a Rustiron generation renders a listener"
    );
    println!("ols.parent_sha256={digest}");
    Ok(())
}

fn config_test() -> io::Result<()> {
    for attempt in 1..=3 {
        match run("/usr/local/lsws/bin/openlitespeed", &["-t"]) {
            Ok(()) => return Ok(()),
            Err(error) if attempt == 3 => return Err(error),
            Err(error) => {
                println!("WARN OLS configuration test attempt {attempt} failed: {error}");
                thread::sleep(Duration::from_secs(1));
            }
        }
    }
    Err(io::Error::other("no OLS configuration test attempt"))
}

pub(crate) fn wait_closed(ports: &[u16], timeout: Duration) -> io::Result<()> {
    if ports.is_empty() {
        return Ok(());
    }
    let deadline = Instant::now() + timeout;
    loop {
        let mut listening = false;
        for table in TCP_TABLES {
            let contents = std::fs::read_to_string(table)?;
            listening |= listener(&contents, ports)?;
        }
        if !listening {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(io::Error::other(format!(
                "a listener port remains open among {ports:?}"
            )));
        }
        thread::sleep(Duration::from_millis(500));
    }
}

fn listener(table: &str, ports: &[u16]) -> io::Result<bool> {
    let invalid = || io::Error::other("invalid kernel TCP table");
    let mut lines = table.lines();
    if !lines
        .next()
        .is_some_and(|line| line.contains("local_address"))
    {
        return Err(invalid());
    }
    for line in lines {
        let mut fields = line.split_whitespace();
        let local = fields.nth(1).ok_or_else(invalid)?;
        let (_, port) = local.rsplit_once(':').ok_or_else(invalid)?;
        let port = u16::from_str_radix(port, 16).map_err(io::Error::other)?;
        if fields.nth(1).ok_or_else(invalid)? == "0A" && ports.contains(&port) {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_package_listeners_and_does_not_treat_invalid_input_as_closed() {
        let header = "sl local_address rem_address st";
        assert!(
            listener(
                &format!("{header}\n0: 00000000:1BA8 00000000:0000 0A\n"),
                &PACKAGE_PORTS
            )
            .unwrap()
        );
        assert!(
            !listener(
                &format!("{header}\n0: 00000000:1BA8 00000000:0000 01\n"),
                &PACKAGE_PORTS
            )
            .unwrap()
        );
        assert!(listener("invalid", &PACKAGE_PORTS).is_err());
    }
}
