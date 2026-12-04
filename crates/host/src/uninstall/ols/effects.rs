//! Install the checked package or standalone OpenLiteSpeed configuration.

use std::{ffi::OsStr, fs::File, io, os::fd::OwnedFd, path::Path};

use rustiron_host::staged_payload::sha256;
use rustix::{
    fs::{self, AtFlags, FileType, IFlags, Mode, OFlags, RenameFlags},
    process::{Gid, Uid},
};

use super::{Chain, ConfigDir, PACKAGE_COPY, Report, VHOST_LIMIT, VHOSTS, Vhost, files, probe};
use crate::{
    command::{HOST_TIMEOUT, output},
    conflicts::{OLS_PARENT, selinux_type},
    install::host::run,
    target::{Target, remove_temp, write_new_owned},
    uninstall::{
        action::Action,
        record::{PackageParent, Record},
    },
    update,
};

const CONFIG: &str = "httpd_config.conf";
const STAGED: &str = "httpd_config.conf.rustiron-uninstall";
const RESTORECON: &str = "/usr/sbin/restorecon";

pub(in crate::uninstall) fn apply(
    target: &Target,
    record: &Record,
    report: &Report,
    action: &Action,
) -> io::Result<()> {
    match action {
        Action::UnpinParent => unpin(&ConfigDir::open(target)?, &record.shipped_parent_sha256),
        Action::CopyVhost {
            account,
            sha256,
            leaf_sha256,
            ..
        } => {
            let site = report
                .sites
                .iter()
                .find(|site| site.account == *account)
                .ok_or_else(|| io::Error::other("missing checked standalone site"))?;
            let vhost = Vhost::read(target, account)?;
            if update::hash_bytes(vhost.bytes.as_bytes()) != *sha256 {
                return Err(io::Error::other(format!(
                    "{account} vhost changed after preflight"
                )));
            }
            let chain = if vhost.tls {
                Some(Chain::read(target, account, site.static_names.is_some())?)
            } else {
                None
            };
            if chain.as_ref().map(|chain| &chain.leaf_sha256) != leaf_sha256.as_ref() {
                return Err(io::Error::other(format!(
                    "{account} TLS leaf changed after preflight"
                )));
            }
            copy_vhost(
                target,
                package(record)?,
                account,
                vhost.bytes.as_bytes(),
                chain.as_ref(),
            )
        }
        Action::InstallParent {
            sha256,
            standalone_config,
            ..
        } => {
            let package = package(record)?;
            let bytes = match standalone_config {
                Some(config) => config.as_bytes().to_vec(),
                None => files::root_file(target, PACKAGE_COPY, VHOST_LIMIT)?,
            };
            replace_parent(target, record, package, &bytes, sha256)?;
            let which = if standalone_config.is_some() {
                "the standalone parent"
            } else {
                "the package parent"
            };
            let (status, _) = output("/usr/local/lsws/bin/openlitespeed", &["-t"], HOST_TIMEOUT)?;
            println!("NOTE OLS configuration test of {which}: {status}");
            Ok(())
        }
        Action::RelabelParent => {
            let selected = report
                .package_parent
                .as_ref()
                .ok_or_else(|| io::Error::other("missing checked parent"))?;
            check_digest(&ConfigDir::open(target)?, &selected.selected_sha256)?;
            relabel_parent(package(record)?)
        }
        Action::StartAndProbeOls { .. } => {
            run("/usr/bin/systemctl", &["start", "lshttpd.service"])?;
            probe::standalone(report)
        }
        _ => Err(io::Error::other("expected an OLS removal action")),
    }
}

fn package(record: &Record) -> io::Result<&PackageParent> {
    record
        .package_parent
        .as_ref()
        .ok_or_else(|| io::Error::other("missing package parent attributes"))
}

fn unpin(dir: &ConfigDir, digest: &str) -> io::Result<()> {
    let file = File::from(fs::openat(
        &dir.fd,
        CONFIG,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let stat = fs::fstat(&file)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || stat.st_nlink != 1
        || u64::try_from(stat.st_size).map_or(true, |len| len > VHOST_LIMIT as u64)
        || !files::trusted(&stat, dir.lsadm)
        || sha256(file.try_clone()?)? != digest
    {
        return Err(io::Error::other(
            "OLS parent changed before lifting the immutable flag",
        ));
    }
    let flags = fs::ioctl_getflags(&file)?;
    if flags.contains(IFlags::IMMUTABLE) {
        fs::ioctl_setflags(&file, flags - IFlags::IMMUTABLE)?;
        file.sync_all()?;
    }
    Ok(())
}

fn replace_parent(
    target: &Target,
    record: &Record,
    package: &PackageParent,
    bytes: &[u8],
    digest: &str,
) -> io::Result<()> {
    if update::hash_bytes(bytes) != digest {
        return Err(io::Error::other("parent bytes changed after preflight"));
    }
    let dir = ConfigDir::open(target)?;
    write_new_owned(
        &dir.fd,
        OsStr::new(STAGED),
        bytes,
        (Uid::from_raw(package.uid), Gid::from_raw(package.gid)),
        package.mode,
    )?;
    let result = (|| {
        unpin(&dir, &record.shipped_parent_sha256)?;
        fs::renameat(&dir.fd, STAGED, &dir.fd, CONFIG)?;
        fs::fsync(&dir.fd)?;
        Ok(())
    })();
    if let Err(error) = result {
        remove_temp(&dir.fd, STAGED).map_err(|cleanup| {
            io::Error::other(format!(
                "{error}; removing staged OLS parent failed: {cleanup}"
            ))
        })?;
        return Err(error);
    }
    relabel_parent(package)?;
    check_digest(&dir, digest)
}

fn relabel_parent(package: &PackageParent) -> io::Result<()> {
    let path = format!("/{OLS_PARENT}");
    run(RESTORECON, &["-F", "-v", &path])?;
    if let Some(expected) = &package.selinux_type
        && selinux_type(Path::new(&path))? != *expected
    {
        return Err(io::Error::other(format!(
            "/{OLS_PARENT} has an unexpected SELinux type"
        )));
    }
    Ok(())
}

fn check_digest(dir: &ConfigDir, digest: &str) -> io::Result<()> {
    if update::hash_bytes(&dir.current_parent()?) == digest {
        Ok(())
    } else {
        Err(io::Error::other(
            "OLS parent does not match the verified digest",
        ))
    }
}

fn copy_vhost(
    target: &Target,
    package: &PackageParent,
    account: &str,
    bytes: &[u8],
    chain: Option<&Chain>,
) -> io::Result<()> {
    let dir = ConfigDir::open(target)?;
    let vhosts = dir.vhosts()?;
    let mut copies = vec![("vhconf.conf", bytes, package.uid, package.gid, package.mode)];
    if let Some(chain) = chain {
        copies.extend([
            ("fullchain.pem", chain.certificates.as_slice(), 0, 0, 0o644),
            ("key.pem", chain.key.as_slice(), 0, 0, 0o600),
        ]);
    }
    match files::directory(&vhosts, OsStr::new(account), dir.lsadm) {
        Ok(existing) => {
            let expected: Vec<_> = copies
                .iter()
                .map(|&(name, data, ..)| (name, data))
                .collect();
            dir.existing_vhost(&vhosts, account, &expected)?;
            for &(name, _, uid, gid, mode) in &copies {
                let stat = fs::statat(&existing, name, AtFlags::SYMLINK_NOFOLLOW)?;
                if (stat.st_uid, stat.st_gid, stat.st_mode & 0o7777) != (uid, gid, mode) {
                    return Err(io::Error::other(format!(
                        "/{VHOSTS}/{account}/{name} has unexpected ownership or mode"
                    )));
                }
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            create_vhost(&vhosts, package, account, &copies)?;
        }
        Err(error) => return Err(error),
    }
    run(
        RESTORECON,
        &["-R", "-F", "-v", &format!("/{VHOSTS}/{account}")],
    )
}

fn create_vhost(
    vhosts: &OwnedFd,
    package: &PackageParent,
    account: &str,
    copies: &[(&str, &[u8], u32, u32, u32)],
) -> io::Result<()> {
    let staged = format!(".rustiron-uninstall-{account}");
    fs::mkdirat(vhosts, &staged, Mode::RWXU)?;
    let dir = files::directory(vhosts, OsStr::new(&staged), None)?;
    let result = (|| {
        for &(name, bytes, uid, gid, mode) in copies {
            write_new_owned(
                &dir,
                OsStr::new(name),
                bytes,
                (Uid::from_raw(uid), Gid::from_raw(gid)),
                mode,
            )?;
        }
        fs::fchown(
            &dir,
            Some(Uid::from_raw(package.uid)),
            Some(Gid::from_raw(package.gid)),
        )?;
        fs::fchmod(&dir, Mode::from_raw_mode(0o750))?;
        fs::fsync(&dir)?;
        fs::renameat_with(vhosts, &staged, vhosts, account, RenameFlags::NOREPLACE)?;
        Ok(())
    })();
    if let Err(error) = result {
        let cleanup = (|| -> io::Result<()> {
            for &(name, ..) in copies {
                remove_temp(&dir, name)?;
            }
            fs::unlinkat(vhosts, &staged, AtFlags::REMOVEDIR)?;
            Ok(())
        })();
        if let Err(cleanup) = cleanup {
            return Err(io::Error::other(format!(
                "{error}; removing staged vhost failed: {cleanup}"
            )));
        }
        return Err(error);
    }
    fs::fsync(vhosts)?;
    Ok(())
}
