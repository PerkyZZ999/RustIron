//! Access the managed relay files and tenant plugin through directory descriptors.

use std::{
    ffi::OsStr,
    fs::File,
    io::{self, Write},
    os::fd::{AsRawFd, OwnedFd},
    path::Path,
};

use rustix::{
    fs::{self, AtFlags, FileType, Mode, OFlags, ResolveFlags, XattrFlags},
    io::Errno,
    process::{Gid, Uid},
};

use crate::{
    command::read_bounded,
    target::{Target, remove_temp, write_new},
};

use super::plan::{Account, SASL_PATH};

const READ: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);
const DIRECTORY: OFlags = READ.union(OFlags::DIRECTORY);
const PLUGIN_SOURCE: &str = "usr/share/rustiron/rustiron-mail-relay.php";
const PLUGIN: &str = "rustiron-mail-relay.php";
const PLUGIN_LIMIT: usize = 256 * 1024;
const SELINUX_XATTR: &str = "security.selinux";

pub(super) struct Config {
    parent: Option<OwnedFd>,
    name: String,
    path: String,
}

impl Config {
    pub(super) fn open(target: &Target, path: String) -> io::Result<Self> {
        let relative = path.trim_start_matches('/');
        let name = Path::new(relative)
            .file_name()
            .and_then(OsStr::to_str)
            .ok_or_else(|| io::Error::other("missing relay file name"))?
            .to_owned();
        let parent = match target.parent(relative) {
            Ok((parent, _)) => Some(parent),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        Ok(Self { parent, name, path })
    }

    pub(super) fn read(&self) -> io::Result<Option<String>> {
        let Some(parent) = &self.parent else {
            return Ok(None);
        };
        let Some(file) = root_file(parent, &self.name, 0o644)? else {
            return Ok(None);
        };
        String::from_utf8(read_bounded(file, 16 * 1024)?)
            .map(Some)
            .map_err(io::Error::other)
    }

    pub(super) fn replace(&self, expected: &str) -> io::Result<()> {
        let parent = self.parent.as_ref().ok_or_else(|| {
            io::Error::other(format!("missing parent directory for {}", self.path))
        })?;
        if self.read()?.as_deref() == Some(expected) {
            return Ok(());
        }
        let staged = crate::workspace::unique_name(".rustiron-mail-")?;
        // write_new removes its own partial file on failure.
        write_new(parent, OsStr::new(&staged), expected.as_bytes(), 0o644)?;
        if let Err(error) = fs::renameat(parent, staged.as_str(), parent, self.name.as_str()) {
            remove_temp(parent, &staged)?;
            return Err(error.into());
        }
        fs::fsync(parent)?;
        Ok(())
    }

    pub(super) fn remove(&self) -> io::Result<()> {
        if let Some(parent) = &self.parent {
            remove_temp(parent, &self.name)?;
            fs::fsync(parent)?;
        }
        Ok(())
    }
}

fn open_file(parent: &OwnedFd, name: &str) -> io::Result<Option<OwnedFd>> {
    match fs::openat(parent, name, READ, Mode::empty()) {
        Ok(file) => Ok(Some(file)),
        Err(Errno::NOENT) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn root_file(parent: &OwnedFd, name: &str, mode: u32) -> io::Result<Option<File>> {
    let Some(file) = open_file(parent, name)? else {
        return Ok(None);
    };
    let stat = fs::fstat(&file)?;
    if !is_regular(&stat) || stat.st_uid != 0 || stat.st_gid != 0 || stat.st_mode & 0o7777 != mode {
        return Err(io::Error::other(format!(
            "{name} requires a single-link {mode:04o} root:root file"
        )));
    }
    Ok(Some(File::from(file)))
}

fn is_regular(stat: &fs::Stat) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile && stat.st_nlink == 1
}

pub(super) fn check_sasl(target: &Target, required: bool) -> io::Result<()> {
    let file = match target.parent(SASL_PATH.trim_start_matches('/')) {
        Ok((parent, _)) => root_file(&parent, "sasl_passwd", 0o600)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    if required
        && file
            .map(|file| file.metadata())
            .transpose()?
            .is_none_or(|stat| stat.len() == 0)
    {
        return Err(io::Error::other(format!(
            "{SASL_PATH} requires a nonempty 0600 root:root credential file"
        )));
    }
    Ok(())
}

pub(super) fn check_runtime_label(directory: &OwnedFd, level: &str) -> io::Result<()> {
    let expected = format!("system_u:object_r:rustiron_mail_run_t:{level}\0");
    let mut buffer = [0; 128];
    let size = fs::fgetxattr(directory, SELINUX_XATTR, &mut buffer)?;
    if &buffer[..size] != expected.as_bytes() {
        return Err(io::Error::other(
            "site relay directory has the wrong SELinux label",
        ));
    }
    // The parent is root-owned and the final socket name is inspected without following links.
    let path = format!("/proc/self/fd/{}/smtp", directory.as_raw_fd());
    let size = fs::lgetxattr(path, SELINUX_XATTR, &mut buffer)?;
    if &buffer[..size] != expected.as_bytes() {
        return Err(io::Error::other(
            "site relay socket has the wrong SELinux label",
        ));
    }
    Ok(())
}

pub(super) fn ensure_directory(target: &Target, relative: &str) -> io::Result<()> {
    match target.folder(Path::new(relative)) {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            target.create_directory(relative, 0o755)
        }
        Err(error) => Err(error),
    }
}

pub(super) fn read_plugin(target: &Target) -> io::Result<Vec<u8>> {
    let (parent, _) = target.parent(PLUGIN_SOURCE)?;
    let file = root_file(&parent, PLUGIN, 0o644)?
        .ok_or_else(|| io::Error::other("the packaged WordPress relay plugin is missing"))?;
    let bytes = read_bounded(file, PLUGIN_LIMIT)?;
    if bytes.is_empty() {
        return Err(io::Error::other(
            "the packaged WordPress relay plugin is empty",
        ));
    }
    Ok(bytes)
}

pub(super) struct PluginSite(OwnedFd);

impl PluginSite {
    pub(super) fn open(target: &Target, account: &Account) -> io::Result<Self> {
        let sites = target.folder(Path::new("srv/sites"))?;
        let relative = format!("{}/html/wp-content", account.name());
        fs::openat2(
            sites,
            relative.as_str(),
            DIRECTORY,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
        )
        .map(Self)
        .map_err(|error| {
            if error == Errno::NOENT {
                error.into()
            } else {
                io::Error::other(format!("cannot open the site WordPress tree: {error}"))
            }
        })
    }

    pub(super) fn install(&self, bytes: &[u8], uid: Uid, gid: Gid, level: &str) -> io::Result<()> {
        let dir_name = "mu-plugins";
        let created = match fs::mkdirat(&self.0, dir_name, Mode::RWXU) {
            Ok(()) => true,
            Err(Errno::EXIST) => false,
            Err(error) => return Err(error.into()),
        };
        let directory = fs::openat(&self.0, dir_name, DIRECTORY, Mode::empty())?;
        let label = format!("system_u:object_r:httpd_sys_content_t:{level}\0");
        let stat = fs::fstat(&directory)?;
        if created && stat.st_uid == 0 {
            fs::fchown(&directory, Some(Uid::ROOT), Some(gid))?;
            fs::fsetxattr(
                &directory,
                SELINUX_XATTR,
                label.as_bytes(),
                XattrFlags::empty(),
            )?;
            fs::fchmod(&directory, Mode::from_raw_mode(0o750))?;
            fs::fsync(&self.0)?;
        } else if stat.st_uid != 0 && stat.st_uid != uid.as_raw() {
            return Err(io::Error::other(
                "unexpected owner for the WordPress mu-plugins directory",
            ));
        }

        if let Some(file) = open_file(&directory, PLUGIN)? {
            let stat = fs::fstat(&file)?;
            if is_regular(&stat)
                && (stat.st_uid == 0 || stat.st_uid == uid.as_raw())
                && stat.st_gid == gid.as_raw()
                && stat.st_mode & 0o7777 == 0o440
                && read_bounded(File::from(file), PLUGIN_LIMIT)? == bytes
            {
                return Ok(());
            }
            return Err(io::Error::other(
                "the installed WordPress relay plugin differs from the packaged file",
            ));
        }

        let file = fs::openat(
            &directory,
            ".",
            OFlags::TMPFILE | OFlags::WRONLY | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?;
        let mut file = File::from(file);
        file.write_all(bytes)?;
        fs::fchown(&file, Some(Uid::ROOT), Some(gid))?;
        fs::fchmod(&file, Mode::from_raw_mode(0o440))?;
        fs::fsetxattr(&file, SELINUX_XATTR, label.as_bytes(), XattrFlags::empty())?;
        file.sync_all()?;
        fs::linkat(&file, "", &directory, PLUGIN, AtFlags::EMPTY_PATH)?;
        fs::fsync(&directory)?;
        Ok(())
    }

    pub(super) fn remove(&self) -> io::Result<()> {
        let directory = match fs::openat(&self.0, "mu-plugins", DIRECTORY, Mode::empty()) {
            Ok(directory) => directory,
            Err(Errno::NOENT) => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        remove_temp(&directory, PLUGIN)?;
        fs::fsync(&directory)?;
        Ok(())
    }
}
