//! Archive the evidence selected by an uninstall plan.

mod manifest;

use std::{
    ffi::OsStr,
    fs::File,
    io::{self, Read, Write},
    os::fd::OwnedFd,
};

use rustix::{
    fs::{self, AtFlags, FileType, Mode, OFlags, RenameFlags},
    io::Errno,
    process::{getegid, geteuid},
};

const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const FILE: OFlags = OFlags::RDONLY
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const EXCLUSIVE: OFlags = OFlags::WRONLY
    .union(OFlags::CREATE)
    .union(OFlags::EXCL)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const PRIVATE: Mode = Mode::RWXU;
const RECORD: &str = "var/lib/rustiron/install-record.json";

/// A newly created owner-only directory for one removal attempt.
pub struct Archive {
    directory: OwnedFd,
}

impl Archive {
    /// Create a fresh archive under the trusted archive root.
    pub fn create(parent: &OwnedFd, name: &str) -> io::Result<Self> {
        let stamp = name.strip_prefix("uninstall-").unwrap_or_default();
        if stamp.len() != 16
            || stamp.as_bytes()[8] != b'T'
            || stamp.as_bytes()[15] != b'Z'
            || !stamp
                .bytes()
                .enumerate()
                .all(|(index, byte)| index == 8 || index == 15 || byte.is_ascii_digit())
        {
            return Err(io::Error::other("invalid uninstall archive name"));
        }
        verify_private(parent)?;
        let directory = private_child(parent, name)?;
        Ok(Self { directory })
    }

    /// Save the local SELinux observations collected before removal.
    pub fn save_selinux(&self, ports: &[u8], contexts: &[u8]) -> io::Result<()> {
        write_new(
            &self.directory,
            "selinux-local-ports.txt",
            ports,
            Mode::RUSR,
        )?;
        write_new(
            &self.directory,
            "selinux-local-fcontexts.txt",
            contexts,
            Mode::RUSR,
        )
    }

    /// Preserve the full install record before reducing it for the kept serving set.
    pub fn copy_install_record(&self, source: &OwnedFd) -> io::Result<()> {
        let (parents, leaf) = split_relative(RECORD)?;
        let folder = source_directory(source, parents)?;
        let file = File::from(fs::openat(folder, leaf, FILE, Mode::empty())?);
        let stat = fs::fstat(&file)?;
        verify_regular(&stat)?;
        const LIMIT: u64 = 256 * 1024;
        let mut bytes = Vec::new();
        file.take(LIMIT + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > LIMIT {
            return Err(io::Error::other("install record exceeds archive limit"));
        }
        let (folder, name) = self.destination(RECORD)?;
        write_new(
            &folder,
            name,
            &bytes,
            Mode::from_raw_mode(stat.st_mode & 0o7777),
        )
    }

    /// Move a verified source entry, using its original relative path in the archive.
    ///
    /// The caller supplies the host root and a path selected by the removal plan.
    pub fn move_entry(&self, source: &OwnedFd, relative: &str) -> io::Result<()> {
        let (parents, _) = split_relative(relative)?;
        let source_parent = source_directory(source, parents)?;
        let (destination, name) = self.destination(relative)?;
        if fs::fstat(&source_parent)?.st_dev != fs::fstat(&destination)?.st_dev {
            return Err(io::Error::other("evidence source is on another filesystem"));
        }
        match fs::statat(&destination, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => return Err(io::Error::other("evidence destination already exists")),
            Err(Errno::NOENT) => (),
            Err(error) => return Err(error.into()),
        }
        if relative == "etc/rustiron" {
            strip_credentials(&source_parent)?;
        }
        fs::renameat_with(
            &source_parent,
            name,
            &destination,
            name,
            RenameFlags::NOREPLACE,
        )?;
        fs::fsync(&destination)?;
        fs::fsync(&source_parent)?;
        Ok(())
    }

    /// Seal the archive after all moves and the host's relabel step finish.
    pub fn finish(self) -> io::Result<()> {
        let (sums, metadata) = manifest::index(&self.directory)?;
        write_new(&self.directory, ".MANIFEST.pending", &sums, Mode::RUSR)?;
        write_new(&self.directory, ".METADATA.pending", &metadata, Mode::RUSR)?;
        for (staged, final_name) in [
            (".METADATA.pending", "METADATA"),
            (".MANIFEST.pending", "MANIFEST"),
        ] {
            fs::renameat_with(
                &self.directory,
                staged,
                &self.directory,
                final_name,
                RenameFlags::NOREPLACE,
            )?;
            fs::fsync(&self.directory)?;
        }
        Ok(())
    }

    fn destination<'a>(&self, relative: &'a str) -> io::Result<(OwnedFd, &'a str)> {
        let (parents, leaf) = split_relative(relative)?;
        let mut directory = self.directory.try_clone()?;
        if !parents.is_empty() {
            for name in parents.split('/') {
                directory = match fs::openat(&directory, name, DIRECTORY, Mode::empty()) {
                    Ok(child) => {
                        verify_private(&child)?;
                        child
                    }
                    Err(Errno::NOENT) => private_child(&directory, name)?,
                    Err(error) => return Err(error.into()),
                };
            }
        }
        Ok((directory, leaf))
    }
}

fn split_relative(relative: &str) -> io::Result<(&str, &str)> {
    if relative
        .split('/')
        .any(|part| matches!(part, "" | "." | "..") || part.contains('\0'))
    {
        return Err(io::Error::other("invalid relative evidence path"));
    }
    Ok(relative.rsplit_once('/').unwrap_or(("", relative)))
}

fn source_directory(root: &OwnedFd, parents: &str) -> io::Result<OwnedFd> {
    let mut folder = root.try_clone()?;
    let mut names = parents.split('/').filter(|name| !name.is_empty());
    loop {
        let stat = fs::fstat(&folder)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::Directory
            || stat.st_uid != geteuid().as_raw()
            || stat.st_mode & 0o022 != 0
        {
            return Err(io::Error::other("untrusted evidence source directory"));
        }
        let Some(name) = names.next() else {
            return Ok(folder);
        };
        folder = fs::openat(&folder, name, DIRECTORY, Mode::empty())?;
    }
}

fn private_child(parent: &OwnedFd, name: &str) -> io::Result<OwnedFd> {
    fs::mkdirat(parent, name, PRIVATE)?;
    let child = fs::openat(parent, name, DIRECTORY, Mode::empty())?;
    fs::fchown(&child, Some(geteuid()), Some(getegid()))?;
    fs::fchmod(&child, PRIVATE)?;
    fs::fsync(&child)?;
    fs::fsync(parent)?;
    Ok(child)
}

fn verify_private(directory: &OwnedFd) -> io::Result<()> {
    let stat = fs::fstat(directory)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory
        || stat.st_uid != geteuid().as_raw()
        || stat.st_gid != getegid().as_raw()
        || stat.st_mode & 0o7777 != 0o700
    {
        return Err(io::Error::other("unsafe uninstall archive directory"));
    }
    Ok(())
}

fn write_new(parent: &OwnedFd, name: &str, bytes: &[u8], mode: Mode) -> io::Result<()> {
    let fd = fs::openat(parent, name, EXCLUSIVE, Mode::RUSR | Mode::WUSR)?;
    let result = (|| -> io::Result<()> {
        let mut file = File::from(fd);
        file.write_all(bytes)?;
        fs::fchown(&file, Some(geteuid()), Some(getegid()))?;
        fs::fchmod(&file, mode)?;
        file.sync_all()?;
        fs::fsync(parent)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::unlinkat(parent, name, AtFlags::empty());
    }
    result
}

fn verify_regular(stat: &fs::Stat) -> io::Result<()> {
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || stat.st_uid != geteuid().as_raw()
        || stat.st_nlink != 1
        || stat.st_mode & 0o022 != 0
    {
        return Err(io::Error::other("untrusted archive source file"));
    }
    Ok(())
}

fn strip_credentials(parent: &OwnedFd) -> io::Result<()> {
    let etc = fs::openat(parent, "rustiron", DIRECTORY, Mode::empty())?;
    verify_private(&etc)?;
    let receipt = match fs::openat(&etc, "receipt-key", DIRECTORY, Mode::empty()) {
        Ok(folder) => {
            verify_private(&folder)?;
            Some(folder)
        }
        Err(Errno::NOENT) => None,
        Err(error) => return Err(error.into()),
    };

    let mut credentials = Vec::new();
    if let Some(receipt) = &receipt {
        credentials.push((receipt, OsStr::new("ed25519")));
    }
    credentials.push((&etc, OsStr::new("alert-push.url")));
    let mut remove = Vec::new();
    for (directory, name) in credentials {
        match fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => {
                verify_regular(&stat)?;
                remove.push((directory, name));
            }
            Err(Errno::NOENT) => (),
            Err(error) => return Err(error.into()),
        }
    }
    for (directory, name) in remove {
        fs::unlinkat(directory, name, AtFlags::empty())?;
        fs::fsync(directory)?;
    }
    Ok(())
}
