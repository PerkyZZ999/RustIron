//! File-only host preparation and the SELinux reboot gate.

use std::{
    fs::File,
    io::{self, Write},
    os::fd::OwnedFd,
    path::{Component, Path},
    time::Duration,
};

use rustix::{
    fs::{self, AtFlags, FileType, Mode, OFlags, RenameFlags},
    io::Errno,
    rand::{GetRandomFlags, getrandom},
};
use serde::Serialize;

use super::{config::Config, inspection::Facts, templates};

const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

#[derive(Serialize)]
pub(super) struct Outcome {
    applied: bool,
    reboot_required: bool,
    written: Vec<std::path::PathBuf>,
}

pub(super) fn run(
    root: &Path,
    config: &Config,
    facts: &Facts,
    mut report: impl FnMut(&str),
) -> io::Result<Outcome> {
    let mut directory = fs::open("/", DIRECTORY, Mode::empty())?;
    for component in root.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(name) => {
                directory = fs::openat(directory, name, DIRECTORY, Mode::empty())?
            }
            _ => return Err(io::Error::other("invalid wizard root")),
        }
    }
    require_owned_directory(&directory)?;

    let mut outcome = Outcome {
        applied: true,
        reboot_required: facts.selinux_reboot_needed,
        written: Vec::new(),
    };
    let mut write = |relative, contents: &str, mode, preserve| {
        let path = root.join(relative);
        let changed =
            write_file(&directory, relative, contents, mode, preserve).map_err(|error| {
                io::Error::new(error.kind(), format!("write {}: {error}", path.display()))
            })?;
        if changed {
            report(&format!("WROTE {} ({mode:04o})", path.display()));
            outcome.written.push(path);
        }
        Ok::<_, io::Error>(())
    };
    write(templates::SSH, &templates::ssh(config), 0o600, false)?;
    let listener = templates::listener(config);
    for path in templates::LISTENER_DROPINS {
        write(path, &listener, 0o644, false)?;
    }

    if config.enable_console {
        let token = random_hex::<24>()?;
        let env = templates::console_env(config, &token);
        write(templates::CONSOLE_ENV, &env, 0o600, true)?;
        for (path, body, mode) in templates::CONSOLE_FILES {
            write(path, body, mode, false)?;
        }
    }

    if facts.selinux_reboot_needed {
        let config_path = "etc/selinux/config";
        if let Some(config) = read_selinux_config(&directory, config_path)? {
            let updated: String = config
                .split_inclusive('\n')
                .map(|line| {
                    if line.starts_with("SELINUX=") {
                        if line.ends_with('\n') {
                            "SELINUX=enforcing\n"
                        } else {
                            "SELINUX=enforcing"
                        }
                    } else {
                        line
                    }
                })
                .collect();
            if updated != config {
                write(config_path, &updated, 0o644, false)?;
            }
        }
        write(".autorelabel", "", 0o644, true)?;
        report(
            "ACTION REQUIRED: Reboot the host to finish SELinux Enforcing relabeling, then re-run the wizard.",
        );
    } else if root == Path::new("/") {
        run_fixed("/usr/sbin/sshd", &["-t"])?;
        run_fixed("/usr/bin/systemctl", &["daemon-reload"])?;
    }
    Ok(outcome)
}

fn run_fixed(program: &str, args: &[&str]) -> io::Result<()> {
    let mut child = crate::command::fixed_command(program)
        .args(args)
        .stderr(std::process::Stdio::inherit())
        .spawn()?;
    let status = crate::command::wait(&mut child, Duration::from_secs(60))?;
    if !status.success() {
        return Err(io::Error::other(format!("{program} returned {status}")));
    }
    Ok(())
}

fn read_selinux_config(root: &OwnedFd, path: &str) -> io::Result<Option<String>> {
    let result = (|| {
        let (parent, name) = destination(root, path, false)?;
        let fd = fs::openat(
            parent,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        if FileType::from_raw_mode(fs::fstat(&fd)?.st_mode) != FileType::RegularFile {
            return Err(io::Error::other(
                "SELinux configuration must be a regular file",
            ));
        }
        let bytes = crate::command::read_bounded(File::from(fd), 64 * 1024)?;
        String::from_utf8(bytes).map_err(|_| io::Error::other("SELinux configuration is not UTF-8"))
    })();
    match result {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn write_file(
    root: &OwnedFd,
    path: &str,
    body: &str,
    mode: u32,
    preserve: bool,
) -> io::Result<bool> {
    let (parent, name) = destination(root, path, true)?;
    let check_existing = || -> io::Result<bool> {
        match fs::statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => {
                if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
                    || stat.st_uid != rustix::process::geteuid().as_raw()
                    || stat.st_nlink != 1
                    || stat.st_mode & 0o7777 & !mode != 0 && path == templates::CONSOLE_ENV
                {
                    return Err(io::Error::other(
                        "expected a trusted single-link regular file",
                    ));
                }
                Ok(true)
            }
            Err(Errno::NOENT) => Ok(false),
            Err(error) => Err(error.into()),
        }
    };
    if check_existing()? && preserve {
        return Ok(false);
    }

    let temporary = crate::workspace::unique_name(".rustiron-wizard-")?;
    let fd = fs::openat(
        &parent,
        &temporary,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?;
    let result = (|| {
        let mut file = File::from(fd);
        file.write_all(body.as_bytes())?;
        fs::fchmod(&file, Mode::from_raw_mode(mode))?;
        file.sync_all()?;
        if preserve {
            match fs::renameat_with(&parent, &temporary, &parent, name, RenameFlags::NOREPLACE) {
                Ok(()) => {}
                Err(Errno::EXIST) => {
                    check_existing()?;
                    return Ok(false);
                }
                Err(error) => return Err(error.into()),
            }
        } else {
            fs::renameat(&parent, &temporary, &parent, name)?;
        }
        fs::fsync(&parent)?;
        Ok(true)
    })();
    if !matches!(result, Ok(true)) {
        match fs::unlinkat(&parent, &temporary, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => (),
            Err(error) => {
                return Err(io::Error::other(format!(
                    "remove wizard temporary file: {error}"
                )));
            }
        }
    }
    result
}

fn destination<'a>(root: &OwnedFd, path: &'a str, create: bool) -> io::Result<(OwnedFd, &'a str)> {
    let (parents, name) = path.rsplit_once('/').unwrap_or(("", path));
    let mut directory = root.try_clone()?;
    for component in Path::new(parents).components() {
        let Component::Normal(part) = component else {
            return Err(io::Error::other("invalid wizard destination"));
        };
        directory = match fs::openat(&directory, part, DIRECTORY, Mode::empty()) {
            Err(Errno::NOENT) if create => {
                match fs::mkdirat(&directory, part, Mode::from_raw_mode(0o755)) {
                    Ok(()) => fs::fsync(&directory)?,
                    Err(Errno::EXIST) => (),
                    Err(error) => return Err(error.into()),
                }
                fs::openat(&directory, part, DIRECTORY, Mode::empty())?
            }
            result => result?,
        };
        require_owned_directory(&directory)?;
    }
    Ok((directory, name))
}

fn require_owned_directory(directory: &OwnedFd) -> io::Result<()> {
    let stat = fs::fstat(directory)?;
    if stat.st_uid != rustix::process::geteuid().as_raw() || stat.st_mode & 0o022 != 0 {
        return Err(io::Error::other(
            "wizard destination directory must be owned by the caller and protected from other writers",
        ));
    }
    Ok(())
}

fn random_hex<const N: usize>() -> io::Result<String> {
    use std::fmt::Write as _;
    let mut bytes = [0; N];
    if getrandom(&mut bytes, GetRandomFlags::empty())? != N {
        return Err(io::Error::other("incomplete random read for wizard"));
    }
    let mut text = String::with_capacity(2 * N);
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    Ok(text)
}
