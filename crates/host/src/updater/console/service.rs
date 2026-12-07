//! Console unit checks and unprivileged Bun preparation.

use std::{
    ffi::{OsStr, OsString},
    io,
    os::unix::fs::DirBuilderExt,
    path::Path,
    process::Stdio,
    time::Duration,
};

use rustix::process::{Gid, Uid};

use crate::{
    command::{HOST_TIMEOUT, fixed_command, query, read_bounded, regular_file, wait},
    install::host::run,
    target::Target,
    update,
};

pub(super) const UNIT: &str = "rustiron-console.service";
const UNIT_FILE: &str = "etc/systemd/system/rustiron-console.service";
const SYSTEMCTL: &str = "/usr/bin/systemctl";
const ACCOUNT: &str = "rustiron-coordinator";
const BUN: &str = "/usr/local/bin/bun";
const OLD_START: &str = "ExecStart=/usr/local/bin/bun run src/server.ts";
const NEW_START: &str = "ExecStart=/usr/local/bin/bun src/server.ts";

pub(super) struct Service {
    pub(super) uid: Uid,
    gid: Gid,
    was_active: bool,
    unit: Option<UnitChange>,
}

struct UnitChange {
    before: Vec<u8>,
    after: String,
    mode: u32,
}

impl Service {
    pub(super) fn read(target: &Target, console: &Path) -> io::Result<Self> {
        let show = query(
            SYSTEMCTL,
            &[
                "show",
                "-p",
                "LoadState",
                "-p",
                "ActiveState",
                "-p",
                "WorkingDirectory",
                "-p",
                "User",
                "-p",
                "Group",
                UNIT,
            ],
            HOST_TIMEOUT,
        )?;
        let value = |key: &str| {
            show.lines().find_map(|line| {
                let (name, value) = line.split_once('=')?;
                (name == key).then_some(value)
            })
        };
        if value("LoadState") != Some("loaded")
            || value("User") != Some(ACCOUNT)
            || !matches!(value("Group"), Some("" | ACCOUNT))
            || value("WorkingDirectory").map(Path::new) != Some(console)
        {
            return Err(io::Error::other(
                "Console unit must use the managed service account and selected working directory",
            ));
        }
        let was_active = match value("ActiveState") {
            Some("active") => true,
            Some("inactive" | "failed") => false,
            _ => return Err(io::Error::other("Console unit is transitioning")),
        };
        let passwd = query("/usr/bin/getent", &["passwd", ACCOUNT], HOST_TIMEOUT)?;
        let mut fields = passwd.trim_end().split(':');
        let uid = account_id(fields.nth(2))?;
        let gid = account_id(fields.next())?;
        Ok(Self {
            uid: Uid::from_raw(uid),
            gid: Gid::from_raw(gid),
            was_active,
            unit: unit_change(target)?,
        })
    }

    pub(super) fn write_unit_backup(&self, target: &Target, folder: &str) -> io::Result<()> {
        if let Some(unit) = &self.unit {
            target.write_new(
                &format!("{folder}/console-unit.before"),
                &unit.before,
                0o400,
            )?;
        }
        Ok(())
    }

    pub(super) fn stop(&self) -> io::Result<()> {
        run(SYSTEMCTL, &["stop", UNIT])
    }

    pub(super) fn fix_unit(&self, target: &Target) -> io::Result<()> {
        if let Some(unit) = &self.unit {
            replace_unit(target, unit.after.as_bytes(), unit.mode)?;
        }
        Ok(())
    }

    pub(super) fn restore_unit(&self, target: &Target) -> io::Result<()> {
        if let Some(unit) = &self.unit {
            replace_unit(target, &unit.before, unit.mode)?;
        }
        Ok(())
    }

    pub(super) fn restore_activation(&self) -> io::Result<()> {
        if self.was_active {
            update::restart_units(&[UNIT])?;
        }
        Ok(())
    }

    pub(super) fn build(
        &self,
        work: &Path,
        incoming: &Path,
        live: &Path,
        lock_changed: bool,
    ) -> io::Result<()> {
        let home = work.join("home");
        std::fs::DirBuilder::new().mode(0o700).create(&home)?;
        let home_fd = rustix::fs::open(
            &home,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?;
        rustix::fs::fchmod(&home_fd, rustix::fs::Mode::from_raw_mode(0o700))?;
        rustix::fs::fchown(&home_fd, Some(self.uid), Some(self.gid))?;
        let incoming_fd = rustix::fs::open(
            incoming,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?;
        rustix::fs::fchown(&incoming_fd, Some(self.uid), Some(self.gid))?;
        for name in ["node_modules", ".live"] {
            let path = live.join(name);
            match std::fs::symlink_metadata(&path) {
                Ok(meta) if meta.is_dir() => (),
                Ok(_) => {
                    return Err(io::Error::other(format!(
                        "Console {name} must be a real directory"
                    )));
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            }
            self.as_service(
                incoming,
                &home,
                "/usr/bin/cp",
                &[
                    OsStr::new("-a"),
                    OsStr::new("--reflink=auto"),
                    OsStr::new("--no-preserve=ownership"),
                    OsStr::new("--"),
                    path.as_os_str(),
                    incoming.as_os_str(),
                ],
            )?;
        }
        if lock_changed && incoming.join("bun.lock").is_file() {
            self.as_service(
                incoming,
                &home,
                BUN,
                &["install".as_ref(), "--frozen-lockfile".as_ref()],
            )?;
        }
        if incoming.join("scripts/build.ts").is_file() {
            self.as_service(incoming, &home, BUN, &["run".as_ref(), "build".as_ref()])?;
        }
        Ok(())
    }

    fn as_service(
        &self,
        cwd: &Path,
        home: &Path,
        program: &str,
        args: &[&OsStr],
    ) -> io::Result<()> {
        let ids = [
            OsString::from(format!("--reuid={}", self.uid.as_raw())),
            OsString::from(format!("--regid={}", self.gid.as_raw())),
        ];
        let mut child = fixed_command("/usr/bin/timeout")
            .args(["--kill-after=5s", "600s", "/usr/bin/setpriv"])
            .args(ids)
            .args([
                "--clear-groups",
                "--no-new-privs",
                "--inh-caps=-all",
                "--ambient-caps=-all",
                "--bounding-set=-all",
                "--",
                program,
            ])
            .args(args)
            .env("PATH", "/usr/local/bin:/usr/bin")
            .env("HOME", home)
            .current_dir(cwd)
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()?;
        let status = wait(&mut child, Duration::from_secs(615))?;
        if !status.success() {
            return Err(io::Error::other(format!(
                "Console {program} returned {status}"
            )));
        }
        Ok(())
    }
}

fn account_id(id: Option<&str>) -> io::Result<u32> {
    id.and_then(|value| value.parse().ok())
        .filter(|&value| value != 0)
        .ok_or_else(|| io::Error::other("invalid Console service account identity"))
}

fn unit_change(target: &Target) -> io::Result<Option<UnitChange>> {
    target.parent(UNIT_FILE)?;
    let (file, metadata) = match regular_file(Path::new("/").join(UNIT_FILE).as_path()) {
        Ok(pair) => pair,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if metadata.st_uid != 0 || metadata.st_mode & 0o022 != 0 {
        return Err(io::Error::other("untrusted Console unit file"));
    }
    let mode = metadata.st_mode & 0o777;
    let before = read_bounded(file, 128 * 1024)?;
    let text = std::str::from_utf8(&before).map_err(io::Error::other)?;
    if !text.lines().any(|line| line == OLD_START) {
        return Ok(None);
    }
    let after = text
        .split_inclusive('\n')
        .map(|line| match line {
            OLD_START => NEW_START,
            "ExecStart=/usr/local/bin/bun run src/server.ts\n" => {
                "ExecStart=/usr/local/bin/bun src/server.ts\n"
            }
            _ => line,
        })
        .collect();
    Ok(Some(UnitChange {
        before,
        after,
        mode,
    }))
}

fn replace_unit(target: &Target, bytes: &[u8], mode: u32) -> io::Result<()> {
    update::replace_bytes(target, UNIT_FILE, bytes, mode)?;
    run(
        "/usr/sbin/restorecon",
        &["/etc/systemd/system/rustiron-console.service"],
    )?;
    run(SYSTEMCTL, &["daemon-reload"])
}
