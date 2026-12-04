//! Verification of staged job tools and the installed files they were copied from.

use std::{
    collections::BTreeMap,
    fs::{DirBuilder, File, OpenOptions, create_dir_all, remove_dir_all, write},
    io::{self, Seek, Write},
    os::unix::fs::{DirBuilderExt as _, OpenOptionsExt},
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};

use clap::Args;
use rustiron_host::staged_payload::StagedPayload;
use rustix::fs::{self, FileType, Mode, OFlags};
use serde::Deserialize;

use crate::{
    command::{query, read_bounded, regular_file},
    inventory::job_files,
};

const TOOLS: [&str; 3] = ["restic", "mariadb", "mariadb-dump"];
const RPM_TIMEOUT: Duration = Duration::from_secs(5);
const RPM_FORMAT: &str = r"%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\t%{FILEDIGESTALGO}\n[%{FILENAMES}\t%{FILEDIGESTS}\n]";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    package: String,
    evr_arch: String,
    sha256: String,
}

fn profile(contents: &str) -> io::Result<BTreeMap<String, Pin>> {
    let pins: BTreeMap<String, Pin> =
        toml::from_str(contents).map_err(|_| io::Error::other("invalid host job profile TOML"))?;
    if pins.len() != TOOLS.len() || TOOLS.iter().any(|name| !pins.contains_key(*name)) {
        return Err(io::Error::other(
            "profile must name exactly the three fixed job tools",
        ));
    }
    for (name, pin) in &pins {
        if pin.package.is_empty()
            || pin.evr_arch.is_empty()
            || pin.sha256.len() != 64
            || !pin
                .sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(io::Error::other(format!(
                "invalid profile entry for {name}"
            )));
        }
    }
    Ok(pins)
}

fn load_profile(path: &Path) -> io::Result<BTreeMap<String, Pin>> {
    let (file, _) = regular_file(path)?;
    let bytes = read_bounded(file, 64 * 1024)?;
    profile(std::str::from_utf8(&bytes).map_err(io::Error::other)?)
}

fn verify_rpm(name: &str, location: &str, pin: &Pin, report: &str) -> io::Result<()> {
    let (header, files) = report.split_once('\n').unwrap_or((report, ""));
    if !header
        .split('\t')
        .eq([pin.package.as_str(), pin.evr_arch.as_str(), "8"])
    {
        return Err(io::Error::other(format!(
            "RPM identity or SHA-256 algorithm mismatch for {name}"
        )));
    }
    let mut matching = files.lines().filter_map(|line| {
        let (file, digest) = line.split_once('\t')?;
        (file == location).then_some(digest)
    });
    if matching.next() != Some(pin.sha256.as_str()) || matching.next().is_some() {
        return Err(io::Error::other(format!(
            "RPM file digest mismatch for {name}"
        )));
    }
    Ok(())
}

fn installed_tool(name: &str, pin: &Pin) -> io::Result<File> {
    let location = format!("/usr/bin/{name}");
    let report = query(
        "/usr/bin/rpm",
        &["-qf", "--qf", RPM_FORMAT, "--", &location],
        RPM_TIMEOUT,
    )?;
    verify_rpm(name, &location, pin, &report)?;
    let fd = fs::open(
        location.as_str(),
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let stat = fs::fstat(&fd)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || (
            stat.st_uid,
            stat.st_gid,
            stat.st_nlink,
            stat.st_mode & 0o7777,
        ) != (0, 0, 1, 0o755)
    {
        return Err(io::Error::other(format!(
            "unexpected ownership, links, or mode for {name}"
        )));
    }
    Ok(File::from(fd))
}

fn require_digest(file: File, name: &str, pin: &Pin) -> io::Result<()> {
    if rustiron_host::staged_payload::sha256(file)? != pin.sha256 {
        return Err(io::Error::other(format!(
            "installed bytes differ from the approved pin for {name}"
        )));
    }
    Ok(())
}

pub(crate) fn verify(root: &Path, profile_path: &Path) -> io::Result<StagedPayload> {
    let staged = StagedPayload::open(root)?;
    staged.verify_inventory(&job_files())?;
    let pins = load_profile(profile_path)?;
    for (name, pin) in pins {
        if staged.digest(&format!("usr/libexec/rustiron/jobs/{name}")) != Some(pin.sha256.as_str())
        {
            return Err(io::Error::other(format!(
                "staged bytes differ from the approved pin for {name}"
            )));
        }
        require_digest(installed_tool(&name, &pin)?, &name, &pin)?;
    }
    Ok(staged)
}

/// Stage the fixed RPM-owned tools without executing them.
pub(crate) fn stage(root: &Path, profile_path: &Path) -> io::Result<()> {
    let directory = root.join("usr/libexec/rustiron/jobs");
    create_dir_all(&directory)?;
    let pins = load_profile(profile_path)?;
    let mut manifest = Vec::new();
    for (name, pin) in pins {
        let mut staged = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(directory.join(&name))?;
        io::copy(&mut installed_tool(&name, &pin)?, &mut staged)?;
        staged.rewind()?;
        require_digest(staged.try_clone()?, &name, &pin)?;
        fs::fchmod(&staged, Mode::from_raw_mode(0o755))?;
        writeln!(manifest, "{}  usr/libexec/rustiron/jobs/{name}", pin.sha256)?;
    }
    write(root.join("SHA256SUMS"), manifest)
}

#[derive(Args)]
pub(crate) struct StageJobTools {
    /// The reviewed job-tool pin file, for example packaging/profiles/alma10-epel-el10_3-job-tools.toml.
    profile: PathBuf,
    /// Existing private folder that receives a new `rustiron-host-jobs.*` host job root.
    output_parent: PathBuf,
}

impl StageJobTools {
    pub(crate) fn run(self) -> ExitCode {
        let uid = rustix::process::getuid();
        if uid.is_root() || rustix::process::geteuid() != uid {
            crate::usage_error("stage job tools as an unprivileged user");
        }
        match self.stage() {
            Ok(root) => {
                println!("host_job_root={}", root.display());
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("Job staging failed: {error}");
                ExitCode::FAILURE
            }
        }
    }

    /// Stage into a new folder, check it, and remove it on any failure.
    fn stage(&self) -> io::Result<PathBuf> {
        let parent = self.output_parent.canonicalize()?;
        let root = parent.join(crate::workspace::unique_name("rustiron-host-jobs.")?);
        DirBuilder::new().mode(0o700).create(&root)?;
        let result = stage(&root, &self.profile).and_then(|()| verify(&root, &self.profile));
        match result {
            Ok(_) => Ok(root),
            Err(error) => {
                remove_dir_all(&root)?;
                Err(error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_the_fixed_tool_inventory() {
        let error = profile(
            "[restic]\npackage = 'restic'\nevr_arch = '0:1-1.x86_64'\nsha256 = 'invalid'\n",
        )
        .err()
        .unwrap();
        assert_eq!(
            error.to_string(),
            "profile must name exactly the three fixed job tools"
        );
    }

    #[test]
    fn refuses_a_duplicate_rpm_digest_record() {
        let pin = Pin {
            package: "restic".into(),
            evr_arch: "0:1-1.x86_64".into(),
            sha256: "a".repeat(64),
        };
        let location = "/usr/bin/restic";
        let entry = format!("{location}\t{}\n", pin.sha256);
        let report = format!("restic\t0:1-1.x86_64\t8\n{entry}");
        verify_rpm("restic", location, &pin, &report).unwrap();
        let error = verify_rpm("restic", location, &pin, &format!("{report}{entry}")).unwrap_err();
        assert_eq!(error.to_string(), "RPM file digest mismatch for restic");
    }
}
