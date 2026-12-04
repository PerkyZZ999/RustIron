//! Build the private offline root consumed by the product installer.

use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions, Permissions},
    io,
    os::{
        fd::OwnedFd,
        unix::fs::{OpenOptionsExt, PermissionsExt},
    },
    path::{Component, Path, PathBuf},
};

use clap::Args;
use rustiron_host::staged_payload::StagedPayload;
use rustix::fs::{self as sys, Mode, OFlags};

use crate::{
    inventory::{STATE_DIRECTORIES, job_files, management_inventory},
    jobs,
};

const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

#[derive(Args)]
pub(crate) struct AssembleRoot {
    management_root: PathBuf,
    host_job_root: PathBuf,
    job_profile: PathBuf,
    output_parent: PathBuf,
}

impl AssembleRoot {
    pub(crate) fn absolute_parent(&self) -> io::Result<PathBuf> {
        std::path::absolute(&self.output_parent)
    }

    pub(crate) fn assemble(&self, parent: &Path) -> io::Result<PathBuf> {
        build(
            &self.management_root,
            &self.host_job_root,
            &self.job_profile,
            parent,
        )
    }
}

pub(crate) fn build(
    management_root: &Path,
    host_job_root: &Path,
    job_profile: &Path,
    parent: &Path,
) -> io::Result<PathBuf> {
    let directory = trusted_output_parent(parent, 0)?;
    let management = StagedPayload::open(management_root)?;
    let management_inventory = management_inventory(&management)?;
    let jobs = jobs::verify(host_job_root, job_profile)?;

    let name = crate::workspace::unique_name("rustiron-install-root.")?;
    sys::mkdirat(&directory, name.as_str(), Mode::RWXU)?;
    let output = parent.join(name);
    let result = write_root(&output, &management, &management_inventory, &jobs);
    if let Err(error) = result {
        fs::remove_dir_all(&output).map_err(|cleanup| {
            io::Error::other(format!(
                "{error}; cleanup of {} failed: {cleanup}",
                output.display()
            ))
        })?;
        return Err(error);
    }
    Ok(output)
}

fn trusted_output_parent(path: &Path, owner: u32) -> io::Result<OwnedFd> {
    let mut components = path.components();
    if components.next() != Some(Component::RootDir) {
        return Err(io::Error::other("output parent must be absolute"));
    }
    let mut directory = sys::open("/", DIRECTORY, Mode::empty())?;
    verify_ancestry(&directory, owner)?;
    for component in components {
        let Component::Normal(name) = component else {
            return Err(io::Error::other("invalid output parent component"));
        };
        directory = sys::openat(&directory, name, DIRECTORY, Mode::empty())?;
        verify_ancestry(&directory, owner)?;
    }
    if sys::fstat(&directory)?.st_mode & 0o7777 != 0o700 {
        return Err(io::Error::other("output parent must have mode 0700"));
    }
    Ok(directory)
}

fn verify_ancestry(directory: &OwnedFd, owner: u32) -> io::Result<()> {
    let stat = sys::fstat(directory)?;
    if stat.st_uid != owner || stat.st_mode & 0o022 != 0 {
        return Err(io::Error::other("untrusted output parent ancestry"));
    }
    Ok(())
}

fn write_root(
    output: &Path,
    management: &StagedPayload,
    management_inventory: &BTreeMap<&str, u32>,
    jobs: &StagedPayload,
) -> io::Result<()> {
    for (path, mode) in STATE_DIRECTORIES {
        let directory = output.join(path);
        fs::create_dir_all(&directory)?;
        fs::set_permissions(directory, Permissions::from_mode(*mode))?;
    }
    copy_payload(output, management, management_inventory)?;
    copy_payload(output, jobs, &job_files())
}

fn copy_payload(
    root: &Path,
    payload: &StagedPayload,
    inventory: &BTreeMap<&str, u32>,
) -> io::Result<()> {
    for name in inventory.keys() {
        let destination = root.join(name);
        let parent = destination
            .parent()
            .ok_or_else(|| io::Error::other("missing payload parent"))?;
        fs::create_dir_all(parent)?;
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&destination)?;
        payload.copy_file(name, &mut file)?;
    }
    Ok(())
}
