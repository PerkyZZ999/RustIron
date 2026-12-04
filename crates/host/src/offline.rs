//! Verify offline inputs shared by installation and updates.

use std::{collections::BTreeMap, io, path::Path};

use rustiron_host::staged_payload::{ExpectedFile, InstallRoot, StagedPayload};

use crate::{
    inventory::{self, STATE_DIRECTORIES},
    jobs,
    release::{ReleaseOptions, ReleaseTrust},
};

pub(crate) type Payload = BTreeMap<&'static str, ExpectedFile>;

pub(crate) struct OfflineRoot<'a> {
    pub(crate) root: InstallRoot,
    pub(crate) files: Payload,
    pub(crate) directories: BTreeMap<String, u32>,
    pub(crate) release: ReleaseTrust<'a>,
}

impl<'a> OfflineRoot<'a> {
    pub(crate) fn verify(
        install_root: &Path,
        management_root: &Path,
        host_job_root: &Path,
        job_profile: &Path,
        release: &'a ReleaseOptions,
    ) -> io::Result<Self> {
        let staged = StagedPayload::open(management_root);
        let release = release.verify(&staged)?;
        let management = staged?;
        let management_modes = inventory::management_inventory(&management)?;
        let jobs = jobs::verify(host_job_root, job_profile)?;
        let mut files = Payload::new();
        collect_files(&mut files, &management, management_modes)?;
        collect_files(&mut files, &jobs, inventory::job_files())?;
        let directories = directory_modes(&files);
        let root = InstallRoot::open(install_root, &files, &directories)?;
        Ok(Self {
            root,
            files,
            directories,
            release,
        })
    }
}

fn collect_files(
    files: &mut Payload,
    stage: &StagedPayload,
    modes: BTreeMap<&'static str, u32>,
) -> io::Result<()> {
    for (name, mode) in modes {
        let digest = stage
            .digest(name)
            .ok_or_else(|| io::Error::other(format!("missing staged digest for {name}")))?;
        if files
            .insert(
                name,
                ExpectedFile {
                    mode,
                    sha256: digest.to_owned(),
                },
            )
            .is_some()
        {
            return Err(io::Error::other(format!("duplicate staging file {name}")));
        }
    }
    Ok(())
}

fn directory_modes(files: &Payload) -> BTreeMap<String, u32> {
    let mut dirs = BTreeMap::new();
    for name in files
        .keys()
        .copied()
        .chain(STATE_DIRECTORIES.iter().map(|(name, _)| *name))
    {
        for parent in Path::new(name)
            .ancestors()
            .skip(1)
            .filter(|path| !path.as_os_str().is_empty())
        {
            dirs.insert(parent.to_string_lossy().into_owned(), 0o755);
        }
    }
    dirs.extend(
        STATE_DIRECTORIES
            .iter()
            .map(|(name, mode)| (name.to_string(), *mode)),
    );
    dirs
}
