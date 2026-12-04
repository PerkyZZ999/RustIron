//! Verify the release and Console attachments to a retained product update.

use std::{
    fs::File,
    io::{self, Seek},
    path::{Path, PathBuf},
};

use rustiron_host::staged_payload::sha256;
use serde::{Deserialize, de::DeserializeOwned};

use super::{
    application::{ATTACHMENT, ATTACHMENT_SCHEMA, ReleaseUpdate, VERSION_BEFORE},
    archive::MAX_BYTES,
    console,
    installed::{VERSION_RECORD, VERSION_SCHEMA},
    journal,
};
use crate::{command::read_bounded, target::Target, update};

const RECORD_LIMIT: usize = 256 * 1024;

pub(super) struct Release {
    pub(super) current_version: Option<Vec<u8>>,
    pub(super) previous_version: Option<Vec<u8>>,
    pub(super) journal: Option<u64>,
}

#[derive(Deserialize)]
struct Version {
    schema: String,
    update_folder: Option<String>,
    journal_schema_version: u64,
}

impl Release {
    pub(super) fn read(
        target: &Target,
        folder: &str,
        legacy_schema: Option<u64>,
    ) -> io::Result<Self> {
        let current_version = optional_bytes(target, VERSION_RECORD)?;
        let current = current_version.as_deref().map(parse_version).transpose()?;
        let selected = format!("/{folder}");
        if current
            .as_ref()
            .is_some_and(|version| version.update_folder.as_deref() != Some(&selected))
        {
            return Err(io::Error::other(
                "the installed release record does not name this update",
            ));
        }
        let journal = journal::schema()?;
        let attachment = attachment::<ReleaseUpdate>(target, folder, ATTACHMENT)?;
        let previous_version = optional_bytes(target, &format!("{folder}/{VERSION_BEFORE}"))?;
        let prior_journal =
            optional_file(target, &format!("{folder}/{}", journal::BACKUP))?.is_some();
        match attachment {
            Some(attachment) => {
                let current = current.ok_or_else(|| {
                    io::Error::other(
                        "the installed version record is missing for this release update",
                    )
                })?;
                if attachment.schema != ATTACHMENT_SCHEMA
                    || current.journal_schema_version != attachment.target_journal_schema_version
                    || previous_version.as_deref().map(update::hash_bytes)
                        != attachment.previous_version_sha256
                {
                    return Err(io::Error::other(
                        "release records differ from the retained update",
                    ));
                }
                if legacy_schema.is_some() {
                    return Err(io::Error::other(
                        "--legacy-journal-schema is only for updates without recorded schemas",
                    ));
                }
                let source = attachment.source_journal_schema_version;
                let target_schema = attachment.target_journal_schema_version;
                check_journal(source, target_schema, journal, prior_journal)?;
                if let Some(previous) = previous_version.as_deref() {
                    let previous_schema = parse_version(previous)?.journal_schema_version;
                    if source.is_some_and(|schema| schema != previous_schema) {
                        return Err(io::Error::other(
                            "the previous release record differs from the recorded journal schema",
                        ));
                    }
                }
            }
            None => {
                if previous_version.is_some() {
                    return Err(io::Error::other(
                        "the retained release attachment is missing",
                    ));
                }
                check_legacy_journal(journal, legacy_schema, prior_journal)?;
            }
        }
        Ok(Self {
            current_version,
            previous_version,
            journal,
        })
    }
}

pub(super) struct Console {
    pub(super) archive: File,
    pub(super) deployed_inode: Option<u64>,
}

#[derive(Deserialize)]
struct ConsoleUpdate {
    console_dir: PathBuf,
    backup_archive: PathBuf,
    backup_sha256: String,
}

#[derive(Deserialize)]
struct ConsoleSwap {
    console_dir: PathBuf,
    staged_inode: u64,
}

impl Console {
    pub(super) fn read(
        target: &Target,
        folder: &str,
        destination: &Path,
    ) -> io::Result<Option<Self>> {
        let archive_name = format!("{folder}/{}", console::BACKUP);
        let archive = optional_file(target, &archive_name)?;
        let info = attachment::<ConsoleUpdate>(target, folder, console::UPDATE_RECORD)?;
        let swap = attachment::<ConsoleSwap>(target, folder, console::SWAP_RECORD)?;
        if archive.is_none() && info.is_none() && swap.is_none() {
            return Ok(None);
        }
        let (Some(mut archive), Some(info)) = (archive, info) else {
            return Err(io::Error::other(
                "retained Console backup or its digest record is missing",
            ));
        };
        if info.console_dir != destination
            || info.backup_archive != Path::new("/").join(archive_name)
        {
            return Err(io::Error::other(
                "Console backup names a different working directory or update folder",
            ));
        }
        if archive.metadata()?.len() > MAX_BYTES as u64
            || sha256(archive.try_clone()?)? != info.backup_sha256
        {
            return Err(io::Error::other(
                "retained Console archive differs from its digest record",
            ));
        }
        archive.rewind()?;
        if swap
            .as_ref()
            .is_some_and(|swap| swap.console_dir != destination)
        {
            return Err(io::Error::other(
                "retained Console swap names a different working directory",
            ));
        }
        Ok(Some(Self {
            archive,
            deployed_inode: swap.map(|swap| swap.staged_inode),
        }))
    }
}

fn check_journal(
    source: Option<u64>,
    target: u64,
    observed: Option<u64>,
    retained_journal: bool,
) -> io::Result<()> {
    if retained_journal || source.is_some_and(|schema| schema != target) {
        return Err(io::Error::other(
            "rollback crosses a journal migration; reconcile the journal and admission mark using Runbook 16",
        ));
    }
    if source != observed {
        return Err(io::Error::other(
            "the live journal differs from the retained release schema",
        ));
    }
    Ok(())
}

fn check_legacy_journal(
    observed: Option<u64>,
    attested: Option<u64>,
    retained_journal: bool,
) -> io::Result<()> {
    if retained_journal {
        return Err(io::Error::other(
            "retained update contains a pre-migration journal; reconcile the journal and admission mark using Runbook 16",
        ));
    }
    if observed != attested {
        return Err(io::Error::other(
            "legacy rollback requires --legacy-journal-schema with the confirmed prior payload schema matching the live journal",
        ));
    }
    Ok(())
}

fn parse_version(bytes: &[u8]) -> io::Result<Version> {
    let version: Version = serde_json::from_slice(bytes).map_err(io::Error::other)?;
    if version.schema != VERSION_SCHEMA || version.journal_schema_version == 0 {
        return Err(io::Error::other("invalid retained release version record"));
    }
    Ok(version)
}

fn attachment<T: DeserializeOwned>(
    target: &Target,
    folder: &str,
    name: &str,
) -> io::Result<Option<T>> {
    optional_bytes(target, &format!("{folder}/{name}"))?
        .map(|bytes| serde_json::from_slice(&bytes).map_err(io::Error::other))
        .transpose()
}

fn optional_bytes(target: &Target, name: &str) -> io::Result<Option<Vec<u8>>> {
    optional_file(target, name)?
        .map(|file| read_bounded(file, RECORD_LIMIT))
        .transpose()
}

fn optional_file(target: &Target, name: &str) -> io::Result<Option<File>> {
    match update::trusted_file(target, name) {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rollback_requires_the_same_journal_schema_at_both_ends() {
        assert!(check_journal(Some(46), 46, Some(46), false).is_ok());
        assert!(check_journal(None, 46, None, false).is_ok());
        assert!(check_journal(Some(32), 46, Some(46), false).is_err());
        assert!(check_journal(Some(46), 46, Some(46), true).is_err());
        assert!(check_journal(Some(46), 46, None, false).is_err());
        assert!(check_journal(None, 46, Some(46), false).is_err());
        assert!(check_journal(Some(46), 46, Some(47), false).is_err());
    }

    #[test]
    fn legacy_rollback_requires_confirmed_schema_for_an_existing_journal() {
        assert!(check_legacy_journal(None, None, false).is_ok());
        assert!(check_legacy_journal(Some(46), Some(46), false).is_ok());
        assert!(check_legacy_journal(Some(46), None, false).is_err());
        assert!(check_legacy_journal(Some(46), Some(45), false).is_err());
        assert!(check_legacy_journal(Some(46), Some(46), true).is_err());
    }
}
