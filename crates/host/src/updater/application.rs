//! Complete the signed release transaction while its recovery marker is held.

use std::{io, path::Path};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{
    bundle::Verified,
    console,
    installed::{InstalledVersion, VERSION_RECORD, VERSION_SCHEMA},
    journal, output,
    plan::check_version,
};
use crate::{
    command::{HOST_TIMEOUT, query, regular_file},
    target::Target,
    update::{self, ReleaseEffects},
};

pub(super) const VERSION_BEFORE: &str = "release-version.before.json";
pub(super) const ATTACHMENT: &str = "release-update.json";
pub(super) const ATTACHMENT_SCHEMA: &str = "rustiron-release-update/1";

#[derive(Deserialize, Serialize)]
pub(super) struct ReleaseUpdate {
    pub(super) schema: String,
    pub(super) previous_version_sha256: Option<String>,
    pub(super) source_journal_schema_version: Option<u64>,
    pub(super) target_journal_schema_version: u64,
}

pub(super) struct Application<'a> {
    bundle: &'a Verified,
    allow_downgrade: bool,
    migrate_journal: bool,
    source_schema: Option<u64>,
    target_schema: u64,
    mark: Option<Vec<u8>>,
    previous_version: Option<Vec<u8>>,
    console_destination: Option<&'a Path>,
    scratch: &'a Path,
    console_swap: Option<console::Swap<'a>>,
    pub(super) console_result: Option<console::ResultRecord<'a>>,
}

impl<'a> Application<'a> {
    pub(super) fn new(
        bundle: &'a Verified,
        allow_downgrade: bool,
        migrate_journal: bool,
        console_destination: Option<&'a Path>,
        scratch: &'a Path,
    ) -> io::Result<Self> {
        let target_schema = bundle.metadata["journal_schema_version"]
            .as_u64()
            .ok_or_else(|| io::Error::other("missing signed journal schema version"))?;
        Ok(Self {
            bundle,
            allow_downgrade,
            migrate_journal,
            target_schema,
            source_schema: None,
            mark: None,
            previous_version: None,
            console_destination,
            scratch,
            console_swap: None,
            console_result: None,
        })
    }

    pub(super) fn migration_needed(&self) -> bool {
        self.source_schema
            .is_some_and(|before| before < self.target_schema)
    }
}

impl ReleaseEffects for Application<'_> {
    fn preflight(&mut self, target: &Target) -> io::Result<()> {
        check_version(
            &self.bundle.metadata,
            InstalledVersion::read(Path::new("/")).version(),
            self.allow_downgrade,
        )?;
        self.source_schema = journal::schema()?;
        if let Some(before) = self.source_schema {
            target.folder(Path::new("var/lib/rustiron/executor"))?;
            require_schema_transition(before, self.target_schema, self.migrate_journal)?;
        }
        self.mark = journal::admission_mark()?;
        if self.mark.is_some() {
            target.folder(Path::new("var/lib/rustiron/admission"))?;
        }
        self.previous_version = journal::optional_bytes(VERSION_RECORD, 256 * 1024)?;
        if let Some((destination, archive)) =
            self.console_destination.zip(self.bundle.console.as_deref())
        {
            self.console_swap = console::Swap::prepare(
                target,
                regular_file(archive)?.0,
                destination,
                self.scratch,
            )?;
        }
        Ok(())
    }

    fn preserve(&mut self, target: &Target, folder: &str) -> io::Result<()> {
        if let Some(previous) = &self.previous_version {
            target.write_new(&format!("{folder}/{VERSION_BEFORE}"), previous, 0o400)?;
        }
        let attachment = output::json(&ReleaseUpdate {
            schema: ATTACHMENT_SCHEMA.to_owned(),
            previous_version_sha256: self.previous_version.as_deref().map(update::hash_bytes),
            source_journal_schema_version: self.source_schema,
            target_journal_schema_version: self.target_schema,
        })?;
        target.write_new(&format!("{folder}/{ATTACHMENT}"), &attachment, 0o400)?;
        if let Some(before) = self.source_schema.filter(|_| self.migration_needed()) {
            if journal::schema()? != self.source_schema || journal::admission_mark()? != self.mark {
                return Err(io::Error::other(
                    "journal or admission state changed before the migration backup",
                ));
            }
            journal::keep(target, folder, before)?;
        }
        Ok(())
    }

    fn finish(&mut self, target: &Target, folder: &str, active: &[&str]) -> io::Result<()> {
        if self.migration_needed() {
            journal::migrate(self.target_schema, self.mark.as_deref())?;
        }
        update::restart_units(active)?;
        if let Some(console) = &self.console_swap {
            self.console_result = Some(console.apply(target, folder)?);
        }
        let metadata = &self.bundle.metadata;
        let installed_at = query(
            "/usr/bin/date",
            &["-u", "+%Y-%m-%dT%H:%M:%SZ"],
            HOST_TIMEOUT,
        )?;
        let version = version_record(metadata, &self.bundle.digest, folder, installed_at.trim());
        update::replace_bytes(target, VERSION_RECORD, &output::json(&version)?, 0o600)
    }
}

fn version_record(metadata: &Value, digest: &str, folder: &str, now: &str) -> Value {
    json!({
        "schema": VERSION_SCHEMA,
        "version": metadata["version"],
        "channel": metadata["channel"],
        "git_commit": metadata["git_commit"],
        "journal_schema_version": metadata["journal_schema_version"],
        "bundle_sha256": digest,
        "update_folder": format!("/{folder}"),
        "updated_at": now,
    })
}

fn require_schema_transition(before: u64, after: u64, accepted: bool) -> io::Result<()> {
    if after < before {
        return Err(io::Error::other(format!(
            "release requires journal schema {after}, but the host already uses schema {before}"
        )));
    }
    if after > before && !accepted {
        return Err(io::Error::other(format!(
            "release raises journal schema {before} -> {after}; re-run with --migrate-journal after reviewing Runbook 16"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_upgrade_requires_acknowledgement_and_cannot_run_backwards() {
        assert!(require_schema_transition(32, 46, false).is_err());
        assert!(require_schema_transition(32, 46, true).is_ok());
        assert!(require_schema_transition(46, 32, true).is_err());
        assert!(require_schema_transition(46, 46, false).is_ok());
    }
}
