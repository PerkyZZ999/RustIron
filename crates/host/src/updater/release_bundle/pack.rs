//! Assemble a deterministic release archive from verified staged files.

use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Seek, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use clap::Args;
use flate2::{Compression, GzBuilder, write::GzEncoder};
use rustiron_host::staged_payload::{StagedPayload, sha256};
use serde_json::{Value, json};

use super::{
    super::{
        archive::{MAX_BYTES, MAX_ENTRIES, MAX_MEMBER, member_name},
        bundle::{check_host_tool, digest_bytes, validate_metadata},
        console::snapshot,
        index::Channel,
        output,
    },
    lock_directory,
};
use crate::{
    command::{HOST_TIMEOUT, query, regular_file},
    release::SIGNATURE_LIMIT,
    workspace,
};

#[derive(Args)]
pub(super) struct Pack {
    #[arg(long)]
    version: String,
    #[arg(long)]
    git_commit: String,
    #[arg(long)]
    management_root: PathBuf,
    #[arg(long)]
    out_dir: PathBuf,
    #[arg(long, value_enum, default_value = "stable")]
    channel: Channel,
    #[arg(long, default_value_t = 46)]
    journal_schema_version: u64,
    #[arg(long)]
    console_dir: Option<PathBuf>,
    #[arg(long)]
    sbom: Option<PathBuf>,
    #[arg(long)]
    release_notes_url: Option<String>,
    /// Use a fixed UTC timestamp to reproduce an earlier archive.
    #[arg(long)]
    built_at: Option<String>,
}

impl Pack {
    pub(super) fn run(&self) -> io::Result<Value> {
        let stage = StagedPayload::open(&self.management_root)?;
        let (signature, signature_mode) = stage.signature_with_mode(SIGNATURE_LIMIT)?;
        let mut metadata = self.metadata(&stage)?;
        let version = validate_metadata(&metadata)?;
        check_host_tool(&stage, &version)?;

        workspace::run(Path::new("/tmp"), |work| {
            let mut console = self
                .console_dir
                .as_ref()
                .map(|source| {
                    let mut output = scratch(&work.join("console.tar.gz"))?;
                    snapshot::write_release(&mut output, source)?;
                    metadata["console_archive_sha256"] = json!(digest(&mut output)?);
                    Ok::<_, io::Error>(output)
                })
                .transpose()?;
            let mut sbom = self
                .sbom
                .as_ref()
                .map(|source| {
                    let mut output = scratch(&work.join("sbom.cdx.json"))?;
                    let (source, _) = regular_file(source)?;
                    if io::copy(&mut source.take(MAX_MEMBER + 1), &mut output)? > MAX_MEMBER {
                        return Err(io::Error::other("SBOM exceeds release member limit"));
                    }
                    metadata["sbom_sha256"] = json!(digest(&mut output)?);
                    Ok(output)
                })
                .transpose()?;
            let name = format!("rustiron-{}-almalinux10-x86_64.tar.gz", self.version);
            let path = self.out_dir.join(&name);
            let sha_path = self.out_dir.join(format!("{name}.sha256"));
            let _lock = lock_directory(&self.out_dir)?;
            let bundle_sha256 = output::write_file(&path, |output_file| {
                let mut archive = Archive::new(output_file);
                let meta = output::json(&metadata)?;
                archive.add("release.json", 0o644, meta.len() as u64, meta.as_slice())?;
                archive.management(
                    &stage,
                    &signature,
                    signature_mode,
                    &mut scratch(&work.join("member"))?,
                )?;
                if let Some(file) = &mut console {
                    archive.file("console.tar.gz", 0o644, file)?;
                }
                if let Some(file) = &mut sbom {
                    archive.file("sbom.cdx.json", 0o644, file)?;
                }
                archive.finish()?;
                if output_file.metadata()?.len() > MAX_BYTES as u64 {
                    return Err(io::Error::other("bundle exceeds compressed byte limit"));
                }
                digest(output_file)
            })?;
            // Publish .sha256 only after the bundle itself has atomically committed.
            output::write_result(&sha_path, format!("{bundle_sha256}  {name}\n").as_bytes())?;
            Ok(json!({
                "bundle_path": path, "sha256_path": sha_path,
                "bundle_sha256": bundle_sha256, "metadata": metadata,
            }))
        })
    }

    fn metadata(&self, stage: &StagedPayload) -> io::Result<Value> {
        let timestamp = match &self.built_at {
            Some(value) => {
                let normalized = query(
                    "/usr/bin/date",
                    &["-u", "-d", value, "+%Y-%m-%dT%H:%M:%SZ"],
                    HOST_TIMEOUT,
                )?;
                if normalized.trim_end() != value {
                    return Err(io::Error::other("--built-at must be a UTC timestamp"));
                }
                value.clone()
            }
            None => query(
                "/usr/bin/date",
                &["-u", "+%Y-%m-%dT%H:%M:%SZ"],
                HOST_TIMEOUT,
            )?
            .trim_end()
            .to_owned(),
        };
        let mut metadata = json!({
            "schema": "rustiron-release-bundle/1",
            "version": self.version,
            "git_commit": self.git_commit,
            "channel": self.channel.name(),
            "journal_schema_version": self.journal_schema_version,
            "built_at": timestamp,
            "arch": "x86_64",
            "os": "almalinux-10",
            "management_sha256sums_sha256": digest_bytes(stage.manifest()),
            "includes_console": self.console_dir.is_some(),
        });
        if let Some(url) = &self.release_notes_url {
            if !url.starts_with("https://") {
                return Err(io::Error::other("--release-notes-url must use https://"));
            }
            metadata["release_notes_url"] = json!(url);
        }
        Ok(metadata)
    }
}

struct Archive<'a> {
    tar: tar::Builder<GzEncoder<io::BufWriter<&'a mut File>>>,
    members: usize,
    bytes: u64,
}

impl<'a> Archive<'a> {
    fn new(file: &'a mut File) -> Self {
        Self {
            tar: tar::Builder::new(GzBuilder::new().mtime(0).write(
                io::BufWriter::with_capacity(64 * 1024, file),
                Compression::default(),
            )),
            members: 0,
            bytes: 0,
        }
    }

    fn management(
        &mut self,
        stage: &StagedPayload,
        signature: &[u8],
        signature_mode: u32,
        member: &mut File,
    ) -> io::Result<()> {
        let manifest = stage.manifest();
        self.add(
            "management/SHA256SUMS",
            stage.manifest_mode(),
            manifest.len() as u64,
            manifest,
        )?;
        self.add(
            "management/SHA256SUMS.sig",
            signature_mode,
            signature.len() as u64,
            signature,
        )?;
        for (name, mode) in stage.files() {
            member.set_len(0)?;
            member.rewind()?;
            stage.copy_file(name, member)?;
            self.file(&format!("management/{name}"), mode, member)?;
        }
        Ok(())
    }

    fn file(&mut self, name: &str, mode: u32, file: &mut File) -> io::Result<()> {
        file.rewind()?;
        self.add(name, mode, file.metadata()?.len(), file)
    }

    fn add(&mut self, name: &str, mode: u32, size: u64, source: impl Read) -> io::Result<()> {
        member_name(name.as_bytes(), false)?;
        if self.members == MAX_ENTRIES || size > MAX_MEMBER || self.bytes + size > MAX_BYTES as u64
        {
            return Err(io::Error::other(
                "bundle exceeds archive member or size limit",
            ));
        }
        let mut header = tar::Header::new_gnu();
        header.set_mode(mode & 0o755);
        header.set_size(size);
        header.set_uid(0);
        header.set_gid(0);
        header.set_username("root")?;
        header.set_groupname("root")?;
        header.set_mtime(0);
        let mut source = source.take(size);
        self.tar.append_data(&mut header, name, &mut source)?;
        if source.limit() != 0 {
            return Err(io::Error::other(format!(
                "archive source changed for {name}"
            )));
        }
        self.members += 1;
        self.bytes += size;
        Ok(())
    }

    fn finish(self) -> io::Result<()> {
        self.tar.into_inner()?.finish()?.flush()
    }
}

fn scratch(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

fn digest(file: &mut File) -> io::Result<String> {
    file.rewind()?;
    let digest = sha256(file.try_clone()?)?;
    file.rewind()?;
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use clap::{Args as _, Command};

    use super::Pack;

    /// W836: the bundle's default journal schema is the journal's own `SCHEMA_VERSION`.
    #[test]
    fn the_default_journal_schema_matches_the_journal_crate() {
        let command = Pack::augment_args(Command::new("pack"));
        let default = command
            .get_arguments()
            .find(|argument| argument.get_id() == "journal_schema_version")
            .unwrap()
            .get_default_values()[0]
            .to_str()
            .unwrap()
            .to_owned();
        let storage = include_str!("../../../../journal/src/storage.rs");
        let line = storage
            .lines()
            .find(|line| line.starts_with("const SCHEMA_VERSION: i64 = "))
            .unwrap();
        assert_eq!(
            line.trim_start_matches("const SCHEMA_VERSION: i64 = ")
                .trim_end_matches(';'),
            default
        );
    }
}
