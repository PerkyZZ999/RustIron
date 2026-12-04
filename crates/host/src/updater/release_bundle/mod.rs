//! Maintainer commands for the signed release bundle and channel index.

mod index;
mod pack;

use std::{
    fs::{self, File},
    io::{self, Seek, Write},
    path::{Path, PathBuf},
    process::{ExitCode, Stdio},
    time::Duration,
};

use clap::{Args, Subcommand};
use rustix::fs::{self as sys, FlockOperation, MemfdFlags, Mode, OFlags, memfd_create};
use serde_json::json;

use super::{bundle, index::signature_path, output};
use crate::{
    command::{fixed_command, read_bounded, regular_file, wait},
    release::{DetachedTrust, NAMESPACE, SIGNATURE_LIMIT},
    workspace,
};

#[derive(Args)]
pub(crate) struct ReleaseBundle {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Pack a private staged management root and optional Console and SBOM.
    Pack(pack::Pack),
    /// Sign a release artifact or index with an off-host OpenSSH key.
    Sign(Sign),
    /// Verify the bundle and both release signatures offline.
    Verify(Verify),
    /// Update the local channel index for a packed bundle.
    Index(index::UpdateIndex),
}

#[derive(Args)]
struct Sign {
    file: PathBuf,
    #[arg(long)]
    key: PathBuf,
    #[arg(long)]
    sig_out: Option<PathBuf>,
}

#[derive(Args)]
struct Verify {
    bundle: PathBuf,
    #[arg(long)]
    sig: Option<PathBuf>,
    #[arg(long)]
    expected_sha256: Option<String>,
    #[command(flatten)]
    trust: DetachedTrust,
}

impl ReleaseBundle {
    pub(crate) fn run(self) -> ExitCode {
        let result = match self.command {
            Command::Pack(args) => args.run().and_then(print_json),
            Command::Sign(args) => args.run(),
            Command::Verify(args) => args.run().and_then(print_json),
            Command::Index(args) => args.run().and_then(print_json),
        };
        match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("REFUSED {error}");
                ExitCode::FAILURE
            }
        }
    }
}

impl Sign {
    fn run(&self) -> io::Result<()> {
        let (file, _) = regular_file(&self.file)?;
        regular_file(&self.key)?;
        let mut signature = File::from(memfd_create(
            "rustiron-release-signature",
            MemfdFlags::CLOEXEC,
        )?);
        let mut child = fixed_command("/usr/bin/ssh-keygen")
            .args(["-q", "-Y", "sign", "-n", NAMESPACE, "-f"])
            .arg(&self.key)
            .stdin(file)
            .stdout(signature.try_clone()?)
            .stderr(Stdio::inherit())
            .spawn()?;
        let status = wait(&mut child, Duration::from_secs(30))?;
        if !status.success() {
            return Err(io::Error::other(format!(
                "ssh-keygen sign returned {status}"
            )));
        }
        signature.rewind()?;
        let bytes = read_bounded(signature, SIGNATURE_LIMIT)?;
        if !bytes.starts_with(b"-----BEGIN SSH SIGNATURE-----") {
            return Err(io::Error::other(
                "ssh-keygen did not emit an armored SSHSIG",
            ));
        }
        let default = signature_path(&self.file);
        let destination = self.sig_out.as_deref().unwrap_or(&default);
        // The signature output must not overwrite its payload or signing key.
        if let Ok(existing) = destination.canonicalize()
            && (existing == self.file.canonicalize()? || existing == self.key.canonicalize()?)
        {
            return Err(io::Error::other(
                "signature destination matches an input file",
            ));
        }
        output::write_result(destination, &bytes)?;
        writeln!(
            io::stdout().lock(),
            "SIGNED {} -> {} (namespace={NAMESPACE})",
            self.file.display(),
            destination.display()
        )
    }
}

impl Verify {
    fn run(&self) -> io::Result<serde_json::Value> {
        workspace::run(Path::new("/tmp"), |workspace| {
            let verified = bundle::Verified::read(
                workspace,
                bundle::Input::Local {
                    path: &self.bundle,
                    signature: self.sig.as_deref(),
                    expected: self.expected_sha256.as_deref(),
                },
                &self.trust,
            )?;
            Ok(json!({
                "verified": true,
                "bundle_sha256": verified.digest,
                "metadata": verified.metadata,
                "namespace": NAMESPACE,
                "signer_id": self.trust.signer_id(),
            }))
        })
    }
}

fn print_json(value: serde_json::Value) -> io::Result<()> {
    io::stdout().lock().write_all(&output::json(&value)?)
}

fn lock_directory(path: &Path) -> io::Result<std::os::fd::OwnedFd> {
    fs::create_dir_all(path)?;
    let fd = sys::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    sys::flock(&fd, FlockOperation::LockExclusive)?;
    Ok(fd)
}
