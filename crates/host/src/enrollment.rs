//! Write one reviewable enrollment file from explicit operator input.

mod files;
mod network;
mod sections;

use std::{io, path::PathBuf, process::ExitCode};

use clap::{Args, Subcommand};
use serde_json::{Value, json};

use self::{
    network::{Acme, Caddy, Dns, Firewall, Ols},
    sections::{BlastRadius, Migration, ProductBackup, Provisioning},
};
use crate::update::{hash_bytes, is_digest};

#[derive(Args)]
pub(crate) struct Enrollment {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Write a canonical policy.json.
    Policy(Box<Policy>),
    /// Write the enrolled issuer's one-line signer list from its public key.
    AllowedSigners {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        issuer: String,
        #[arg(long)]
        public_key: PathBuf,
    },
    /// Remeasure the verifier into a copy of the policy.
    Verifier {
        #[command(flatten)]
        copy: CopyPolicy,
        #[arg(long, default_value = "/usr/bin/ssh-keygen")]
        verifier: PathBuf,
    },
    /// Set the firewall section in a copy of the policy.
    Firewall {
        #[command(flatten)]
        copy: CopyPolicy,
        #[command(flatten)]
        firewall: Firewall,
    },
    /// Set the DNS section in a copy of the policy.
    Dns {
        #[command(flatten)]
        copy: CopyPolicy,
        #[command(flatten)]
        dns: Dns,
    },
    /// Set the blast-radius section in a copy of the policy.
    BlastRadius {
        #[command(flatten)]
        copy: CopyPolicy,
        #[command(flatten)]
        limits: BlastRadius,
    },
    /// Set the ACME section in a copy of the policy.
    Acme {
        #[command(flatten)]
        copy: CopyPolicy,
        #[command(flatten)]
        acme: Acme,
    },
    /// Set the Caddy section in a copy of the policy.
    Caddy {
        #[command(flatten)]
        copy: CopyPolicy,
        #[command(flatten)]
        caddy: Caddy,
    },
}

#[derive(Args)]
struct CopyPolicy {
    #[arg(long)]
    policy: PathBuf,
    #[arg(long)]
    out: PathBuf,
}

#[derive(Args)]
struct Policy {
    #[arg(long)]
    out: PathBuf,
    #[arg(long)]
    host_id: String,
    #[arg(long)]
    host_epoch: String,
    #[arg(long)]
    profile_digest: String,
    #[arg(long)]
    requester: String,
    #[arg(long, allow_negative_numbers = true)]
    requester_uid: i64,
    #[arg(long)]
    issuer: String,
    #[arg(long)]
    signer_policy_epoch: String,
    #[arg(long)]
    verifier_sha256: String,
    #[command(flatten)]
    provisioning: Provisioning,
    #[command(flatten)]
    ols: Ols,
    #[command(flatten)]
    caddy: Caddy,
    #[command(flatten)]
    acme: Acme,
    #[command(flatten)]
    migration: Migration,
    #[command(flatten)]
    dns: Dns,
    #[command(flatten)]
    firewall: Firewall,
    #[command(flatten)]
    blast_radius: BlastRadius,
    #[command(flatten)]
    product_backup: ProductBackup,
}

impl Enrollment {
    pub(crate) fn run(&self) -> ExitCode {
        if let Some(missing) = self.command.missing_required() {
            crate::usage_error(&format!("required enrollment argument {missing}"));
        }
        match self.command.write() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("REFUSED {error}");
                ExitCode::FAILURE
            }
        }
    }
}

impl Command {
    fn missing_required(&self) -> Option<&'static str> {
        match self {
            Self::Firewall { firewall, .. } => firewall.missing_required(),
            Self::Dns { dns, .. } => dns.missing_required(),
            Self::BlastRadius { limits, .. } => limits.missing_required(),
            Self::Acme { acme, .. } => acme.missing_required(),
            Self::Caddy { caddy, .. } => caddy.missing_required(),
            _ => None,
        }
    }

    fn write(&self) -> io::Result<()> {
        let (out, content) = match self {
            Self::Policy(args) => (&args.out, args.render()?),
            Self::AllowedSigners {
                out,
                issuer,
                public_key,
            } => (out, files::allowed_signers(issuer, public_key)?),
            Self::Verifier { copy, verifier } => (
                &copy.out,
                files::remeasured_verifier(&copy.policy, verifier)?,
            ),
            Self::Firewall { copy, firewall } => {
                (&copy.out, copy.amend("firewall", firewall.render()?)?)
            }
            Self::Dns { copy, dns } => (&copy.out, copy.amend("dns", dns.render()?)?),
            Self::BlastRadius { copy, limits } => {
                (&copy.out, copy.amend("blast_radius", limits.render()?)?)
            }
            Self::Acme { copy, acme } => (&copy.out, copy.amend("acme", acme.render()?)?),
            Self::Caddy { copy, caddy } => {
                let original = files::installed_policy(&copy.policy)?;
                let section = caddy.render(original.get("ols"))?;
                (&copy.out, files::with_section(original, "caddy", section)?)
            }
        };
        files::write_new(out, &content)?;
        println!("WROTE {} sha256={}", out.display(), hash_bytes(&content));
        Ok(())
    }
}

impl CopyPolicy {
    fn amend(&self, name: &str, section: Option<Value>) -> io::Result<Vec<u8>> {
        files::with_section(files::installed_policy(&self.policy)?, name, section)
    }
}

impl Policy {
    fn render(&self) -> io::Result<Vec<u8>> {
        let mut document = json!({
            "schema_version": 1,
            "host_id": identifier("--host-id", &self.host_id)?,
            "host_epoch": identifier("--host-epoch", &self.host_epoch)?,
            "profile_digest": digest("--profile-digest", &self.profile_digest)?,
            "requester": identifier("--requester", &self.requester)?,
            "requester_uid": self.requester_uid,
            "issuer": identifier("--issuer", &self.issuer)?,
            "signer_policy_epoch": identifier("--signer-policy-epoch", &self.signer_policy_epoch)?,
            "verifier_sha256": digest("--verifier-sha256", &self.verifier_sha256)?,
        });
        if self.issuer == self.requester {
            return Err(io::Error::other("the issuer and the requester must differ"));
        }
        if !(1..i64::from(u32::MAX)).contains(&self.requester_uid) {
            return Err(io::Error::other("--requester-uid must be a non-root UID"));
        }
        let provisioning = self.provisioning.render()?;
        let ols = self.ols.render()?;
        let caddy = self.caddy.render(ols.as_ref())?;
        let acme = self.acme.render()?;
        let migration = self
            .migration
            .render(provisioning.is_some(), ols.as_ref())?;
        for (name, section) in [
            ("provisioning", provisioning),
            ("ols", ols),
            ("caddy", caddy),
            ("acme", acme),
            ("migration", migration),
            ("dns", self.dns.render()?),
            ("firewall", self.firewall.render()?),
            ("blast_radius", self.blast_radius.render()?),
        ] {
            if let Some(section) = section {
                document[name] = section;
            }
        }
        if let Some(backup) = self.product_backup.render()? {
            document["schema_version"] = json!(2);
            document["product_backup"] = backup;
        }
        files::canonical(&document)
    }
}

fn identifier<'a>(flag: &str, value: &'a str) -> io::Result<&'a str> {
    if !(1..=64).contains(&value.len())
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
    {
        return Err(io::Error::other(format!(
            "{flag} must be 1-64 ASCII letters, digits, '_' or '-'"
        )));
    }
    Ok(value)
}

fn digest<'a>(flag: &str, value: &'a str) -> io::Result<&'a str> {
    if !is_digest(value) {
        return Err(io::Error::other(format!(
            "{flag} must be 64 lowercase hex digits"
        )));
    }
    Ok(value)
}

fn missing_required(fields: &[(bool, &'static str)]) -> Option<&'static str> {
    fields
        .iter()
        .find_map(|&(present, flag)| (!present).then_some(flag))
}
