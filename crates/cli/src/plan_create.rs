//! Build one closed plan from operator fields.
//!
//! The result is canonical bytes for review and signing elsewhere. These
//! commands do not observe the host, sign, or submit.

use clap::Subcommand;
use rustiron_contracts::{
    ErrorCode, MAX_REQUEST_BYTES,
    approval::{MAX_ZONE_BYTES, PreparedPlan, SetOperation, ZoneName, parse_zone},
};
use std::{
    io::{self, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

use crate::file_input;

mod app;
mod backup;
mod dns;
mod site;

// Items moved into the phase modules keep their old paths.
pub(crate) use app::{
    AppCommon, AppDeployArgs, AppLifecycleArgs, AppProvisionArgs, app_deploy, app_lifecycle,
    app_provision,
};
pub(crate) use backup::{
    BackupCapture, ProductBackup, ProductTarget, RestoreProbe, SiteCloneArgs, SiteRestoreArgs,
    StandingCapture, backup_capture, product_backup, restore_probe, site_clone, site_restore,
    standing_capture,
};
pub(crate) use dns::{DnsPlan, dns_change, dns_zone_import};
pub(crate) use site::{
    CertificateIssueArgs, ConfigActivate, PageCacheArgs, Readopt, ReadoptTarget,
    SiteCredentialRotateArgs, SiteEject, SiteProvision, SiteQuotaArgs, SiteUpdateArgs,
    certificate_issue, config_activate, site_credential_rotate, site_eject, site_provision,
    site_quota, site_readopt, site_update,
};

const ASSERTED_ABSENCE: &str = "operator-asserted absence; Rustiron did not observe the host";
const ASSERTED_GENERATION: &str = "operator-supplied generation; Rustiron did not observe the host";
const ASSERTED_CAPTURE: &str =
    "operator-named site; Rustiron did not observe the host or capture it";
const ASSERTED_PROBE: &str =
    "operator-named snapshot; Rustiron did not restore it or touch the source site";

/// W716 (pass 33, fix 9): the header flags that every plan names. Each create
/// command flattens them, and [`PlanHeader::draft`] writes them into the plan.
#[derive(clap::Args)]
pub(crate) struct PlanHeader {
    #[arg(long)]
    pub plan_id: String,
    #[arg(long)]
    pub host_id: String,
    #[arg(long)]
    pub host_epoch: String,
    #[arg(long)]
    pub profile_digest: String,
    #[arg(long)]
    pub requester: String,
}

impl PlanHeader {
    /// A plan draft: this header, its `schema_version`, and the verb's own
    /// `fields`. The canonical encoding orders the keys.
    fn draft(&self, schema_version: u8, fields: serde_json::Value) -> serde_json::Value {
        let mut draft = serde_json::json!({
            "schema_version": schema_version,
            "plan_id": self.plan_id,
            "host_id": self.host_id,
            "host_epoch": self.host_epoch,
            "profile_digest": self.profile_digest,
            "requester": self.requester,
        });
        if let (Some(draft), serde_json::Value::Object(fields)) = (draft.as_object_mut(), fields) {
            draft.extend(fields);
        }
        draft
    }
}

/// What one captured draft produced: the canonical plan, or one error line.
#[derive(Default)]
#[allow(
    dead_code,
    reason = "read by rustiron-mcp; this module is in both binaries"
)]
pub(crate) struct Captured {
    pub plan: Option<Vec<u8>>,
    pub diagnostic: Option<String>,
}

thread_local! {
    // shortcut: a per-thread capture slot lets rustiron-mcp reuse every verb
    // builder without threading a writer through each; one draft at a time.
    static CAPTURE: std::cell::RefCell<Option<Captured>> = const { std::cell::RefCell::new(None) };
}

/// W780: runs one `plan create` subcommand and keeps its output instead of
/// writing stdout (which rustiron-mcp uses for JSON-RPC) or stderr.
#[allow(
    dead_code,
    reason = "called by rustiron-mcp; this module is in both binaries"
)]
pub(crate) fn capture(command: CreateCommand) -> Captured {
    CAPTURE.with(|slot| *slot.borrow_mut() = Some(Captured::default()));
    run(command);
    CAPTURE
        .with(|slot| slot.borrow_mut().take())
        .unwrap_or_default()
}

fn diagnostic(line: String) {
    let captured = CAPTURE.with(|slot| {
        slot.borrow_mut()
            .as_mut()
            .map(|captured| captured.diagnostic = Some(line.clone()))
            .is_some()
    });
    if !captured {
        let _ = writeln!(io::stderr(), "{line}");
    }
}

/// W821 (v0.4 item 90): limitations default for the plan types below.
fn limitations_or(given: Vec<String>, default: &str) -> Vec<String> {
    if given.is_empty() {
        vec![default.to_owned()]
    } else {
        given
    }
}

fn emit_canonical(draft: &serde_json::Value) -> ExitCode {
    let Ok(prepared) = PreparedPlan::decode(draft.to_string().as_bytes()) else {
        return fail(ErrorCode::InvalidRequest.exit_code(), "INVALID_PLAN");
    };
    let captured = CAPTURE.with(|slot| {
        slot.borrow_mut()
            .as_mut()
            .map(|captured| captured.plan = Some(prepared.as_bytes().to_vec()))
            .is_some()
    });
    if captured || io::stdout().lock().write_all(prepared.as_bytes()).is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(7)
    }
}

fn fail(status: u8, name: &str) -> ExitCode {
    diagnostic(format!(
        "{{\"scope\":\"plan_create\",\"error\":\"{name}\",\"authority\":\"none\"}}"
    ));
    ExitCode::from(status)
}

/// The `plan create` subcommands, shared by `rustiron` and `rustiron-mcp` (W780).
#[derive(Subcommand)]
pub(crate) enum CreateCommand {
    /// A site provision that creates an account and database and does not activate traffic.
    SiteProvision {
        #[command(flatten)]
        header: PlanHeader,
        #[arg(long)]
        site_id: String,
        #[arg(long)]
        hostname: String,
        #[arg(long)]
        recipe: String,
        #[arg(long)]
        recipe_digest: String,
        #[arg(long)]
        observed_at: u64,
        #[arg(long)]
        valid_from: u64,
        #[arg(long)]
        expires_at: u64,
        #[arg(long)]
        limitation: Vec<String>,
        /// Signed hard block limit in KiB; with `--quota-inode-hard`, makes a
        /// schema v2 plan. Without both, the executor applies its enrolled policy.
        #[arg(long, requires = "quota_inode_hard")]
        quota_block_hard_kib: Option<u64>,
        /// Signed hard inode limit; requires `--quota-block-hard-kib`.
        #[arg(long, requires = "quota_block_hard_kib")]
        quota_inode_hard: Option<u64>,
    },
    /// Hand one site's vhost outside Rustiron. Nothing is deleted.
    SiteEject {
        #[command(flatten)]
        header: PlanHeader,
        #[arg(long)]
        site_id: String,
        #[arg(long)]
        hostname: Option<String>,
        #[arg(long, requires = "hostname")]
        alias_hostname: Option<String>,
        #[arg(long)]
        expected_generation: String,
        #[arg(long)]
        expected_digest: String,
        #[arg(long)]
        observed_at: u64,
        #[arg(long)]
        valid_from: u64,
        #[arg(long)]
        expires_at: u64,
        #[arg(long)]
        compensation_until: u64,
        #[arg(long)]
        limitation: Vec<String>,
    },
    /// Name the sites an OLS generation should serve. This does not reload the server.
    ConfigActivate {
        #[command(flatten)]
        header: PlanHeader,
        #[arg(long)]
        site_id: Vec<String>,
        #[arg(long)]
        expected_generation: String,
        #[arg(long)]
        expected_digest: String,
        #[arg(long)]
        observed_at: u64,
        #[arg(long)]
        valid_from: u64,
        #[arg(long)]
        expires_at: u64,
        #[arg(long)]
        compensation_until: u64,
        #[arg(long)]
        limitation: Vec<String>,
        #[command(flatten)]
        page_cache: PageCacheArgs,
    },
    /// Name one site for a lab capture. This does not read or copy the site.
    BackupCapture {
        #[command(flatten)]
        header: PlanHeader,
        #[arg(long)]
        site_id: String,
        #[arg(long)]
        valid_from: u64,
        #[arg(long)]
        expires_at: u64,
        #[arg(long)]
        limitation: Vec<String>,
    },
    /// Name one snapshot for a throwaway probe. This does not restore the source site.
    RestoreProbe {
        #[command(flatten)]
        header: PlanHeader,
        #[arg(long)]
        site_id: String,
        #[arg(long)]
        snapshot_id: String,
        #[arg(long)]
        valid_from: u64,
        #[arg(long)]
        expires_at: u64,
        #[arg(long)]
        limitation: Vec<String>,
    },
    /// W372: re-adopt one existing site after an epoch rotation. Records
    /// ownership only after the executor verifies the host; changes nothing.
    SiteReadopt {
        #[command(flatten)]
        readopt: Readopt,
        #[arg(long)]
        site_id: String,
        #[arg(long)]
        hostname: String,
        /// The site's live hard block limit in KiB (from the export).
        #[arg(long)]
        quota_block_hard_kib: u64,
        /// The site's live hard inode limit (from the export).
        #[arg(long)]
        quota_inode_hard: u64,
    },
    /// W372: adopt the live OLS generation after an epoch rotation. Records
    /// it only when the executor renders the same bytes; changes nothing.
    SiteReadoptGeneration {
        #[command(flatten)]
        readopt: Readopt,
        /// Every site the live generation serves.
        #[arg(long)]
        site_id: Vec<String>,
        #[arg(long)]
        expected_generation: String,
        #[arg(long)]
        expected_digest: String,
    },
    /// Prepare a product capture plan for offline review.
    ProductBackupCapture {
        #[command(flatten)]
        backup: ProductBackup,
        /// Fixed capture recipe ID.
        #[arg(long)]
        recipe_id: String,
    },
    /// D-035: prepare a standing capture plan (schema 3) for offline review.
    ProductStandingCapture {
        #[command(flatten)]
        standing: StandingCapture,
    },
    /// Prepare a product restore probe plan for offline review.
    ProductRestoreProbe {
        #[command(flatten)]
        backup: ProductBackup,
        /// Full snapshot ID in the destination repository.
        #[arg(long)]
        snapshot_id: String,
        /// Fixed restore sandbox profile ID.
        #[arg(long)]
        profile_id: String,
    },
    /// Prepare a zone import from a canonical zone file.
    DnsZoneImport {
        #[command(flatten)]
        dns: DnsPlan,
        /// Canonical zone text whose exact bytes the plan names.
        #[arg(long)]
        zone_file: PathBuf,
    },
    /// Prepare a record change from reviewed operations and expected set digests.
    DnsChange {
        #[command(flatten)]
        dns: DnsPlan,
        /// A JSON array of DNS operations in the order to apply them.
        #[arg(long)]
        operations_file: PathBuf,
    },
    /// D-099: prepare a Node.js or Bun app provision plan for offline review.
    AppProvision {
        #[command(flatten)]
        app: Box<AppProvisionArgs>,
    },
    /// D-099: prepare a signed prebuilt app release deployment plan.
    AppDeploy {
        #[command(flatten)]
        app: Box<AppDeployArgs>,
    },
    /// D-099: prepare a signed start, stop, or restart plan for an app unit.
    AppLifecycle {
        #[command(flatten)]
        app: AppLifecycleArgs,
    },
    /// D-088: prepare a signed quota change for one site.
    SiteQuota {
        #[command(flatten)]
        quota: SiteQuotaArgs,
    },
    /// P02: prepare a signed certificate issue or renewal for one site's host name.
    CertificateIssue {
        #[command(flatten)]
        certificate: CertificateIssueArgs,
    },
    /// D-084/D-086: prepare a signed WordPress core, plugin, or theme update.
    SiteUpdate {
        #[command(flatten)]
        update: Box<SiteUpdateArgs>,
    },
    /// CP03: prepare a signed restore of one site from a recorded capture.
    SiteRestore {
        #[command(flatten)]
        restore: Box<SiteRestoreArgs>,
    },
    /// CP02: prepare a signed staging clone of one site from a recorded capture.
    SiteClone {
        #[command(flatten)]
        clone: Box<SiteCloneArgs>,
    },
    /// D-100: prepare a signed per-site MariaDB credential rotation plan (zero secrets in plan).
    SiteCredentialRotate {
        #[command(flatten)]
        rotate: SiteCredentialRotateArgs,
    },
}

/// Runs one `plan create` subcommand: the canonical plan on stdout, or one
/// JSON error line on stderr.
pub(crate) fn run(command: CreateCommand) -> ExitCode {
    match command {
        CreateCommand::SiteProvision {
            header,
            site_id,
            hostname,
            recipe,
            recipe_digest,
            observed_at,
            valid_from,
            expires_at,
            limitation,
            quota_block_hard_kib,
            quota_inode_hard,
        } => site_provision(SiteProvision {
            header,
            site_id,
            hostname,
            recipe,
            recipe_digest,
            observed_at,
            valid_from,
            expires_at,
            limitations: limitation,
            quota: quota_block_hard_kib.zip(quota_inode_hard),
        }),
        CreateCommand::SiteEject {
            header,
            site_id,
            hostname,
            alias_hostname,
            expected_generation,
            expected_digest,
            observed_at,
            valid_from,
            expires_at,
            compensation_until,
            limitation,
        } => site_eject(SiteEject {
            header,
            site_id,
            hostname,
            alias_hostname,
            expected_generation,
            expected_digest,
            observed_at,
            valid_from,
            expires_at,
            compensation_until,
            limitations: limitation,
        }),
        CreateCommand::ConfigActivate {
            header,
            site_id,
            expected_generation,
            expected_digest,
            observed_at,
            valid_from,
            expires_at,
            compensation_until,
            limitation,
            page_cache,
        } => config_activate(ConfigActivate {
            header,
            site_ids: site_id,
            expected_generation,
            expected_digest,
            observed_at,
            valid_from,
            expires_at,
            compensation_until,
            limitations: limitation,
            page_cache: page_cache.change(),
        }),
        CreateCommand::BackupCapture {
            header,
            site_id,
            valid_from,
            expires_at,
            limitation,
        } => backup_capture(BackupCapture {
            header,
            site_id,
            valid_from,
            expires_at,
            limitations: limitation,
        }),
        CreateCommand::RestoreProbe {
            header,
            site_id,
            snapshot_id,
            valid_from,
            expires_at,
            limitation,
        } => restore_probe(RestoreProbe {
            header,
            site_id,
            snapshot_id,
            valid_from,
            expires_at,
            limitations: limitation,
        }),
        CreateCommand::SiteReadopt {
            readopt,
            site_id,
            hostname,
            quota_block_hard_kib,
            quota_inode_hard,
        } => site_readopt(
            readopt,
            ReadoptTarget::Site {
                site_id,
                hostname,
                quota: (quota_block_hard_kib, quota_inode_hard),
            },
        ),
        CreateCommand::SiteReadoptGeneration {
            readopt,
            site_id,
            expected_generation,
            expected_digest,
        } => site_readopt(
            readopt,
            ReadoptTarget::Generation {
                site_ids: site_id,
                expected_generation,
                expected_digest,
            },
        ),
        CreateCommand::ProductBackupCapture { backup, recipe_id } => {
            product_backup(backup, ProductTarget::Capture { recipe_id })
        }
        CreateCommand::ProductStandingCapture { standing } => standing_capture(standing),
        CreateCommand::ProductRestoreProbe {
            backup,
            snapshot_id,
            profile_id,
        } => product_backup(
            backup,
            ProductTarget::Probe {
                snapshot_id,
                profile_id,
            },
        ),
        CreateCommand::DnsZoneImport { dns, zone_file } => dns_zone_import(dns, &zone_file),
        CreateCommand::DnsChange {
            dns,
            operations_file,
        } => dns_change(dns, &operations_file),
        CreateCommand::AppProvision { app } => app_provision(*app),
        CreateCommand::AppDeploy { app } => app_deploy(*app),
        CreateCommand::AppLifecycle { app } => app_lifecycle(app),
        CreateCommand::SiteQuota { quota } => site_quota(quota),
        CreateCommand::CertificateIssue { certificate } => certificate_issue(certificate),
        CreateCommand::SiteUpdate { update } => site_update(*update),
        CreateCommand::SiteRestore { restore } => site_restore(*restore),
        CreateCommand::SiteClone { clone } => site_clone(*clone),
        CreateCommand::SiteCredentialRotate { rotate } => site_credential_rotate(rotate),
    }
}
