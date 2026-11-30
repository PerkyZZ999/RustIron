//! W878 (item 117): plan creation for backup verbs: capture, restore probe, product backup, standing capture, site restore, and site clone.

use super::*;

pub(crate) struct BackupCapture {
    pub header: PlanHeader,
    pub site_id: String,
    pub valid_from: u64,
    pub expires_at: u64,
    pub limitations: Vec<String>,
}

pub(crate) fn backup_capture(request: BackupCapture) -> ExitCode {
    let limitations = if request.limitations.is_empty() {
        vec![ASSERTED_CAPTURE.to_owned()]
    } else {
        request.limitations
    };
    let draft = request.header.draft(
        1,
        serde_json::json!({
            "verb": "backup_capture",
            "site_id": request.site_id,
            "destination_id": "lab_pc_store",
            "recipe_id": "site_files_db_v1",
            "risk_class": "lab_only",
            "valid_from": request.valid_from,
            "expires_at": request.expires_at,
            "limitations": limitations,
        }),
    );
    emit_canonical(&draft)
}

pub(crate) struct RestoreProbe {
    pub header: PlanHeader,
    pub site_id: String,
    pub snapshot_id: String,
    pub valid_from: u64,
    pub expires_at: u64,
    pub limitations: Vec<String>,
}

pub(crate) fn restore_probe(request: RestoreProbe) -> ExitCode {
    let limitations = if request.limitations.is_empty() {
        vec![ASSERTED_PROBE.to_owned()]
    } else {
        request.limitations
    };
    let draft = request.header.draft(
        1,
        serde_json::json!({
            "verb": "restore_probe",
            "site_id": request.site_id,
            "snapshot_id": request.snapshot_id,
            "profile_id": "local_no_egress_v1",
            "risk_class": "lab_only",
            "valid_from": request.valid_from,
            "expires_at": request.expires_at,
            "limitations": limitations,
        }),
    );
    emit_canonical(&draft)
}

#[derive(clap::Args)]
pub(crate) struct ProductBackup {
    #[command(flatten)]
    header: PlanHeader,
    #[arg(long)]
    site_id: String,
    /// Destination ID from the operator-reviewed enrollment.
    #[arg(long)]
    destination_id: String,
    /// Destination policy SHA-256 from the operator-reviewed enrollment.
    #[arg(long)]
    destination_policy_digest: String,
    #[arg(long)]
    valid_from: u64,
    #[arg(long)]
    expires_at: u64,
    #[arg(long)]
    limitation: Vec<String>,
}

pub(crate) enum ProductTarget {
    Capture {
        recipe_id: String,
    },
    Probe {
        snapshot_id: String,
        profile_id: String,
    },
}

pub(crate) fn product_backup(request: ProductBackup, target: ProductTarget) -> ExitCode {
    let use_default_limitation = request.limitation.is_empty();
    let mut draft = request.header.draft(
        2,
        serde_json::json!({
            "site_id": request.site_id,
            "destination_id": request.destination_id,
            "destination_policy_digest": request.destination_policy_digest,
            "risk_class": "production",
            "valid_from": request.valid_from,
            "expires_at": request.expires_at,
            "limitations": request.limitation,
        }),
    );
    let default_limitation = match target {
        ProductTarget::Capture { recipe_id } => {
            draft["verb"] = serde_json::json!("backup_capture");
            draft["recipe_id"] = serde_json::json!(recipe_id);
            ASSERTED_CAPTURE
        }
        ProductTarget::Probe {
            snapshot_id,
            profile_id,
        } => {
            draft["verb"] = serde_json::json!("restore_probe");
            draft["snapshot_id"] = serde_json::json!(snapshot_id);
            draft["profile_id"] = serde_json::json!(profile_id);
            ASSERTED_PROBE
        }
    };
    if use_default_limitation {
        draft["limitations"] = serde_json::json!([default_limitation]);
    }
    emit_canonical(&draft)
}

pub(super) const ASSERTED_STANDING: &str =
    "operator-named sites and schedule; Rustiron did not observe the host or capture it";

/// D-035 (W386): the fields of a standing capture plan.
#[derive(clap::Args)]
pub(crate) struct StandingCapture {
    #[command(flatten)]
    header: PlanHeader,
    /// A named site; repeat for 1 to 16 sites. The plan lists them sorted.
    #[arg(long, required = true)]
    site_id: Vec<String>,
    /// Destination ID from the operator-reviewed enrollment.
    #[arg(long)]
    destination_id: String,
    /// Destination policy SHA-256 from the operator-reviewed enrollment.
    #[arg(long)]
    destination_policy_digest: String,
    /// Fixed capture recipe ID.
    #[arg(long)]
    recipe_id: String,
    /// Opening second (Unix) of window 0.
    #[arg(long)]
    first_window_start: u64,
    /// Seconds between two window openings (300 to 86400).
    #[arg(long)]
    period_seconds: u64,
    /// Seconds each window stays open (60 to 14400, at most half the period).
    #[arg(long)]
    window_seconds: u64,
    /// Number of windows (1 to 35).
    #[arg(long)]
    max_runs: u64,
    #[arg(long)]
    valid_from: u64,
    #[arg(long)]
    expires_at: u64,
    #[arg(long)]
    limitation: Vec<String>,
}

/// D-035 (W386): a standing capture plan (schema 3) for offline review.
pub(crate) fn standing_capture(request: StandingCapture) -> ExitCode {
    let mut sites = request.site_id;
    sites.sort();
    let limitations = if request.limitation.is_empty() {
        vec![ASSERTED_STANDING.to_owned()]
    } else {
        request.limitation
    };
    let draft = request.header.draft(
        3,
        serde_json::json!({
            "verb": "backup_capture",
            "site_ids": sites,
            "destination_id": request.destination_id,
            "destination_policy_digest": request.destination_policy_digest,
            "recipe_id": request.recipe_id,
            "first_window_start": request.first_window_start,
            "period_seconds": request.period_seconds,
            "window_seconds": request.window_seconds,
            "max_runs": request.max_runs,
            "risk_class": "production",
            "valid_from": request.valid_from,
            "expires_at": request.expires_at,
            "limitations": limitations,
        }),
    );
    emit_canonical(&draft)
}

/// The recorded capture a restore or clone reads (shared fields).
#[derive(clap::Args)]
pub(crate) struct CaptureSource {
    #[arg(long)]
    capture_operation_id: String,
    #[arg(long)]
    snapshot_id: String,
    #[arg(long)]
    manifest_sha256: String,
    #[arg(long)]
    destination_id: String,
    #[arg(long)]
    destination_policy_digest: String,
    #[arg(long)]
    repository_id: String,
}

impl CaptureSource {
    fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "capture_operation_id": self.capture_operation_id,
            "snapshot_id": self.snapshot_id,
            "manifest_sha256": self.manifest_sha256,
            "destination_id": self.destination_id,
            "destination_policy_digest": self.destination_policy_digest,
            "repository_id": self.repository_id,
        })
    }
}

/// Build an offline `site_restore` plan (CP03).
#[derive(clap::Args)]
pub(crate) struct SiteRestoreArgs {
    #[command(flatten)]
    common: AppCommon,
    #[arg(long)]
    hostname: String,
    /// `database` or `files_and_database`.
    #[arg(long)]
    scope: String,
    #[command(flatten)]
    source: CaptureSource,
    /// The capture taken just before the restore, kept as the way back.
    #[arg(long)]
    safety_capture_operation_id: String,
}

pub(crate) fn site_restore(request: SiteRestoreArgs) -> ExitCode {
    let draft = request.common.header.draft(
        1,
        serde_json::json!({
            "verb": "site_restore",
            "site_id": request.common.site_id,
            "hostname": request.hostname,
            "scope": request.scope,
            "source": request.source.json(),
            "safety_capture_operation_id": request.safety_capture_operation_id,
            "expected_effects": {"fetches_snapshot": true, "replaces_database": true,
                                 "replaces_files": request.scope == "files_and_database",
                                 "deletes_backups": false, "traffic_activation": false},
            "risk_class": "lab_only",
            "valid_from": request.common.valid_from,
            "expires_at": request.common.expires_at,
            "limitations": limitations_or(request.common.limitation, "operator-requested restore"),
        }),
    );
    emit_canonical(&draft)
}

/// Build an offline `site_clone` plan (CP02): a staging copy from a capture.
#[derive(clap::Args)]
pub(crate) struct SiteCloneArgs {
    #[command(flatten)]
    header: PlanHeader,
    #[arg(long)]
    source_site_id: String,
    #[arg(long)]
    source_hostname: String,
    #[command(flatten)]
    source: CaptureSource,
    #[arg(long)]
    target_site_id: String,
    #[arg(long)]
    target_hostname: String,
    #[arg(long)]
    valid_from: u64,
    #[arg(long)]
    expires_at: u64,
    #[arg(long)]
    limitation: Vec<String>,
}

pub(crate) fn site_clone(request: SiteCloneArgs) -> ExitCode {
    let mut source = request.source.json();
    source["site_id"] = request.source_site_id.into();
    source["hostname"] = request.source_hostname.into();
    let draft = request.header.draft(
        1,
        serde_json::json!({
            "verb": "site_clone",
            "source": source,
            "target": {"site_id": request.target_site_id, "hostname": request.target_hostname},
            "expected_effects": {"fetches_snapshot": true, "creates_staging_site": true,
                                 "modifies_source": false, "traffic_activation": false},
            "risk_class": "lab_only",
            "valid_from": request.valid_from,
            "expires_at": request.expires_at,
            "limitations": limitations_or(request.limitation, "operator-requested staging clone"),
        }),
    );
    emit_canonical(&draft)
}
