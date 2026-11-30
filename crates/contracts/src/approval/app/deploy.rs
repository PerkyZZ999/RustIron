//! W885 (item 123): the signed `app_deploy` plan and grant: records, decoding, and the binding check.

use super::*;

// ============================================================================
// 2. app_deploy
// ============================================================================

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum AppDeployVerb {
    AppDeploy,
}

#[derive(Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct AppDeployEffects {
    unpacks_as_site: bool,
    switches_release: bool,
    restarts_app_unit: bool,
    rolls_back_on_failed_health: bool,
    runs_package_scripts: bool,
    traffic_activation: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reloads_caddy: Option<bool>,
}

pub(super) const DEPLOY_EFFECTS_V1: AppDeployEffects = AppDeployEffects {
    unpacks_as_site: true,
    switches_release: true,
    restarts_app_unit: true,
    rolls_back_on_failed_health: true,
    runs_package_scripts: false,
    traffic_activation: false,
    reloads_caddy: None,
};

pub(super) const fn deploy_effects_v2(
    runtime: AppRuntime,
    blue_green_cutover: bool,
) -> AppDeployEffects {
    let has_runtime = runtime.is_process_runtime();
    AppDeployEffects {
        unpacks_as_site: true,
        switches_release: true,
        restarts_app_unit: has_runtime,
        rolls_back_on_failed_health: true,
        runs_package_scripts: false,
        traffic_activation: false,
        reloads_caddy: Some(has_runtime && blue_green_cutover),
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AppDeployPlanRecord {
    schema_version: u16,
    plan_id: Id,
    host_id: Id,
    host_epoch: Id,
    profile_digest: Sha256Digest,
    requester: Id,
    verb: AppDeployVerb,
    site_id: SiteId,
    release_id: String,
    runtime: AppRuntime,
    artifact_sha256: Sha256Digest,
    manifest_sha256: Sha256Digest,
    file_count: u64,
    total_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    migration_entrypoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    capture_operation_id: Option<Id>,
    health_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    blue_green_cutover: Option<bool>,
    #[serde(deserialize_with = "crate::codec::object")]
    expected_effects: AppDeployEffects,
    risk_class: Risk,
    valid_from: Timestamp,
    expires_at: Timestamp,
    limitations: Vec<Text>,
}

impl AppDeployPlanRecord {
    fn validate(&self) -> Result<(), ApprovalError> {
        let migration_ok = match (&self.migration_entrypoint, &self.capture_operation_id) {
            (Some(entry), Some(_)) => valid_entrypoint(entry),
            // A migration MUST bind a recent capture for atomic rollback.
            (Some(_), None) => false,
            (None, _) => true,
        };
        let common_ok = valid_release_id(&self.release_id)
            && (1..=MAX_APP_RELEASE_FILES).contains(&self.file_count)
            && (1..=MAX_APP_RELEASE_BYTES).contains(&self.total_bytes)
            && migration_ok
            && valid_health_path(&self.health_path)
            && self.limitations.len() <= 8
            && valid_window(self.valid_from, self.expires_at);
        match self.schema_version {
            1 => {
                if !common_ok
                    || !self.runtime.is_process_runtime()
                    || self.blue_green_cutover.is_some()
                    || self.expected_effects != DEPLOY_EFFECTS_V1
                {
                    return Err(ApprovalError::InvalidPlan);
                }
            }
            2 => {
                let Some(blue_green_cutover) = self.blue_green_cutover else {
                    return Err(ApprovalError::InvalidPlan);
                };
                if !common_ok
                    || self.expected_effects != deploy_effects_v2(self.runtime, blue_green_cutover)
                {
                    return Err(ApprovalError::InvalidPlan);
                }
                if self.runtime == AppRuntime::StaticV1
                    && (blue_green_cutover
                        || self.migration_entrypoint.is_some()
                        || self.health_path != "/")
                {
                    return Err(ApprovalError::InvalidPlan);
                }
            }
            _ => return Err(ApprovalError::UnsupportedVersion),
        }
        Ok(())
    }
}

/// Closed `app_deploy` plan retaining its canonical original semantic bytes.
#[derive(Debug)]
pub struct AppDeployPlan {
    record: AppDeployPlanRecord,
    canonical: CanonicalObject,
}

impl AppDeployPlan {
    /// Decodes schema v1 or schema v2 (D-102) and its intrinsic constraints only.
    pub fn decode(input: &[u8]) -> Result<Self, ApprovalError> {
        let (record, canonical) = super::super::decode(input, AppDeployPlanRecord::validate)?;
        Ok(Self { record, canonical })
    }

    /// Schema version (`1` or `2`).
    pub const fn schema_version(&self) -> u16 {
        self.record.schema_version
    }

    /// Whether this deploy performs a zero-downtime blue/green slot cutover via Caddy.
    pub fn blue_green_cutover(&self) -> bool {
        self.record.blue_green_cutover.unwrap_or(false)
    }

    /// Complete immutable semantic bytes.
    pub fn as_bytes(&self) -> &[u8] {
        self.canonical.as_bytes()
    }

    /// Domain-separated SHA-256 of the complete validated object.
    pub fn digest(&self) -> Sha256Digest {
        Sha256Digest::from_bytes(self.canonical.plan_domain_digest())
    }

    /// Target app site ID.
    pub fn site_id(&self) -> &SiteId {
        &self.record.site_id
    }

    /// Unique release identifier for this deployment.
    pub fn release_id(&self) -> &str {
        &self.record.release_id
    }

    /// Runtime profile matching the target app.
    pub fn runtime(&self) -> AppRuntime {
        self.record.runtime
    }

    /// SHA-256 of the prepared release intake archive.
    pub fn artifact_sha256(&self) -> &Sha256Digest {
        &self.record.artifact_sha256
    }

    /// SHA-256 of the sorted per-file manifest inside the release intake.
    pub fn manifest_sha256(&self) -> &Sha256Digest {
        &self.record.manifest_sha256
    }

    /// Expected file count in the release archive.
    pub fn file_count(&self) -> u64 {
        self.record.file_count
    }

    /// Expected total unpacked bytes in the release archive.
    pub fn total_bytes(&self) -> u64 {
        self.record.total_bytes
    }

    /// Optional bounded migration entrypoint run as `rs_<site_id>` before cutover.
    pub fn migration_entrypoint(&self) -> Option<&str> {
        self.record.migration_entrypoint.as_deref()
    }

    /// Optional (required with migration) recent capture operation ID for rollback.
    pub fn capture_operation_id(&self) -> Option<&Id> {
        self.record.capture_operation_id.as_ref()
    }

    /// Loopback HTTP health check path probed after switch.
    pub fn health_path(&self) -> &str {
        &self.record.health_path
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AppDeployGrantRecord {
    schema_version: u16,
    grant_id: Id,
    nonce: Id,
    plan_id: Id,
    plan_digest: Sha256Digest,
    host_id: Id,
    host_epoch: Id,
    profile_digest: Sha256Digest,
    issuer: Id,
    requester: Id,
    signer_policy_epoch: Id,
    site_ids: Vec<SiteId>,
    verbs: Vec<AppDeployVerb>,
    risk_class: Risk,
    valid_from: Timestamp,
    expires_at: Timestamp,
    max_operations: u64,
}

impl AppDeployGrantRecord {
    fn validate(&self) -> Result<(), ApprovalError> {
        if self.schema_version != 1 {
            return Err(ApprovalError::UnsupportedVersion);
        }
        if self.issuer == self.requester
            || self.site_ids.len() != 1
            || self.verbs != [AppDeployVerb::AppDeploy]
            || self.max_operations != 1
            || !valid_window(self.valid_from, self.expires_at)
        {
            return Err(ApprovalError::InvalidGrant);
        }
        Ok(())
    }
}

/// Closed `app_deploy` grant envelope; no verified signature or replay authority.
#[derive(Debug)]
pub struct AppDeployGrant {
    record: AppDeployGrantRecord,
    canonical: CanonicalObject,
}

impl AppDeployGrant {
    /// Decodes the bounded schema and intrinsic grant constraints only.
    pub fn decode(input: &[u8]) -> Result<Self, ApprovalError> {
        let (record, canonical) = super::super::decode(input, AppDeployGrantRecord::validate)?;
        Ok(Self { record, canonical })
    }

    /// Complete canonical envelope bytes that the signature must cover.
    pub fn as_bytes(&self) -> &[u8] {
        self.canonical.as_bytes()
    }

    /// Signed grant identity.
    pub fn grant_id(&self) -> &Id {
        &self.record.grant_id
    }

    /// Signed single-use nonce.
    pub fn nonce(&self) -> &Id {
        &self.record.nonce
    }

    /// Normal signed deadline.
    pub fn expires_at(&self) -> Timestamp {
        self.record.expires_at
    }
}

/// Pure consistency check for `app_deploy`; success confers no authority.
pub fn check_app_deploy_binding(
    plan: &AppDeployPlan,
    grant: &AppDeployGrant,
    context: &AppBindingContext<'_>,
) -> Result<(), ApprovalError> {
    let p = &plan.record;
    let g = &grant.record;
    if g.site_ids.as_slice() != std::slice::from_ref(&p.site_id) || g.risk_class != p.risk_class {
        return Err(ApprovalError::BindingMismatch);
    }
    check_signed_header!(plan, grant, context)
}
