//! W885 (item 123): the signed `app_lifecycle` plan and grant: records, decoding, and the binding check.

use super::*;

// ============================================================================
// 3. app_lifecycle
// ============================================================================

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum AppLifecycleVerb {
    AppLifecycle,
}

#[derive(Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct AppLifecycleEffects {
    changes_app_unit_state: bool,
    reloads_ols: bool,
    changes_files: bool,
}

pub(super) const LIFECYCLE_EFFECTS: AppLifecycleEffects = AppLifecycleEffects {
    changes_app_unit_state: true,
    reloads_ols: false,
    changes_files: false,
};

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AppLifecyclePlanRecord {
    schema_version: u16,
    plan_id: Id,
    host_id: Id,
    host_epoch: Id,
    profile_digest: Sha256Digest,
    requester: Id,
    verb: AppLifecycleVerb,
    site_id: SiteId,
    action: AppLifecycleAction,
    #[serde(deserialize_with = "crate::codec::object")]
    expected_effects: AppLifecycleEffects,
    risk_class: Risk,
    valid_from: Timestamp,
    expires_at: Timestamp,
    limitations: Vec<Text>,
}

impl AppLifecyclePlanRecord {
    fn validate(&self) -> Result<(), ApprovalError> {
        if self.schema_version != 1 {
            return Err(ApprovalError::UnsupportedVersion);
        }
        if self.expected_effects != LIFECYCLE_EFFECTS
            || self.limitations.len() > 8
            || !valid_window(self.valid_from, self.expires_at)
        {
            return Err(ApprovalError::InvalidPlan);
        }
        Ok(())
    }
}

/// Closed `app_lifecycle` plan retaining its canonical original semantic bytes.
#[derive(Debug)]
pub struct AppLifecyclePlan {
    record: AppLifecyclePlanRecord,
    canonical: CanonicalObject,
}

impl AppLifecyclePlan {
    /// Decodes schema v1 and its intrinsic constraints only.
    pub fn decode(input: &[u8]) -> Result<Self, ApprovalError> {
        let (record, canonical) = super::super::decode(input, AppLifecyclePlanRecord::validate)?;
        Ok(Self { record, canonical })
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

    /// Requested unit state transition (`start`, `stop`, or `restart`).
    pub fn action(&self) -> AppLifecycleAction {
        self.record.action
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AppLifecycleGrantRecord {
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
    verbs: Vec<AppLifecycleVerb>,
    risk_class: Risk,
    valid_from: Timestamp,
    expires_at: Timestamp,
    max_operations: u64,
}

impl AppLifecycleGrantRecord {
    fn validate(&self) -> Result<(), ApprovalError> {
        if self.schema_version != 1 {
            return Err(ApprovalError::UnsupportedVersion);
        }
        if self.issuer == self.requester
            || self.site_ids.len() != 1
            || self.verbs != [AppLifecycleVerb::AppLifecycle]
            || self.max_operations != 1
            || !valid_window(self.valid_from, self.expires_at)
        {
            return Err(ApprovalError::InvalidGrant);
        }
        Ok(())
    }
}

/// Closed `app_lifecycle` grant envelope; no verified signature or replay authority.
#[derive(Debug)]
pub struct AppLifecycleGrant {
    record: AppLifecycleGrantRecord,
    canonical: CanonicalObject,
}

impl AppLifecycleGrant {
    /// Decodes the bounded schema and intrinsic grant constraints only.
    pub fn decode(input: &[u8]) -> Result<Self, ApprovalError> {
        let (record, canonical) = super::super::decode(input, AppLifecycleGrantRecord::validate)?;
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

/// Pure consistency check for `app_lifecycle`; success confers no authority.
pub fn check_app_lifecycle_binding(
    plan: &AppLifecyclePlan,
    grant: &AppLifecycleGrant,
    context: &AppBindingContext<'_>,
) -> Result<(), ApprovalError> {
    let p = &plan.record;
    let g = &grant.record;
    if g.site_ids.as_slice() != std::slice::from_ref(&p.site_id) || g.risk_class != p.risk_class {
        return Err(ApprovalError::BindingMismatch);
    }
    check_signed_header!(plan, grant, context)
}
