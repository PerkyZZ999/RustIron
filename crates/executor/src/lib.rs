//! Candidate executor admission checks for the isolated S02 lab fixture.
//!
//! [`admit`] composes independent checks: trusted policy ancestry, enrolled
//! kernel peer, closed plan/grant binding, reliable time, SSHSIG verification of
//! exact grant bytes and a live registry re-observation. Success yields a
//! journal [`Intent`] only. It records nothing, consumes no nonce, reserves no
//! resource and performs no effect. [`Executor::submit`] adds the durable step:
//! one journal transaction that consumes the grant/nonce and records intent.
#![warn(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "W672: production code returns errors; tests may unwrap (clippy.toml)"
)]

use std::path::PathBuf;

use rustiron_contracts::{
    Id, MAX_REQUEST_BYTES, Timestamp,
    approval::ApprovalError,
    approval::{
        CaptureBindingContext, CaptureGrant, CapturePlan, CertificateBindingContext,
        CertificateGrant, CertificatePlan, EjectBindingContext, EjectGrant, EjectPlan,
        FixtureBindingContext, FixtureGrant, FixturePlan, ImportBindingContext, ImportGrant,
        ImportPlan, OlsBindingContext, OlsGrant, OlsPlan, ProbeBindingContext, ProbeGrant,
        ProbePlan, ReadoptBindingContext, ReadoptGrant, ReadoptPlan, ScrubBindingContext,
        ScrubGrant, ScrubPlan, Sha256Digest, SiteBindingContext, SiteGrant, SitePlan, SiteRecipe,
        check_capture_binding, check_certificate_binding, check_eject_binding,
        check_fixture_binding, check_import_binding, check_ols_binding, check_probe_binding,
        check_readopt_binding, check_scrub_binding, check_site_binding,
    },
};
use rustiron_journal::{Intent, JournalError, ProvisionIntent};
use sha2::{Digest, Sha256};

pub mod admin_helper;
mod app_site;
pub mod caddy;
mod capture;
mod census;
mod certificate;
pub mod credential_rotate;
mod dns;
mod dns_change;
mod dns_import;
mod durable;
pub mod ejection;
mod files;
mod generation;
mod host_summary;
mod import;
pub mod layout;
mod manifest;
mod mark;
mod observed;
pub mod ols;
mod packages;
mod page_cache;
pub mod peer_label;
mod policy;
mod postgres;
mod product_capture;
pub mod provision;
mod proxy_site;
pub mod quota;
pub mod readopt;
pub mod receipt;
pub mod receipt_key;
pub mod redaction;
mod registry;
mod restore;
pub mod retention_evidence;
pub mod serve;
mod signature;
mod signer;
mod site_delete;
mod site_fetch;
mod site_restore;
mod site_retire;
mod site_update;
mod staging_clone;
pub mod store_network;
mod verified_lifecycle;
mod verified_ops;
mod verified_sites;
pub mod write_gate;

// Items moved into the phase modules keep their old paths.
pub use verified_lifecycle::dns_config;
pub(crate) use verified_lifecycle::{
    verified_certificate, verified_clone_scrub, verified_credential_rotate, verified_delete,
    verified_quota, verified_restore, verified_retire, verified_scrub,
};
pub(crate) use verified_ops::{
    verified_capture, verified_dns_change, verified_dns_import, verified_eject, verified_ols,
    verified_probe, verified_readopt, verified_update,
};
pub(crate) use verified_sites::{
    VerifiedAppDeploy, VerifiedAppProvision, VerifiedImport, VerifiedProxy, VerifiedSite,
    verified_app_deploy, verified_app_lifecycle, verified_app_provision, verified_import,
    verified_proxy, verified_site,
};

#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod test_support;
#[cfg(test)]
mod verification_tests;

pub use durable::{Executor, Fault, ReadoptObservation};

const MAX_SIGNATURE_BYTES: usize = 16 * 1024;

/// Stable redacted admission outcomes; no rejected value is retained.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecutorError {
    /// Untrusted ownership, mode, link or ancestry on a trusted location.
    AccessDenied,
    /// Policy, verifier or scratch state is missing, corrupt or unusable.
    Unavailable,
    /// Kernel peer identity is not the enrolled requester.
    PeerDenied,
    /// Malformed, oversized or closed-schema-violating request.
    InvalidRequest,
    /// Plan, grant and enrolled policy disagree.
    BindingDenied,
    /// No reliable time, or outside the grant's normal window.
    TimeDenied,
    /// Signature, key, namespace or revocation check failed.
    SignatureDenied,
    /// The fixture registry cannot be observed completely.
    RegistryUnavailable,
    /// Live registry state differs from the plan's reported predecessor.
    PreconditionChanged,
    /// Grant, nonce, operation or retry key already used with other bindings,
    /// or the enrolled host/epoch changed since the journal was opened.
    ReplayDenied,
    /// One unresolved operation already blocks new work.
    Busy,
    /// Reliable time moved backwards since the last recorded intent.
    ClockRollback,
    /// Bounded replay history is full; history is never pruned silently.
    Capacity,
    /// Initialization found existing journal artifacts; nothing was repaired.
    StateExists,
    /// Stored journal host/epoch differs from current enrollment.
    IdentityMismatch,
    /// Not an intent newly recorded by this executor instance; use reconcile.
    NotAdmitted,
    /// Compensation needs an attempted effect in `needs_attention` and no
    /// earlier compensation attempt.
    CompensationDenied,
    /// A resource the provision would create already exists; nothing touched.
    Collision,
    /// A provisioning step's command or verification failed; resources kept.
    StepFailed,
    /// Live OLS state differs from what the journal and enrollment explain
    /// (edited generation, unpinned parent, WebAdmin listening); nothing changed.
    Drift,
    /// A pinned recipe artifact is absent from the trusted store.
    ArtifactUnavailable,
    /// After a switch and reload, a site's identity or health probe did not
    /// pass; the single restore of the previous generation follows.
    ProbeFailed,
    /// The journal holds fewer admissions than the external high-water mark
    /// (an older copy was restored), the mark is missing, or this epoch
    /// already admitted work and a fresh journal was requested. Nothing is
    /// admitted until an epoch rotation (archive, re-enroll, initialize).
    JournalRollback,
    /// W222: the admin helper socket was absent for the whole bounded wait
    /// (helper stopped, or still restarting); nothing was sent.
    HelperUnreachable,
    /// W228: the store's default retention lock was not verified as
    /// COMPLIANCE for at least 30 days before or after a capture.
    RetentionUnverified,
    /// The activation would render the generation that is already current:
    /// nothing to apply, refused before intent (W289; was `INVALID_REQUEST`).
    GenerationCurrent,
    /// W335: the sites filesystem cannot enforce the enrolled per-site user
    /// quota (no `usrquota`, not enforced, ambiguous mount); nothing set.
    QuotaUnavailable,
    /// W347: the trusted policy directory holds no `policy.json`: the host
    /// is installed but not enrolled. Any other policy read failure stays
    /// `EXECUTOR_ACCESS_DENIED`.
    NotEnrolled,
    /// W372: a fact a re-adoption verified does not match the signed plan
    /// or the enrolled policy; the re-adoption is recorded `refused` and
    /// nothing else is recorded or changed.
    ReadoptMismatch,
    /// D-035 (W386): no window of the standing grant is open at the
    /// executor clock, or the open window is not the requested run's
    /// window; refused before intent.
    WindowClosed,
    /// D-035 (W386): the operation ID and idempotency key are not a run
    /// that the standing grant derives for a site it names; refused
    /// before intent.
    RunMismatch,
    /// W674: an activation failed and restoring the previous generation also
    /// failed, so the live state is not known to match the journal. The
    /// operation is never recorded as rolled back.
    RollbackFailed,
}

impl ExecutorError {
    /// Stable machine code for receipts and logs.
    pub fn code(self) -> &'static str {
        match self {
            Self::AccessDenied => "EXECUTOR_ACCESS_DENIED",
            Self::Unavailable => "EXECUTOR_DEPENDENCY_UNAVAILABLE",
            Self::PeerDenied => "PEER_DENIED",
            Self::InvalidRequest => "INVALID_REQUEST",
            Self::BindingDenied => "FIXTURE_BINDING_DENIED",
            Self::TimeDenied => "GRANT_TIME_DENIED",
            Self::SignatureDenied => "INVALID_SIGNATURE",
            Self::RegistryUnavailable => "REGISTRY_UNAVAILABLE",
            Self::PreconditionChanged => "PRECONDITION_CHANGED",
            Self::ReplayDenied => "REPLAY_DENIED",
            Self::Busy => "UNRESOLVED_OPERATION",
            Self::ClockRollback => "CLOCK_ROLLBACK",
            Self::Capacity => "JOURNAL_CAPACITY",
            Self::StateExists => "JOURNAL_STATE_EXISTS",
            Self::IdentityMismatch => "JOURNAL_IDENTITY_MISMATCH",
            Self::NotAdmitted => "NOT_ADMITTED_FOR_EFFECT",
            Self::CompensationDenied => "COMPENSATION_DENIED",
            Self::Collision => "PROVISION_COLLISION",
            Self::StepFailed => "PROVISION_STEP_FAILED",
            Self::Drift => "OLS_DRIFT",
            Self::ArtifactUnavailable => "RECIPE_ARTIFACT_UNAVAILABLE",
            Self::ProbeFailed => "ACTIVATION_PROBE_FAILED",
            Self::JournalRollback => "JOURNAL_ROLLBACK",
            Self::HelperUnreachable => "ADMIN_HELPER_UNREACHABLE",
            Self::RetentionUnverified => "RETENTION_LOCK_UNVERIFIED",
            Self::GenerationCurrent => "OLS_GENERATION_CURRENT",
            Self::QuotaUnavailable => "SITE_QUOTA_UNAVAILABLE",
            Self::NotEnrolled => "EXECUTOR_NOT_ENROLLED",
            Self::ReadoptMismatch => "READOPT_MISMATCH",
            Self::WindowClosed => "STANDING_WINDOW_CLOSED",
            Self::RunMismatch => "STANDING_RUN_MISMATCH",
            Self::RollbackFailed => "ACTIVATION_ROLLBACK_FAILED",
        }
    }

    /// Every error, for mapping a stable code back (admin helper replies).
    pub const ALL: [Self; 32] = [
        Self::AccessDenied,
        Self::Unavailable,
        Self::PeerDenied,
        Self::InvalidRequest,
        Self::BindingDenied,
        Self::TimeDenied,
        Self::SignatureDenied,
        Self::RegistryUnavailable,
        Self::PreconditionChanged,
        Self::ReplayDenied,
        Self::Busy,
        Self::ClockRollback,
        Self::Capacity,
        Self::StateExists,
        Self::IdentityMismatch,
        Self::NotAdmitted,
        Self::CompensationDenied,
        Self::Collision,
        Self::StepFailed,
        Self::Drift,
        Self::ArtifactUnavailable,
        Self::ProbeFailed,
        Self::JournalRollback,
        Self::HelperUnreachable,
        Self::RetentionUnverified,
        Self::GenerationCurrent,
        Self::QuotaUnavailable,
        Self::NotEnrolled,
        Self::ReadoptMismatch,
        Self::WindowClosed,
        Self::RunMismatch,
        Self::RollbackFailed,
    ];

    /// The error whose stable code is `code`.
    pub fn from_code(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|error| error.code() == code)
    }
}

impl std::fmt::Display for ExecutorError {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        output.write_str(self.code())
    }
}

impl std::error::Error for ExecutorError {}

impl From<ApprovalError> for ExecutorError {
    fn from(error: ApprovalError) -> Self {
        match error {
            ApprovalError::OutsideValidity | ApprovalError::ClockUncertain => Self::TimeDenied,
            ApprovalError::BindingMismatch => Self::BindingDenied,
            _ => Self::InvalidRequest,
        }
    }
}

impl From<JournalError> for ExecutorError {
    fn from(error: JournalError) -> Self {
        match error {
            JournalError::Unavailable => Self::Unavailable,
            JournalError::AccessDenied => Self::AccessDenied,
            JournalError::Conflict => Self::ReplayDenied,
            JournalError::Busy => Self::Busy,
            JournalError::ClockRollback => Self::ClockRollback,
            JournalError::Expired => Self::TimeDenied,
            JournalError::Capacity => Self::Capacity,
            JournalError::Consumed | JournalError::SourceChanged => Self::PreconditionChanged,
        }
    }
}

/// Fixed trusted locations and their owner. The lab binary must construct this
/// from compiled constants with `owner_uid` 0; it is never request data.
#[derive(Clone)]
pub struct TrustAnchor {
    /// Owner of every trusted directory and file (root for the lab executor).
    pub owner_uid: u32,
    /// Root-admin policy directory (`policy.json`, `allowed_signers`, `revocations`).
    pub policy_dir: PathBuf,
    /// Fixture registry root.
    pub registry_dir: PathBuf,
    /// Private scratch directory for verifier inputs.
    pub scratch_dir: PathBuf,
    /// Canonical owner-only directory holding the executor's own journal.
    pub journal_dir: PathBuf,
    /// Owner-only directory outside `journal_dir` holding the admission
    /// high-water mark, so restoring the journal directory leaves it behind.
    pub mark_dir: PathBuf,
    /// Root-owned store of pinned provisioning recipes.
    pub recipes_dir: PathBuf,
    /// Administration helper socket. When set, routed provision steps go
    /// through the helper instead of running in the executor process.
    pub admin_socket: Option<PathBuf>,
}

impl TrustAnchor {
    /// Fixed lab locations; no helper socket.
    pub fn lab() -> Self {
        use layout::lab;
        Self {
            owner_uid: 0,
            policy_dir: PathBuf::from(lab::POLICY_DIR),
            registry_dir: PathBuf::from(lab::FIXTURE_REGISTRY_DIR.unwrap_or_default()),
            scratch_dir: PathBuf::from(lab::SCRATCH_DIR),
            journal_dir: PathBuf::from(lab::JOURNAL_DIR),
            mark_dir: PathBuf::from(lab::MARK_DIR),
            recipes_dir: PathBuf::from(lab::RECIPES_DIR),
            admin_socket: None,
        }
    }

    /// The compiled profile's locations; no helper socket. In the product
    /// profile the fixture registry is the empty path, which no trusted
    /// open accepts, and `verified_intent` refuses the fixture verb first.
    pub fn host() -> Self {
        Self {
            owner_uid: 0,
            policy_dir: PathBuf::from(layout::POLICY_DIR),
            registry_dir: PathBuf::from(layout::FIXTURE_REGISTRY_DIR.unwrap_or_default()),
            scratch_dir: PathBuf::from(layout::SCRATCH_DIR),
            journal_dir: PathBuf::from(layout::JOURNAL_DIR),
            mark_dir: PathBuf::from(layout::MARK_DIR),
            recipes_dir: PathBuf::from(layout::RECIPES_DIR),
            admin_socket: None,
        }
    }
}

/// One submission. Everything here is untrusted except `peer_uid`, which the
/// caller must take from kernel socket credentials, and `now`.
pub struct AdmissionRequest<'a> {
    /// Kernel-reported peer UID of the submitting connection.
    pub peer_uid: u32,
    /// Submitted plan bytes.
    pub plan: &'a [u8],
    /// Submitted grant bytes; only their canonical form is verified.
    pub grant: &'a [u8],
    /// Detached SSHSIG over the canonical grant bytes.
    pub signature: &'a [u8],
    /// Requested operation identity.
    pub operation_id: Id,
    /// Requested retry key; the journal binds it to every intent field.
    pub idempotency_key: Id,
    /// Reliable current time; `None` denies new work.
    pub now: Option<Timestamp>,
}

/// W710 (pass 33, fix 3): the shared opening of every signed request. It
/// reads the enrolled policy from the trusted folder, requires the kernel
/// peer to be the enrolled requester, and keeps the plan, grant, and
/// signature within their byte limits. Each verb then checks its own
/// enrollment, decodes, and binds.
pub(crate) fn open_signed(
    anchor: &TrustAnchor,
    request: &AdmissionRequest<'_>,
) -> Result<policy::LoadedPolicy, ExecutorError> {
    let owner = anchor.owner_uid;
    let loaded = policy::load(
        &files::open_trusted_directory(&anchor.policy_dir, owner)?,
        owner,
    )?;
    if request.peer_uid != loaded.policy.requester_uid {
        return Err(ExecutorError::PeerDenied);
    }
    if request.plan.len() > MAX_REQUEST_BYTES
        || request.grant.len() > MAX_REQUEST_BYTES
        || request.signature.len() > MAX_SIGNATURE_BYTES
    {
        return Err(ExecutorError::InvalidRequest);
    }
    Ok(loaded)
}

/// W710: the SSHSIG check over the exact grant bytes, with the enrolled
/// verifier, in the trusted scratch folder.
pub(crate) fn verify_grant(
    anchor: &TrustAnchor,
    loaded: &policy::LoadedPolicy,
    grant: &[u8],
    signature: &[u8],
) -> Result<(), ExecutorError> {
    let scratch = files::open_trusted_directory(&anchor.scratch_dir, anchor.owner_uid)?;
    signature::verify(grant, signature, loaded, &anchor.scratch_dir, &scratch)
}

/// Runs every pre-journal check in a fixed order and returns the bound intent.
pub fn admit(
    anchor: &TrustAnchor,
    request: &AdmissionRequest<'_>,
) -> Result<Intent, ExecutorError> {
    let intent = verified_intent(anchor, request)?;
    check_live(anchor, &intent)?;
    Ok(intent)
}

/// Every check except the live registry; the predecessor fields hold the plan's
/// reported values, which [`check_live`] must confirm before any new record.
pub(crate) fn verified_intent(
    anchor: &TrustAnchor,
    request: &AdmissionRequest<'_>,
) -> Result<Intent, ExecutorError> {
    // The fixture switch is a lab path, not a catalogue verb (SPEC). A
    // profile without a fixture registry refuses it before any state is read.
    if layout::FIXTURE_REGISTRY_DIR.is_none() {
        return Err(ExecutorError::InvalidRequest);
    }
    let loaded = open_signed(anchor, request)?;
    let enrolled = &loaded.policy;
    let plan = FixturePlan::decode(request.plan)?;
    let grant = FixtureGrant::decode(request.grant)?;
    check_fixture_binding(
        &plan,
        &grant,
        &FixtureBindingContext {
            host_id: &enrolled.host_id,
            host_epoch: &enrolled.host_epoch,
            profile_digest: &enrolled.profile_digest,
            requester: &enrolled.requester,
            issuer: &enrolled.issuer,
            signer_policy_epoch: &enrolled.signer_policy_epoch,
            now: request.now,
        },
    )?;
    verify_grant(anchor, &loaded, grant.as_bytes(), request.signature)?;
    let activation = plan.activation();
    Ok(Intent {
        operation_id: request.operation_id.clone(),
        idempotency_key: request.idempotency_key.clone(),
        grant_id: grant.grant_id().clone(),
        nonce: grant.nonce().clone(),
        plan_digest: plan.digest(),
        grant_digest: Sha256Digest::from_bytes(Sha256::digest(grant.as_bytes()).into()),
        host_id: enrolled.host_id.clone(),
        host_epoch: enrolled.host_epoch.clone(),
        resource_id: activation.resource_id.clone(),
        predecessor_generation: activation.expected_generation.clone(),
        predecessor_digest: activation.expected_digest.clone(),
        target_generation: activation.target_generation.clone(),
        target_digest: activation.target_digest.clone(),
        expires_at: grant.expires_at(),
        compensation_valid_until: grant.compensation_valid_until(),
    })
}

/// Live re-observation must equal the intent's predecessor exactly.
pub(crate) fn check_live(anchor: &TrustAnchor, intent: &Intent) -> Result<(), ExecutorError> {
    let owner = anchor.owner_uid;
    let registry = files::open_trusted_directory(&anchor.registry_dir, owner)?;
    let live = registry::observe(&registry, &intent.resource_id, owner)?;
    if live.generation != intent.predecessor_generation || live.digest != intent.predecessor_digest
    {
        return Err(ExecutorError::PreconditionChanged);
    }
    Ok(())
}
