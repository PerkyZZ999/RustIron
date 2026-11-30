//! P23 (D-098): operator-visible blast-radius envelopes and durable authority
//! budget checks.
//!
//! Every closed operation plan maps deterministically to a [`BlastRadiusEnvelope`]
//! describing its site, change, reload, time, resource, and privilege budgets,
//! including an explicit explanation whenever an operation triggers a global
//! OpenLiteSpeed reload affecting all served sites.
//!
//! Enrolled [`BlastRadiusLimits`] are enforced durably by the executor against
//! the SQLite journal before any new intent is committed (never dashboard-only,
//! never replacing exact per-operation human approval).

use serde::{Deserialize, Serialize};

use super::{
    AppDeployPlan, AppLifecyclePlan, AppProvisionPlan, CapturePlan, CertificatePlan,
    CloneScrubPlan, CredentialRotatePlan, DeletePlan, DnsChangePlan, DnsImportPlan, EjectPlan,
    FixturePlan, ImportPlan, OlsPlan, PlanKind, ProbePlan, ProductBackupPlan, ProductBackupTarget,
    ProxyPlan, QuotaPlan, ReadoptPlan, RestorePlan, RestoreScope, RetirePlan, ScrubPlan,
    SiteClonePlan, SitePlan, SiteUpdatePlan, StandingCapturePlan,
};

/// Human- and agent-visible policy explanation of OpenLiteSpeed reload scope.
pub const ALL_SITE_OLS_IMPACT_EXPLANATION: &str = "Global OLS reload: affects every served site on the enrolled listener(s), not only the changed site; failure restores the predecessor generation with at most 1 bounded compensation reload.";

/// Blast-radius scope category of a closed operation plan.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImpactScope {
    /// Changes only one named site (account, files, database, certificate, or quota).
    SingleSite,
    /// Renders and reloads the shared OLS listener generation, affecting every served site.
    AllServedSitesOlsReload,
    /// Imports or modifies record sets inside one owned PowerDNS zone.
    SingleZoneDns,
    /// Verifies and records ownership of existing host state without mutating traffic.
    HostReadopt,
    /// Mutates one synthetic fixture registry resource (lab only).
    FixtureResource,
}

/// Complete operator-visible blast-radius envelope of one closed plan.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlastRadiusEnvelope {
    /// Operation verb (`config_activate`, `site_provision`, etc.).
    pub verb: String,
    /// Scope category.
    pub scope: ImpactScope,
    /// Exact count of sites explicitly named by the plan.
    pub sites_named: u64,
    /// True when the operation reloads OLS across all served sites.
    pub all_served_sites: bool,
    /// Maximum normal OLS reloads authorized by this plan (0 or 1).
    pub ols_reloads: u64,
    /// Maximum bounded compensation reloads on failure (0 or 1).
    pub compensation_reloads: u64,
    /// Maximum distinct resource/component/record changes in this plan.
    pub max_changes: u64,
    /// Maximum operations authorized by a matching grant.
    pub max_operations: u64,
    /// Signed validity window (`expires_at - valid_from`) in seconds, when present.
    pub time_window_seconds: Option<u64>,
    /// Bounded resource limits (signed quota, file/dump caps, or worker bounds).
    pub resource_budget: String,
    /// Privilege boundary exercised by the executor and its helpers.
    pub privilege_boundary: String,
    /// Explicit all-site OLS impact warning when `all_served_sites` is true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub all_site_ols_impact: Option<String>,
}

impl BlastRadiusEnvelope {
    /// Compact single-line summary for `rustiron-plan inspect`.
    pub fn summary_line(&self) -> String {
        let sites = if self.all_served_sites {
            format!("all served sites ({} named)", self.sites_named)
        } else {
            format!("{} site(s)", self.sites_named)
        };
        let time = self
            .time_window_seconds
            .map_or_else(|| "bounded".to_owned(), |s| format!("{s}s window"));
        format!(
            "scope {:?}; {sites}; changes {}; OLS reloads {} (+{} comp); {time}; resources: {}; privilege: {}",
            self.scope,
            self.max_changes,
            self.ols_reloads,
            self.compensation_reloads,
            self.resource_budget,
            self.privilege_boundary
        )
    }
}

/// Enrolled host blast-radius policy limits (`policy.json` `blast_radius` section).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlastRadiusLimits {
    /// Rolling enforcement window in seconds (60..=86400).
    pub window_seconds: u64,
    /// Maximum new admissions in the rolling window (1..=1000).
    pub max_admissions_per_window: u64,
    /// Maximum all-site OLS reloads (`config_activate` + `site_eject`) in the window (1..=64).
    pub max_ols_reloads_per_window: u64,
    /// Maximum served sites in one `config_activate` plan (1..=32).
    pub max_served_sites_per_activation: u64,
    /// Optional hard epoch ceiling on total admissions (1..=10000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_total_admissions: Option<u64>,
    /// Optional hard epoch ceiling on total all-site OLS reloads (1..=1000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_total_ols_reloads: Option<u64>,
}

impl BlastRadiusLimits {
    /// Validates every bound strictly.
    pub fn valid(&self) -> bool {
        (60..=86_400).contains(&self.window_seconds)
            && (1..=1000).contains(&self.max_admissions_per_window)
            && (1..=64).contains(&self.max_ols_reloads_per_window)
            && (1..=32).contains(&self.max_served_sites_per_activation)
            && self
                .max_total_admissions
                .is_none_or(|max| (1..=10_000).contains(&max))
            && self
                .max_total_ols_reloads
                .is_none_or(|max| (1..=1000).contains(&max))
    }
}

/// Durable authority consumption read from the SQLite journal.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityUsage {
    /// Total admitted operations recorded in this host epoch.
    pub total_admissions: u64,
    /// Total all-site OLS reload operations (`config_activate` + `site_eject`) in this epoch.
    pub total_ols_reloads: u64,
    /// Admitted operations active within the configured rolling window.
    pub recent_admissions: u64,
    /// All-site OLS reload operations active within the configured rolling window.
    pub recent_ols_reloads: u64,
    /// Owned, non-ejected sites currently tracked in the journal.
    pub served_sites: u64,
}

/// Remaining authority derived from enrolled [`BlastRadiusLimits`] and durable [`AuthorityUsage`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityRemaining {
    /// Remaining admissions in the current rolling window.
    pub recent_admissions: u64,
    /// Remaining all-site OLS reloads in the current rolling window.
    pub recent_ols_reloads: u64,
    /// Remaining total admissions in this epoch, when a hard total cap is enrolled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_admissions: Option<u64>,
    /// Remaining total OLS reloads in this epoch, when a hard total cap is enrolled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_ols_reloads: Option<u64>,
}

/// Durable authority-budget report exposed in `Executor::observe`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityBudgetReport {
    /// True when `blast_radius` limits are enrolled in `policy.json`.
    pub enrolled: bool,
    /// Explicit explanation of global OLS reload impact.
    pub all_site_ols_impact: String,
    /// Enrolled limits, or `null` when no blast-radius envelope policy is enrolled.
    pub limits: Option<BlastRadiusLimits>,
    /// Durable consumption read from SQLite.
    pub consumed: AuthorityUsage,
    /// Exact remaining authority, or `null` when no limits are enrolled.
    pub remaining: Option<AuthorityRemaining>,
}

impl AuthorityBudgetReport {
    /// Builds a truthful report from optional policy limits and durable journal counts.
    pub fn build(limits: Option<BlastRadiusLimits>, consumed: AuthorityUsage) -> Self {
        let remaining = limits.as_ref().map(|cap| AuthorityRemaining {
            recent_admissions: cap
                .max_admissions_per_window
                .saturating_sub(consumed.recent_admissions),
            recent_ols_reloads: cap
                .max_ols_reloads_per_window
                .saturating_sub(consumed.recent_ols_reloads),
            total_admissions: cap
                .max_total_admissions
                .map(|max| max.saturating_sub(consumed.total_admissions)),
            total_ols_reloads: cap
                .max_total_ols_reloads
                .map(|max| max.saturating_sub(consumed.total_ols_reloads)),
        });
        Self {
            enrolled: limits.is_some(),
            all_site_ols_impact: ALL_SITE_OLS_IMPACT_EXPLANATION.to_owned(),
            limits,
            consumed,
            remaining,
        }
    }
}

/// Reason a plan violates the enrolled [`BlastRadiusLimits`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvelopeRefusal {
    /// `config_activate` names more sites than `max_served_sites_per_activation`.
    TooManyServedSites,
    /// Rolling-window admission budget is exhausted.
    AdmissionWindowExhausted,
    /// Rolling-window all-site OLS reload budget is exhausted.
    OlsReloadWindowExhausted,
    /// Hard epoch total admission ceiling is exhausted.
    AdmissionTotalExhausted,
    /// Hard epoch total OLS reload ceiling is exhausted.
    OlsReloadTotalExhausted,
}

/// Pure durable budget check run by the executor before recording any new intent.
pub fn check_envelope_budget(
    limits: &BlastRadiusLimits,
    envelope: &BlastRadiusEnvelope,
    usage: &AuthorityUsage,
) -> Result<(), EnvelopeRefusal> {
    if envelope.verb == "config_activate"
        && envelope.sites_named > limits.max_served_sites_per_activation
    {
        return Err(EnvelopeRefusal::TooManyServedSites);
    }
    if usage.recent_admissions >= limits.max_admissions_per_window {
        return Err(EnvelopeRefusal::AdmissionWindowExhausted);
    }
    if let Some(max_total) = limits.max_total_admissions
        && usage.total_admissions >= max_total
    {
        return Err(EnvelopeRefusal::AdmissionTotalExhausted);
    }
    if envelope.ols_reloads > 0 {
        if usage.recent_ols_reloads >= limits.max_ols_reloads_per_window {
            return Err(EnvelopeRefusal::OlsReloadWindowExhausted);
        }
        if let Some(max_reloads) = limits.max_total_ols_reloads
            && usage.total_ols_reloads >= max_reloads
        {
            return Err(EnvelopeRefusal::OlsReloadTotalExhausted);
        }
    }
    Ok(())
}

/// Extracts `valid_from` and `expires_at` from an already-validated closed plan JSON.
pub fn plan_window_bounds(bytes: &[u8]) -> Option<(u64, u64)> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let valid_from = value.get("valid_from")?.as_u64()?;
    let expires_at = value.get("expires_at")?.as_u64()?;
    (expires_at >= valid_from).then_some((valid_from, expires_at))
}

mod verbs;
use verbs::{
    envelope_app_deploy, envelope_app_lifecycle, envelope_app_provision, envelope_capture,
    envelope_certificate, envelope_clone_scrub, envelope_credential_rotate, envelope_delete,
    envelope_dns_change, envelope_dns_import, envelope_eject, envelope_fixture, envelope_import,
    envelope_ols, envelope_probe, envelope_product_backup, envelope_proxy, envelope_quota,
    envelope_readopt, envelope_restore, envelope_retire, envelope_scrub, envelope_site,
    envelope_site_clone, envelope_site_update, envelope_standing_capture,
};

/// Decodes any closed Rustiron operation plan and returns its deterministic
/// [`BlastRadiusEnvelope`], or `None` if `bytes` is not a valid closed plan.
pub fn envelope_for_plan(bytes: &[u8]) -> Option<BlastRadiusEnvelope> {
    let time_window_seconds = plan_window_bounds(bytes).map(|(from, until)| until - from);

    if let Ok(plan) = OlsPlan::decode(bytes) {
        return envelope_ols(plan, time_window_seconds);
    }
    if let Ok(plan) = EjectPlan::decode(bytes) {
        return envelope_eject(plan, time_window_seconds);
    }
    if let Ok(plan) = SitePlan::decode(bytes) {
        return envelope_site(plan, time_window_seconds);
    }
    if let Ok(plan) = ImportPlan::decode(bytes) {
        return envelope_import(plan, time_window_seconds);
    }
    if let Ok(plan) = SiteClonePlan::decode(bytes) {
        return envelope_site_clone(plan, time_window_seconds);
    }
    if let Ok(plan) = ProxyPlan::decode(bytes) {
        return envelope_proxy(plan, time_window_seconds);
    }
    if let Ok(plan) = CertificatePlan::decode(bytes) {
        return envelope_certificate(plan, time_window_seconds);
    }
    if let Ok(plan) = SiteUpdatePlan::decode(bytes) {
        return envelope_site_update(plan, time_window_seconds);
    }
    if let Ok(plan) = QuotaPlan::decode(bytes) {
        return envelope_quota(plan, time_window_seconds);
    }
    if let Ok(plan) = RestorePlan::decode(bytes) {
        return envelope_restore(plan, time_window_seconds);
    }
    if let Ok(plan) = DeletePlan::decode(bytes) {
        return envelope_delete(plan, time_window_seconds);
    }
    if let Ok(plan) = RetirePlan::decode(bytes) {
        return envelope_retire(plan, time_window_seconds);
    }
    if let Ok(plan) = ScrubPlan::decode(bytes) {
        return envelope_scrub(plan, time_window_seconds);
    }
    if let Ok(plan) = CloneScrubPlan::decode(bytes) {
        return envelope_clone_scrub(plan, time_window_seconds);
    }
    if let Ok(plan) = DnsImportPlan::decode(bytes) {
        return envelope_dns_import(plan, time_window_seconds);
    }
    if let Ok(plan) = DnsChangePlan::decode(bytes) {
        return envelope_dns_change(plan, time_window_seconds);
    }
    if let Ok(plan) = ReadoptPlan::decode(bytes) {
        return envelope_readopt(plan, time_window_seconds);
    }
    if let Ok(plan) = CapturePlan::decode(bytes) {
        return envelope_capture(plan, time_window_seconds);
    }
    if let Ok(plan) = ProbePlan::decode(bytes) {
        return envelope_probe(plan, time_window_seconds);
    }
    if let Ok(plan) = ProductBackupPlan::decode(bytes) {
        return envelope_product_backup(plan, time_window_seconds);
    }
    if let Ok(plan) = StandingCapturePlan::decode(bytes) {
        return envelope_standing_capture(plan, time_window_seconds);
    }
    if let Ok(plan) = AppProvisionPlan::decode(bytes) {
        return envelope_app_provision(plan, time_window_seconds);
    }
    if let Ok(plan) = AppDeployPlan::decode(bytes) {
        return envelope_app_deploy(plan, time_window_seconds);
    }
    if let Ok(plan) = AppLifecyclePlan::decode(bytes) {
        return envelope_app_lifecycle(plan, time_window_seconds);
    }
    if let Ok(plan) = CredentialRotatePlan::decode(bytes) {
        return envelope_credential_rotate(plan, time_window_seconds);
    }
    if let Ok(plan) = FixturePlan::decode(bytes) {
        return envelope_fixture(plan, time_window_seconds);
    }
    None
}
