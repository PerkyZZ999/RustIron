//! Durable admission, the single fixture effect and observer reconciliation.

use std::collections::HashSet;

use rustiron_contracts::{Id, Timestamp};
use rustiron_journal::{
    Admitted, Capture, CaptureIntent, CaptureMethod, CaptureState, FixtureJournal, JournalError,
    Operation, Probe, ProbeIntent, ProbeState, Provision, ProvisionState, ProvisionStep,
    RecordedState, SignedAdmission,
};

use crate::{
    AdmissionRequest, ExecutorError, TrustAnchor,
    admin_helper::{self, AdminRequest, AdminStep},
    capture, check_live, files, mark, ols, page_cache, policy, provision,
    registry::{self, SwitchOutcome},
    restore, verified_capture, verified_eject, verified_intent, verified_ols, verified_probe,
    verified_site,
};
use rustiron_contracts::approval::{CaptureRecipe, Sha256Digest, SiteRecipe};
use rustiron_journal::Intent;
use sha2::{Digest, Sha256};

mod app_deploy;
mod capture_probe;
mod certificates;
mod clone_scrub;
mod credential_rotate;
mod dns_change;
mod dns_import;
mod observation;
mod ols_generation;

// Items moved into the phase modules keep their old paths.
#[cfg(test)]
use observation::{capture_observation_fields, provision_step_name};
mod ols_reconcile;
mod product_backup;
mod readopt;
pub(crate) mod repository_preflight;
mod site_clone;
mod site_delete;
mod site_quota;
mod site_restore;
mod site_retire;
mod site_steps;
mod site_update;
mod standing_capture;
#[cfg(test)]
mod tests;

pub use readopt::ReadoptObservation;
// W846: items moved into the phase modules keep their `durable::` paths.
use certificates::certificate_finding;
use ols_reconcile::{Change, PageCacheChange, page_cache_ols_ok, served_hostname, stage_line};
pub(crate) use ols_reconcile::{pending_boot_activation, probe_with_retry};
pub(crate) use site_steps::{
    SiteStep, StepRecipe, journaled_uid, recipe_from_name, recipe_name, run_site_step,
};

const WORDPRESS_713_FILE: &str = "wordpress-7.1.3.tar.gz";
const WORDPRESS_713_MARKER: &str = "$wp_version = '7.1.3';";
/// Upstream per-file MD5 list for WordPress 7.1.3 en_US
/// (api.wordpress.org core/checksums), pinned here; cross-checked against the
/// pinned tarball: 3782 files, all equal (W029).
const WORDPRESS_713_CHECKSUMS_FILE: &str = "wordpress-7.1.3.md5.json";
const WORDPRESS_713_CHECKSUMS_SHA256: &str =
    "78ff5ec132f655e0ed8411984d985bd3bd58271f782745d20200e28a8e571671";

/// W633 (M-25): verified signed inputs paired with the requested operation ID
/// so D-098 blast-radius replay checks bind exact operation identity (preventing
/// standing-capture runs sharing plan/grant bytes from bypassing budgets).
pub(crate) struct StagedAdmission {
    pub(crate) operation_id: Id,
    pub(crate) signed: SignedAdmission,
}

/// W396 (D-045): the canonical plan and grant of a request whose signature
/// was verified, with the issuer and signer-policy epoch from the signed
/// grant (the binding checks made them equal to the enrolled values). The
/// journal refuses bytes that do not hash to the intent digests.
pub(crate) fn signed_inputs(
    request: &AdmissionRequest<'_>,
) -> Result<StagedAdmission, ExecutorError> {
    let plan = rustiron_contracts::CanonicalObject::decode(request.plan)
        .map_err(|_| ExecutorError::InvalidRequest)?;
    let grant = rustiron_contracts::CanonicalObject::decode(request.grant)
        .map_err(|_| ExecutorError::InvalidRequest)?;
    let fields: serde_json::Value =
        serde_json::from_slice(grant.as_bytes()).map_err(|_| ExecutorError::InvalidRequest)?;
    let member = |name: &str| {
        fields[name]
            .as_str()
            .and_then(|value| Id::try_from(value.to_owned()).ok())
            .ok_or(ExecutorError::InvalidRequest)
    };
    Ok(StagedAdmission {
        operation_id: request.operation_id.clone(),
        signed: SignedAdmission {
            issuer: member("issuer")?,
            signer_policy_epoch: member("signer_policy_epoch")?,
            plan: plan.as_bytes().to_vec(),
            grant: grant.as_bytes().to_vec(),
        },
    })
}

/// The executor's sole journal writer, opened only as the anchor's owner.
///
/// `submit` returning `Admitted::New` means the nonce is consumed and the
/// intent is durable. It is still not proof that any effect happened, and
/// `Existing` is status only, never permission to repeat an effect.
pub struct Executor {
    anchor: TrustAnchor,
    journal: FixtureJournal,
    /// Host and epoch the journal was opened for; the admission mark binds them.
    identity: (Id, Id),
    /// Intents newly recorded by this instance; only these may be executed,
    /// once. A restarted executor never infers that an effect did not happen.
    admitted: HashSet<String>,
    #[cfg(feature = "fault-injection")]
    fault: Option<Fault>,
    /// Test-only: what the next re-adoption observation returns.
    #[cfg(feature = "fault-injection")]
    readopt_observation: Option<ReadoptObservation>,
}

/// Crash points for tests; compiled in only with the `fault-injection` feature.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fault {
    /// After the durable attempt mark, before any registry write.
    AfterAttemptMark,
    /// After the switch, before the outcome is observed and recorded.
    AfterSwitch,
    /// After the durable compensation mark, before its switch.
    AfterCompensationMark,
    /// After the compensation switch, before the outcome is recorded.
    AfterCompensationSwitch,
    /// After a provision step is journaled as intent, before its effect.
    AfterProvisionStepBegin,
    /// After a product capture or probe intent and its admission mark are
    /// durable, before the admin helper request.
    AfterProductAdmission,
    /// After the admin helper replies for a product capture or probe, before
    /// the outcome is recorded.
    AfterProductHelperReply,
    /// W372: after a re-adoption is recorded `verifying`, before the
    /// read-only observation.
    AfterReadoptIntent,
    /// W377: after a re-adoption's observation and decision, before the
    /// transaction that records `adopted` or `refused`.
    AfterReadoptObservation,
    /// W380: after an OLS activation's intent and admission mark are
    /// durable, before the preflight and the staged generation.
    AfterOlsIntent,
    /// W384: inside the staging of an OLS activation, after the temporary
    /// folder is written and read back, before its rename to the target id
    /// (so before the effect mark).
    DuringOlsStaging,
    /// W380: after an OLS activation's durable effect mark, before the
    /// switch of `current`.
    AfterOlsEffectMark,
    /// W380: after the switch, the config test and the reload (or the
    /// bootstrap start), before the verification and its record.
    AfterOlsServing,
    /// W380: after an unverified activation's durable compensation mark,
    /// before the restore inside the activation.
    AfterOlsRestoreMark,
}

impl Executor {
    /// Explicitly creates an empty journal for the enrolled host/epoch.
    /// Refuses any existing artifact; never repairs or recreates history.
    ///
    /// A fresh journal is refused while the admission mark records history
    /// for this same host and epoch: that would forget consumed grants, so an
    /// epoch rotation must come first (review F-01).
    pub fn initialize(anchor: TrustAnchor) -> Result<Self, ExecutorError> {
        let (host_id, host_epoch) = prepare(&anchor)?;
        if mark::read(&anchor)?.is_some_and(|seen| {
            seen.host == host_id.as_str() && seen.epoch == host_epoch.as_str() && seen.count > 0
        }) {
            return Err(ExecutorError::JournalRollback);
        }
        let journal = FixtureJournal::initialize_as_process_owner(
            &anchor.journal_dir,
            host_id.clone(),
            host_epoch.clone(),
        )
        .map_err(|error| match error {
            JournalError::Conflict => ExecutorError::StateExists,
            other => other.into(),
        })?;
        mark::write(&anchor, &host_id, &host_epoch, 0)?;
        Ok(Self {
            anchor,
            journal,
            identity: (host_id, host_epoch),
            admitted: HashSet::new(),
            #[cfg(feature = "fault-injection")]
            fault: None,
            #[cfg(feature = "fault-injection")]
            readopt_observation: None,
        })
    }

    /// Admin, service stopped: one-way in-place migration of a supported
    /// journal bound to the enrolled host and epoch.
    pub fn migrate(anchor: TrustAnchor) -> Result<(), ExecutorError> {
        let (host_id, host_epoch) = prepare(&anchor)?;
        FixtureJournal::migrate_as_process_owner(&anchor.journal_dir, host_id, host_epoch)
            .map(drop)
            .map_err(|error| match error {
                JournalError::Conflict => ExecutorError::IdentityMismatch,
                other => other.into(),
            })
    }

    /// Opens only valid existing state bound to the enrolled host/epoch and
    /// not behind its admission mark; a journal ahead of the mark (a crash
    /// between the journal commit and the mark update) moves the mark up.
    pub fn open(anchor: TrustAnchor) -> Result<Self, ExecutorError> {
        let mut executor = Self::open_unfenced(anchor)?;
        executor.fence()?;
        Ok(executor)
    }

    fn open_unfenced(anchor: TrustAnchor) -> Result<Self, ExecutorError> {
        let (host_id, host_epoch) = prepare(&anchor)?;
        let journal = FixtureJournal::open_as_process_owner(
            &anchor.journal_dir,
            host_id.clone(),
            host_epoch.clone(),
        )
        .map_err(|error| match error {
            JournalError::Conflict => ExecutorError::IdentityMismatch,
            other => other.into(),
        })?;
        Ok(Self {
            anchor,
            journal,
            identity: (host_id, host_epoch),
            admitted: HashSet::new(),
            #[cfg(feature = "fault-injection")]
            fault: None,
            #[cfg(feature = "fault-injection")]
            readopt_observation: None,
        })
    }

    /// Admin, service stopped: writes the admission mark for a journal that
    /// has none for its host and epoch (first deployment of the mark, or a
    /// crash right after an initialize). Refused while a mark for this host
    /// and epoch exists. The operator asserts the journal is current; root
    /// on the host can always make that claim (see W048 limits).
    pub fn seal_admission_mark(anchor: TrustAnchor) -> Result<u64, ExecutorError> {
        let executor = Self::open_unfenced(anchor)?;
        let (host, epoch) = &executor.identity;
        if mark::read(&executor.anchor)?
            .is_some_and(|seen| seen.host == host.as_str() && seen.epoch == epoch.as_str())
        {
            return Err(ExecutorError::StateExists);
        }
        let count = executor.journal.admission_count()?;
        mark::write(&executor.anchor, host, epoch, count)?;
        Ok(count)
    }

    /// W381 (D-032): the OLS boot guard, before `lshttpd`, the admin helper
    /// and the executor start. It holds the journal writer lease for the
    /// whole run, so it refuses to act while an executor runs. It checks the
    /// journal against the admission mark but never moves the mark, and it
    /// records nothing in the journal. See [`ols::boot_guard`].
    pub fn ols_boot_guard(anchor: TrustAnchor) -> ols::boot_guard::GuardReport {
        use ols::boot_guard::{self, JournalFinding};
        let executor = Self::open_unfenced(anchor);
        let journal = match &executor {
            Err(error) => JournalFinding::Unknown(error.code()),
            Ok(executor) => executor.boot_guard_finding(),
        };
        // The link is read for the report in every case; only a pending
        // activation can lead to a change.
        let include = ols::open_include();
        let report = boot_guard::run(journal, include, |include, predecessor| {
            ols::generation_digest(include, &predecessor.0).as_ref() == Ok(&predecessor.1)
        });
        drop(executor);
        report
    }

    /// W381: the journal finding of the boot guard; any error is unknown.
    fn boot_guard_finding(&self) -> ols::boot_guard::JournalFinding {
        use ols::boot_guard::JournalFinding;
        let (host, epoch) = &self.identity;
        match pending_boot_activation(&self.anchor, host, epoch, &self.journal) {
            Ok(Some(activation)) => JournalFinding::Pending(activation),
            Ok(None) => JournalFinding::Settled,
            Err(error) => JournalFinding::Unknown(error.code()),
        }
    }

    /// Refuses unless the journal is at or ahead of the admission mark, and
    /// moves the mark up to the journal. Returns the journal's count.
    fn fence(&mut self) -> Result<u64, ExecutorError> {
        let (host, epoch) = &self.identity;
        let seen = mark::read(&self.anchor)?;
        let count = self.journal.admission_count()?;
        mark::check(seen.as_ref(), host, epoch, count)?;
        if seen.is_some_and(|seen| count > seen.count) {
            mark::write(&self.anchor, host, epoch, count)?;
        }
        Ok(count)
    }

    /// One journal admission inside the fence: refused if the journal is
    /// behind the mark; after the journal commit the mark is fsynced to the
    /// new count. A crash in between leaves the journal ahead, which `open`
    /// accepts. If the mark cannot be written the error is returned and the
    /// committed intent is left for status and reconcile, never executed by
    /// this call's caller.
    ///
    /// W396 (D-045): `signed` holds the verified canonical plan and grant.
    /// The record call stores them with a new intent, in its transaction.
    fn admit<T>(
        &mut self,
        staged: StagedAdmission,
        record: impl FnOnce(&mut FixtureJournal) -> Result<T, JournalError>,
    ) -> Result<T, ExecutorError> {
        let before = self.fence()?;
        self.enforce_blast_radius(&staged)?;
        self.journal.stage_signed(staged.signed);
        let result = record(&mut self.journal);
        self.journal.clear_signed();
        let result = result?;
        let after = self.journal.admission_count()?;
        if after > before {
            let (host, epoch) = &self.identity;
            mark::write(&self.anchor, host, epoch, after)?;
        }
        Ok(result)
    }

    /// W700 (W689 candidate 3): the shared opening of a signed verb, in one
    /// fixed order: the enrolled identity, the request time, then the replay
    /// rule. An operation the journal already holds (`stored`) skips the
    /// fresh checks and goes to the recording transaction, which returns it
    /// only for an exact replay and refuses any other request. A new
    /// operation must pass `fresh` before [`Self::admit`] records it.
    fn admit_signed<Row>(
        &mut self,
        request: &AdmissionRequest<'_>,
        (host_id, host_epoch): (&Id, &Id),
        stored: impl FnOnce(&FixtureJournal) -> Result<bool, JournalError>,
        fresh: impl FnOnce(&Self, Timestamp) -> Result<(), ExecutorError>,
        record: impl FnOnce(&mut FixtureJournal, Timestamp) -> Result<Admitted<Row>, JournalError>,
    ) -> Result<Admitted<Row>, ExecutorError> {
        self.check_identity(host_id, host_epoch)?;
        let now = request.now.ok_or(ExecutorError::TimeDenied)?;
        if !stored(&self.journal)? {
            fresh(self, now)?;
        }
        self.admit(signed_inputs(request)?, |journal| record(journal, now))
    }

    /// W594 (P23, D-098) & W633 (M-25): enforces enrolled `blast_radius` limits
    /// durably against the SQLite journal before any new intent is committed.
    /// Only exact replays matching the recorded `operation_id`, plan digest, and
    /// grant digest bypass budget deduction, so later standing-capture runs with
    /// distinct derived operation IDs are counted against enrolled budgets.
    fn enforce_blast_radius(&self, staged: &StagedAdmission) -> Result<(), ExecutorError> {
        let loaded = load_state_policy(&self.anchor)?;
        let Some(limits) = &loaded.policy.blast_radius else {
            return Ok(());
        };
        let signed = &staged.signed;
        let plan_sha = rustiron_contracts::approval::Sha256Digest::from_bytes(
            sha2::Sha256::digest(&signed.plan).into(),
        );
        let grant_sha = rustiron_contracts::approval::Sha256Digest::from_bytes(
            sha2::Sha256::digest(&signed.grant).into(),
        );
        if self.journal.has_signed_admission_for_operation(
            staged.operation_id.as_str(),
            plan_sha.as_str(),
            grant_sha.as_str(),
        )? {
            return Ok(());
        }
        let envelope = rustiron_contracts::approval::envelope_for_plan(&signed.plan)
            .ok_or(ExecutorError::InvalidRequest)?;
        let last_time = self.journal.last_time()?;
        let valid_from = rustiron_contracts::approval::plan_window_bounds(&signed.plan)
            .map_or(0_i64, |(from, _)| from as i64);
        let anchor_time = last_time.max(valid_from);
        let window_start = anchor_time.saturating_sub(limits.window_seconds as i64);
        let usage = self.journal.authority_usage(window_start)?;
        rustiron_contracts::approval::check_envelope_budget(limits, &envelope, &usage)
            .map_err(|_| ExecutorError::PreconditionChanged)?;
        Ok(())
    }

    /// Runs every [`admit`](crate::admit) check and then records intent in one transaction,
    /// consuming the grant, nonce, operation and retry key. An exact verified
    /// repeat returns stored status before the live check, since a completed
    /// effect has moved the predecessor. Policy is re-read on every call.
    pub fn submit(
        &mut self,
        request: &AdmissionRequest<'_>,
    ) -> Result<Admitted<Operation>, ExecutorError> {
        let intent = verified_intent(&self.anchor, request)?;
        self.check_identity(&intent.host_id, &intent.host_epoch)?;
        if let Some(existing) = self.journal.existing(&intent)? {
            return Ok(Admitted::Existing(existing));
        }
        check_live(&self.anchor, &intent)?;
        let now = request.now.ok_or(ExecutorError::TimeDenied)?;
        let result = self.admit(signed_inputs(request)?, |journal| {
            journal.record_intent(&intent, now)
        })?;
        if let Admitted::New(operation) = &result {
            self.admitted
                .insert(operation.intent.operation_id.as_str().to_owned());
        }
        Ok(result)
    }

    /// Performs the bound generation switch for an intent this instance just
    /// recorded, then records what the executor itself observes. Every path
    /// after admission ends in a recorded observation; an `Err` describes why
    /// the effect was not completed and the stored state tells what is known.
    pub fn execute(
        &mut self,
        operation_id: &Id,
        now: Option<Timestamp>,
    ) -> Result<Operation, ExecutorError> {
        if !self.admitted.remove(operation_id.as_str()) {
            return Err(ExecutorError::NotAdmitted);
        }
        let operation = self
            .journal
            .status(operation_id)?
            .filter(|operation| operation.state == RecordedState::Intent)
            .ok_or(ExecutorError::NotAdmitted)?;
        let intent = &operation.intent;
        if now.is_none_or(|now| now.get() >= intent.expires_at.get()) {
            self.observe_and_record(operation_id, &intent.resource_id)?;
            return Err(ExecutorError::TimeDenied);
        }
        let owner = self.anchor.owner_uid;
        let registry_dir = match files::open_trusted_directory(&self.anchor.registry_dir, owner) {
            Ok(directory) => directory,
            Err(error) => {
                self.record(operation_id, None)?;
                return Err(error);
            }
        };
        let live = registry::observe(&registry_dir, &intent.resource_id, owner);
        if !live.as_ref().is_ok_and(|live| {
            live.generation == intent.predecessor_generation
                && live.digest == intent.predecessor_digest
        }) {
            self.record(operation_id, live.ok())?;
            return Err(ExecutorError::PreconditionChanged);
        }
        self.journal.mark_effect_attempted(operation_id)?;
        self.fault(Fault::AfterAttemptMark)?;
        let outcome = registry::switch(
            &registry_dir,
            &intent.resource_id,
            &intent.target_generation,
            &intent.target_digest,
            owner,
        );
        self.fault(Fault::AfterSwitch)?;
        let observed = registry::observe(&registry_dir, &intent.resource_id, owner).ok();
        let recorded = self.record(operation_id, observed)?;
        match outcome {
            SwitchOutcome::NotAttempted(error) => Err(error),
            SwitchOutcome::Attempted(_) => Ok(recorded),
        }
    }

    /// The single signed compensation: restore the recorded predecessor for an
    /// attempted effect that ended in `needs_attention`, before the grant's
    /// compensation deadline. The attempt is recorded before the switch, so it
    /// can never run twice, including across restarts.
    pub fn compensate(
        &mut self,
        operation_id: &Id,
        now: Option<Timestamp>,
    ) -> Result<Operation, ExecutorError> {
        let now = now.ok_or(ExecutorError::TimeDenied)?;
        self.ols_restore_refusal(operation_id)?;
        let operation = self
            .journal
            .begin_compensation(operation_id, now)
            .map_err(|error| match error {
                JournalError::Conflict => ExecutorError::CompensationDenied,
                other => other.into(),
            })?;
        let intent = &operation.intent;
        self.fault(Fault::AfterCompensationMark)?;
        if intent.resource_id == ols_resource()? {
            let intent = intent.clone();
            return self.compensate_ols(operation_id, &intent);
        }
        let owner = self.anchor.owner_uid;
        let registry_dir = match files::open_trusted_directory(&self.anchor.registry_dir, owner) {
            Ok(directory) => directory,
            Err(error) => {
                self.record(operation_id, None)?;
                return Err(error);
            }
        };
        let outcome = registry::switch(
            &registry_dir,
            &intent.resource_id,
            &intent.predecessor_generation,
            &intent.predecessor_digest,
            owner,
        );
        self.fault(Fault::AfterCompensationSwitch)?;
        let observed = registry::observe(&registry_dir, &intent.resource_id, owner).ok();
        let recorded = self.record(operation_id, observed)?;
        match outcome {
            SwitchOutcome::NotAttempted(error) => Err(error),
            SwitchOutcome::Attempted(_) => Ok(recorded),
        }
    }

    /// Test-only crash simulation: stop at `fault` without recording anything.
    #[cfg(feature = "fault-injection")]
    pub fn inject_fault(&mut self, fault: Fault) {
        self.fault = Some(fault);
    }

    #[cfg(feature = "fault-injection")]
    fn fault(&mut self, point: Fault) -> Result<(), ExecutorError> {
        if self.fault == Some(point) {
            self.fault = None;
            return Err(ExecutorError::Unavailable);
        }
        Ok(())
    }

    #[cfg(not(feature = "fault-injection"))]
    #[inline(always)]
    fn fault(&mut self, _: Fault) -> Result<(), ExecutorError> {
        Ok(())
    }

    /// Records the executor's own current observation for an unresolved
    /// operation, e.g. after a restart. Never performs or repeats an effect.
    pub fn reconcile(&mut self, operation_id: &Id) -> Result<Operation, ExecutorError> {
        let operation = self
            .journal
            .status(operation_id)?
            .ok_or(ExecutorError::NotAdmitted)?;
        if !operation.state.is_unresolved() {
            return Ok(operation);
        }
        if operation.intent.resource_id == ols_resource()? {
            return self.reconcile_ols(operation_id, &operation.intent, operation.effect_attempted);
        }
        self.observe_and_record(operation_id, &operation.intent.resource_id)
    }

    fn observe_and_record(
        &mut self,
        operation_id: &Id,
        resource: &Id,
    ) -> Result<Operation, ExecutorError> {
        let owner = self.anchor.owner_uid;
        let observed = files::open_trusted_directory(&self.anchor.registry_dir, owner)
            .and_then(|directory| registry::observe(&directory, resource, owner))
            .ok();
        self.record(operation_id, observed)
    }

    fn record(
        &mut self,
        operation_id: &Id,
        observed: Option<registry::LiveObservation>,
    ) -> Result<Operation, ExecutorError> {
        let (generation, digest) = match &observed {
            Some(live) => (Some(&live.generation), Some(&live.digest)),
            None => (None, None),
        };
        Ok(self
            .journal
            .record_observation(operation_id, generation, digest)?)
    }

    /// An exact repeat (same operation, retry key and signed digests) is
    /// answered from the journal before anything live is computed, because
    /// the live generation may have moved on since it succeeded.
    fn replay_status(
        &self,
        request: &AdmissionRequest<'_>,
        (plan_digest, grant_digest): &(Sha256Digest, Sha256Digest),
    ) -> Result<Option<Operation>, ExecutorError> {
        match self.journal.status(&request.operation_id)? {
            Some(existing)
                if existing.intent.idempotency_key == request.idempotency_key
                    && &existing.intent.plan_digest == plan_digest
                    && &existing.intent.grant_digest == grant_digest =>
            {
                Ok(Some(existing))
            }
            Some(_) => Err(ExecutorError::ReplayDenied),
            None => Ok(None),
        }
    }

    /// W574 (D-095): a proxy site has no PHP, database, or WordPress, so
    /// the verbs that need them (capture, restore probe, update, eject,
    /// page cache) refuse it before intent.
    pub(crate) fn refuse_proxy_site(
        &self,
        site: &rustiron_contracts::approval::SiteId,
    ) -> Result<(), ExecutorError> {
        match self.journal.provision_for_site(site)? {
            Some(provision)
                if self
                    .journal
                    .proxy_facts(&provision.intent.operation_id)?
                    .is_some()
                    && self
                        .journal
                        .app_facts(&provision.intent.operation_id)?
                        .is_none() =>
            {
                Err(ExecutorError::PreconditionChanged)
            }
            _ => Ok(()),
        }
    }

    /// Read-only export of one provisioned site's ownership: the journal
    /// record, live account/label/database/unit facts and whether the active
    /// OLS generation serves it (with the vhost file's digest). Secrets are
    /// never read; nothing is changed.
    pub fn export_site(
        &self,
        site: &rustiron_contracts::approval::SiteId,
    ) -> Result<serde_json::Value, ExecutorError> {
        let provision = self
            .journal
            .provision_for_site(site)?
            .ok_or(ExecutorError::NotAdmitted)?;
        let layout = provision::SiteLayout::derive(site);
        let state = match provision.state {
            ProvisionState::Running => "running",
            ProvisionState::Succeeded => "succeeded",
            ProvisionState::Quarantined => "quarantined",
            ProvisionState::Adopted => "adopted",
            ProvisionState::Deleted => "deleted",
        };
        // W372: an adopted site names its re-adoption, the previous epoch
        // and the SHA-256 of the recorded facts.
        let readoption = match provision.state {
            ProvisionState::Adopted => self
                .journal
                .readoption_status(&provision.intent.operation_id)?
                .map(|row| {
                    serde_json::json!({
                        "operation_id": row.intent.operation_id.as_str(),
                        "previous_epoch": row.intent.previous_epoch.as_str(),
                        "evidence_sha256": row.intent.evidence_sha256.as_str(),
                        "facts_sha256": row.facts.as_deref().map(|facts| {
                            grant_digest(facts.as_bytes()).as_str().to_owned()
                        }),
                    })
                }),
            _ => None,
        };
        let provenance = match provision.state {
            ProvisionState::Adopted => "explicitly_adopted",
            _ => "created",
        };
        let adoption = self.journal.site_adoption(&provision.intent.operation_id)?;
        let uid = adoption
            .as_ref()
            .map(|adopted| adopted.uid)
            .or_else(|| journaled_uid(&provision));
        let quota_facts = match (self.journal.latest_quota_limits(site)?, adoption, uid) {
            // W534 (D-088): a signed quota change replaces the earlier
            // limits.
            (Some((block_hard_kib, inode_hard)), _, Some(uid)) => crate::quota::changed_facts(
                &mut crate::quota::SystemQuota,
                uid,
                crate::quota::QuotaLimits {
                    block_hard_kib,
                    inode_hard,
                },
            ),
            (_, Some(adopted), _) => crate::quota::adopted_facts(
                &mut crate::quota::SystemQuota,
                adopted.uid,
                crate::quota::QuotaLimits {
                    block_hard_kib: adopted.quota_kib,
                    inode_hard: adopted.quota_inodes,
                },
            ),
            _ => crate::quota::facts(&mut crate::quota::SystemQuota, &provision),
        };
        let ejected = self.journal.ejected_sites()?.contains(site);
        let ols = ols::open_include()
            .and_then(|include| {
                Ok((
                    ols::observe(&include)?,
                    if ejected {
                        ols::ejected_digest(&layout.account)
                    } else {
                        ols::vhost_digest(&include, &layout.account)?
                    },
                ))
            })
            .ok();
        Ok(serde_json::json!({
            "schema_version": 1,
            "kind": "rustiron_lab_site_export",
            "site_id": site.as_str(),
            "hostname": provision.intent.hostname.as_str(),
            "provenance": provenance,
            "readoption": readoption,
            "provision": {
                "operation_id": provision.intent.operation_id.as_str(),
                "state": state,
                "plan_digest": provision.intent.plan_digest.as_str(),
                "host_epoch": provision.intent.host_epoch.as_str(),
            },
            "ownership": provision::ownership_facts(&layout),
            "quota": quota_facts,
            "ols": ols.map(|((generation, digest), vhost)| serde_json::json!({
                "current_generation": generation.as_str(),
                "current_digest": digest.as_str(),
                "ejected": ejected,
                "vhost_file": if ejected {
                    format!("{}/{}/vhost.conf", ols::EJECTED_DIR, layout.account)
                } else {
                    format!("{}/generations/{}/{}.vhost", ols::INCLUDE_DIR, generation.as_str(), layout.account)
                },
                "vhost_sha256": vhost.as_ref().map(|d| d.as_str().to_owned()),
                "served": vhost.is_some(),
            })),
            "limitations": [
                "lab export with synthetic keys; an ejected site's vhost entry is still rendered by Rustiron's listener include until uninstall",
                "secrets are reported as present/absent only and must be recovered from the host",
                "adopted-site and parent OLS configuration are not included",
            ],
        }))
    }

    /// The provision recorded for a site id, if any; status only.
    pub fn provision_for_site(
        &self,
        site: &rustiron_contracts::approval::SiteId,
    ) -> Result<Option<Provision>, ExecutorError> {
        Ok(self.journal.provision_for_site(site)?)
    }

    /// W335 admin retire step (service stopped, after the account is
    /// removed): clear the quota the provision journaled for its uid. The
    /// uid and the limits come only from this site's journal record.
    pub fn retire_site_quota(
        &self,
        site: &rustiron_contracts::approval::SiteId,
    ) -> Result<serde_json::Value, ExecutorError> {
        let provision = self
            .journal
            .provision_for_site(site)?
            .ok_or(ExecutorError::NotAdmitted)?;
        // W372: an adopted site's uid is its adoption record.
        if let Some(adopted) = self.journal.site_adoption(&provision.intent.operation_id)? {
            return crate::quota::retire_adopted(&mut crate::quota::SystemQuota, site, adopted.uid);
        }
        crate::quota::retire(&mut crate::quota::SystemQuota, &provision)
    }

    /// Recorded provision status only.
    pub fn provision_status(&self, operation_id: &Id) -> Result<Option<Provision>, ExecutorError> {
        Ok(self.journal.provision_status(operation_id)?)
    }

    /// Quarantines a provision left running by a crash; infers no step outcome.
    pub fn quarantine_provision(&mut self, operation_id: &Id) -> Result<Provision, ExecutorError> {
        Ok(self.journal.quarantine_provision(operation_id)?)
    }

    /// D-103 (W778): the owned sites for `site_records`, as (site ID,
    /// hostname, adopted). One row more than the limit lets the caller refuse
    /// an oversized answer instead of cutting it short.
    pub fn owned_sites(&self) -> Result<Vec<(String, String, bool)>, ExecutorError> {
        self.journal
            .owned_sites(rustiron_contracts::MAX_INVENTORY_SITES + 1)
            .map_err(Into::into)
    }

    /// D-104 (W779): the closed host summary from the read-only observation.
    pub fn host_summary(&self) -> Result<rustiron_contracts::summary::HostSummary, ExecutorError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        crate::host_summary::project(&Self::observe(&self.anchor)?, now)
    }

    /// Self-attested receipt for a finished probe or capture, signed by the
    /// host receipt key when one is installed (W392). None when the id is absent.
    pub fn evidence(&self, operation_id: &Id) -> Result<Option<serde_json::Value>, ExecutorError> {
        let document = if let Some(probe) = self.probe_status(operation_id)? {
            let receipt = probe
                .receipt
                .as_deref()
                .and_then(|text| serde_json::from_str(text).ok())
                .ok_or(ExecutorError::NotAdmitted)?;
            crate::receipt::recovery_receipt(&probe, receipt)?
        } else if let Some(capture) = self.capture_status(operation_id)? {
            crate::receipt::capture_receipt(&capture)?
        } else {
            return Ok(None);
        };
        crate::receipt_key::sign(&self.anchor, document).map(Some)
    }

    /// Recorded status only; creates no history and grants nothing.
    pub fn status(&self, operation_id: &Id) -> Result<Option<Operation>, ExecutorError> {
        Ok(self.journal.status(operation_id)?)
    }

    /// W377: the enrolled host and epoch that a request was verified against
    /// must be the ones this journal was opened for. A policy re-enrolled
    /// while the executor keeps an older journal open is refused before
    /// intent as a journal identity mismatch, as the product backup verbs
    /// do, and never reaches the journal's replay refusal. W380: every
    /// signed verb runs this check right after its verification.
    pub(crate) fn check_enrolled_identity(
        &self,
        enrolled: &policy::Policy,
    ) -> Result<(), ExecutorError> {
        self.check_identity(&enrolled.host_id, &enrolled.host_epoch)
    }

    /// [`Self::check_enrolled_identity`] for a verified intent that carries
    /// the enrolled host and epoch (the fixture verb and `site_provision`).
    fn check_identity(&self, host_id: &Id, host_epoch: &Id) -> Result<(), ExecutorError> {
        if host_id != &self.identity.0 || host_epoch != &self.identity.1 {
            return Err(ExecutorError::IdentityMismatch);
        }
        Ok(())
    }

    /// Rechecks current enrollment and the rollback fence before a status read.
    pub(crate) fn authorize_status_peer(&self, peer_uid: u32) -> Result<(), ExecutorError> {
        let directory =
            files::open_trusted_directory(&self.anchor.policy_dir, self.anchor.owner_uid)?;
        let policy = policy::load(&directory, self.anchor.owner_uid)?.policy;
        if policy.requester_uid != peer_uid {
            return Err(ExecutorError::PeerDenied);
        }
        if (policy.host_id, policy.host_epoch) != self.identity {
            return Err(ExecutorError::IdentityMismatch);
        }
        let seen = mark::read(&self.anchor)?;
        mark::check(
            seen.as_ref(),
            &self.identity.0,
            &self.identity.1,
            self.journal.admission_count()?,
        )
    }
}

/// The process must actually be the anchor owner (root in the lab), with no
/// setuid mixture, and the journal directory must have trusted ancestry.
pub(crate) fn prepare(anchor: &TrustAnchor) -> Result<(Id, Id), ExecutorError> {
    let loaded = load_state_policy(anchor)?;
    Ok((loaded.policy.host_id, loaded.policy.host_epoch))
}

fn load_state_policy(anchor: &TrustAnchor) -> Result<policy::LoadedPolicy, ExecutorError> {
    let (uid, euid) = (rustix::process::getuid(), rustix::process::geteuid());
    if uid != euid || euid.as_raw() != anchor.owner_uid {
        return Err(ExecutorError::AccessDenied);
    }
    files::open_trusted_directory(&anchor.journal_dir, anchor.owner_uid)?;
    let policy_dir = files::open_trusted_directory(&anchor.policy_dir, anchor.owner_uid)?;
    policy::load(&policy_dir, anchor.owner_uid)
}

/// Signed fields an OLS intent carries besides the rendered target.
struct IntentBase {
    grant_id: Id,
    nonce: Id,
    /// Plan digest and complete canonical grant digest.
    digests: (Sha256Digest, Sha256Digest),
    predecessor: (Id, Sha256Digest),
    expires_at: Timestamp,
    compensation_valid_until: Timestamp,
}

pub(super) fn system_now() -> Option<Timestamp> {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();
    Timestamp::try_from(seconds).ok()
}

pub(super) fn grant_digest(grant: &[u8]) -> Sha256Digest {
    Sha256Digest::from_bytes(Sha256::digest(grant).into())
}

pub(crate) fn ols_resource() -> Result<Id, ExecutorError> {
    Id::try_from("ols_lab_listener".to_owned()).map_err(|_| ExecutorError::Unavailable)
}

/// After the reload: the parent OLS read must still be the reviewed one.
pub(crate) fn parent_unchanged(ols_policy: &crate::policy::OlsPolicy) -> Result<(), ExecutorError> {
    if ols::parent_reviewed(&ols_policy.parent_sha256)
        && ols::webadmin_closed(ols_policy.webadmin_port)
    {
        Ok(())
    } else {
        Err(ExecutorError::Drift)
    }
}

/// A snapshot revert of the whole guest rolls the journal and the admission
/// mark back together. That pair is not detected. Rotate the host epoch
/// after any such revert. Grant windows stay at most 3600 seconds.
pub const WHOLE_VM_REVERT_LIMIT: &str = "a whole-VM revert that rolls the journal and the admission mark back together is not detected; rotate the host epoch after any such revert; grant windows stay at most 3600 seconds";

/// Persist observed cleanup only; no host effects. Incomplete retries keep the block.
pub(crate) fn finish_probe_cleanup(
    journal: &mut FixtureJournal,
    existing: &Probe,
    cleanup: &restore::CleanupReport,
    now: Timestamp,
) -> Result<Probe, ExecutorError> {
    let state = cleanup.probe_state(false);
    if existing.state == ProbeState::CleanupIncomplete && state == ProbeState::CleanupIncomplete {
        return Ok(existing.clone());
    }
    // D-031 (W373): a product build records the product receipt schema.
    let schema = if cfg!(rustiron_profile = "product") {
        "rustiron-restore-probe/2"
    } else {
        "rustiron-lab-restore-probe/1"
    };
    let receipt = serde_json::json!({
        "receipt_schema": schema,
        "probe_account": existing.intent.probe_account,
        "admin_cleanup": true,
        "cleanup": cleanup.receipt(),
        "note": "probe interrupted or left resources; no check is claimed",
    });
    Ok(journal.finish_probe(
        &existing.intent.operation_id,
        state,
        &receipt.to_string(),
        now,
    )?)
}

/// W220: a reconcile step the helper refused (wrong peer, binding or
/// run-once) is surfaced as an error, not recorded as an unknown outcome;
/// any other failure is an observation failure (`Ok(false)`).
fn reconcile_step(result: Result<(), ExecutorError>) -> Result<bool, ExecutorError> {
    match result {
        Ok(()) => Ok(true),
        Err(
            refused @ (ExecutorError::PeerDenied
            | ExecutorError::BindingDenied
            | ExecutorError::ReplayDenied
            | ExecutorError::HelperUnreachable),
        ) => Err(refused),
        Err(_) => Ok(false),
    }
}
