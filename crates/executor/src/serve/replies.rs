//! W881 (item 120): the reply rows: how each journal row answers a status query and an admission.

use super::*;

/// The reply for one stored row.
pub(super) fn row_reply<Row: ReplyRow>(
    row: &Row,
    replay: bool,
    error: Option<ExecutorError>,
) -> SubmissionReply {
    SubmissionReply {
        schema_version: 1,
        operation_id: Some(row.operation_id().clone()),
        state: Some(row.outcome()),
        replay,
        error: error.map(|error| error.code().to_owned()),
        unclaimed_snapshot_id: row.unclaimed_snapshot_id(),
    }
}

/// The wire state of the stored row for `operation`, if it is this kind.
pub(super) fn stored_outcome<Row: ReplyRow>(
    executor: &Executor,
    operation: &Id,
) -> Result<Option<OutcomeState>, ExecutorError> {
    Ok(Row::stored(executor, operation)?.map(|row| row.outcome()))
}

/// W522: the state of an operation recorded as one step: a retirement
/// (D-080), a deletion (D-085), and the other one-step verbs.
pub(super) fn step_outcome(state: StepState) -> OutcomeState {
    match state {
        StepState::Intent => OutcomeState::Intent,
        StepState::Done => OutcomeState::Succeeded,
        StepState::Failed => OutcomeState::Failed,
    }
}

impl ReplyRow for Operation {
    fn operation_id(&self) -> &Id {
        &self.intent.operation_id
    }
    fn outcome(&self) -> OutcomeState {
        match self.state {
            RecordedState::Intent => OutcomeState::Intent,
            RecordedState::Succeeded => OutcomeState::Succeeded,
            RecordedState::Untouched => OutcomeState::Untouched,
            RecordedState::NeedsAttention => OutcomeState::NeedsAttention,
            RecordedState::Compensating => OutcomeState::Compensating,
            RecordedState::FailedCompensated => OutcomeState::FailedCompensated,
        }
    }
    fn stored(executor: &Executor, operation: &Id) -> Result<Option<Self>, ExecutorError> {
        executor.status(operation)
    }
}

/// Probes reuse the reply states: passed is succeeded; a failed probe left
/// nothing behind (untouched); leftover sandbox resources need attention.
impl ReplyRow for Probe {
    fn operation_id(&self) -> &Id {
        &self.intent.operation_id
    }
    fn outcome(&self) -> OutcomeState {
        match self.state {
            ProbeState::Running => OutcomeState::Intent,
            ProbeState::Passed => OutcomeState::Succeeded,
            ProbeState::Failed => OutcomeState::Untouched,
            ProbeState::CleanupIncomplete => OutcomeState::NeedsAttention,
        }
    }
    fn stored(executor: &Executor, operation: &Id) -> Result<Option<Self>, ExecutorError> {
        executor.probe_status(operation)
    }
}

/// A capture replies its recorded state. A failure at or after the snapshot
/// step stays running and reads as intent until `capture-reconcile`
/// resolves it by the operation tag. W381 (D-032): a recorded failure is
/// `failed`, never `untouched`. Recovery records `failed` after a write that
/// left store objects (W321, W376 cut 3), and the W366 settlement records it
/// with an unclaimed snapshot, which the reply then names.
impl ReplyRow for Capture {
    fn operation_id(&self) -> &Id {
        &self.intent.operation_id
    }
    fn outcome(&self) -> OutcomeState {
        match self.state {
            CaptureState::Running => OutcomeState::Intent,
            CaptureState::Succeeded => OutcomeState::Succeeded,
            CaptureState::Failed => OutcomeState::Failed,
        }
    }
    fn unclaimed_snapshot_id(&self) -> Option<String> {
        self.unclaimed_snapshot_id
            .clone()
            .filter(|_| self.state == CaptureState::Failed)
    }
    fn stored(executor: &Executor, operation: &Id) -> Result<Option<Self>, ExecutorError> {
        executor.capture_status(operation)
    }
}

/// W372: re-adoptions reuse the reply states: `verifying` is intent (not
/// settled), `adopted` succeeded, and `refused` untouched (nothing but the
/// row was recorded and nothing on the host changed).
impl ReplyRow for Readoption {
    fn operation_id(&self) -> &Id {
        &self.intent.operation_id
    }
    fn outcome(&self) -> OutcomeState {
        match self.state {
            ReadoptState::Verifying => OutcomeState::Intent,
            ReadoptState::Adopted => OutcomeState::Succeeded,
            ReadoptState::Refused => OutcomeState::Untouched,
        }
    }
    fn stored(executor: &Executor, operation: &Id) -> Result<Option<Self>, ExecutorError> {
        executor.readoption_status(operation)
    }
}

/// W462: an issuance is `intent` until observed, then `succeeded` when its
/// chain is installed, or `failed`.
pub(super) fn certificate_outcome(state: CertificateState) -> OutcomeState {
    match state {
        CertificateState::Intent => OutcomeState::Intent,
        CertificateState::Installed => OutcomeState::Succeeded,
        CertificateState::Failed => OutcomeState::Failed,
    }
}

impl ReplyRow for Certificate {
    fn operation_id(&self) -> &Id {
        &self.intent.operation_id
    }
    fn outcome(&self) -> OutcomeState {
        certificate_outcome(self.state)
    }
    fn stored(executor: &Executor, operation: &Id) -> Result<Option<Self>, ExecutorError> {
        executor.certificate_status(operation)
    }
}

/// A renewal answers status under its renewal id, with the issuance states.
impl ReplyRow for Renewal {
    fn operation_id(&self) -> &Id {
        &self.renewal_id
    }
    fn outcome(&self) -> OutcomeState {
        certificate_outcome(self.state)
    }
    fn stored(executor: &Executor, operation: &Id) -> Result<Option<Self>, ExecutorError> {
        executor.renewal_status(operation)
    }
}

/// W515: an update's state: open, done, or rolled back to its predecessor.
impl ReplyRow for SiteUpdate {
    fn operation_id(&self) -> &Id {
        &self.operation_id
    }
    fn outcome(&self) -> OutcomeState {
        match self.state {
            UpdateState::Intent => OutcomeState::Intent,
            UpdateState::Done => OutcomeState::Succeeded,
            UpdateState::RolledBack => OutcomeState::FailedCompensated,
        }
    }
    fn stored(executor: &Executor, operation: &Id) -> Result<Option<Self>, ExecutorError> {
        executor.update_status(operation)
    }
}

/// W598 (D-099): an `app_deploy` release's state: open, done, or rolled back.
impl ReplyRow for AppRelease {
    fn operation_id(&self) -> &Id {
        &self.operation_id
    }
    fn outcome(&self) -> OutcomeState {
        match self.state {
            AppReleaseState::Intent => OutcomeState::Intent,
            AppReleaseState::Done => OutcomeState::Succeeded,
            AppReleaseState::RolledBack => OutcomeState::FailedCompensated,
        }
    }
    fn stored(executor: &Executor, operation: &Id) -> Result<Option<Self>, ExecutorError> {
        executor.app_release_status(operation)
    }
}

/// W543: an open restore is `intent`, also after a failed step (the reply
/// then carries the step's error); a reverted one is `failed_compensated`.
impl ReplyRow for SiteRestore {
    fn operation_id(&self) -> &Id {
        &self.operation_id
    }
    fn outcome(&self) -> OutcomeState {
        match self.state {
            RestoreState::Intent => OutcomeState::Intent,
            RestoreState::Done => OutcomeState::Succeeded,
            RestoreState::Reverted => OutcomeState::FailedCompensated,
        }
    }
    fn stored(executor: &Executor, operation: &Id) -> Result<Option<Self>, ExecutorError> {
        executor.site_restore_status(operation)
    }
}

impl ReplyRow for CredentialRotation {
    fn operation_id(&self) -> &Id {
        &self.operation_id
    }
    fn outcome(&self) -> OutcomeState {
        match self.state {
            CredentialRotateState::Intent => OutcomeState::Intent,
            CredentialRotateState::Done => OutcomeState::Succeeded,
            CredentialRotateState::FailedCompensated => OutcomeState::FailedCompensated,
            CredentialRotateState::NeedsAttention => OutcomeState::NeedsAttention,
            CredentialRotateState::Failed => OutcomeState::Failed,
        }
    }
    fn stored(executor: &Executor, operation: &Id) -> Result<Option<Self>, ExecutorError> {
        executor.credential_rotation_status(operation)
    }
}

/// A quarantined provision is a known stop with resources kept. It is not
/// the uncertain `needs_attention` state used after an OLS activation fault.
impl ReplyRow for Provision {
    fn operation_id(&self) -> &Id {
        &self.intent.operation_id
    }
    fn outcome(&self) -> OutcomeState {
        match self.state {
            ProvisionState::Running => OutcomeState::Intent,
            ProvisionState::Succeeded => OutcomeState::Succeeded,
            ProvisionState::Quarantined => OutcomeState::Quarantined,
            ProvisionState::Adopted => OutcomeState::Succeeded,
            // D-085: the provision itself succeeded; a later deletion
            // has its own operation and status.
            ProvisionState::Deleted => OutcomeState::Succeeded,
        }
    }
    fn stored(executor: &Executor, operation: &Id) -> Result<Option<Self>, ExecutorError> {
        executor.provision_status(operation)
    }
}

/// The one-step rows: each replies [`step_outcome`] of its state.
macro_rules! step_rows {
    ($($row:ty => $status:ident),+ $(,)?) => {$(
        impl ReplyRow for $row {
            fn operation_id(&self) -> &Id {
                &self.operation_id
            }
            fn outcome(&self) -> OutcomeState {
                step_outcome(self.state)
            }
            fn stored(executor: &Executor, operation: &Id) -> Result<Option<Self>, ExecutorError> {
                executor.$status(operation)
            }
        }
    )+};
}

step_rows! {
    Retirement => retirement_status,
    Deletion => deletion_status,
    QuotaChange => quota_change_status,
    CloneScrubGrant => clone_scrub_status,
    DnsImport => dns_import_status,
    DnsChange => dns_change_status,
    AppLifecycle => app_lifecycle_status,
    ImportScrub => scrub_status,
}
