//! W848 (item 79): the helper verbs, which steps each verb may run, and the authorization of one admin request against the journal records.

use super::*;

/// The catalogue verbs whose steps the helper runs, as recorded in the
/// journal intent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verb {
    /// `site_provision`.
    SiteProvision,
    /// `config_activate`.
    ConfigActivate,
    /// `backup_capture`.
    BackupCapture,
    /// `restore_probe`.
    RestoreProbe,
    /// `site_eject`.
    SiteEject,
    /// `site_readopt` (W372): only the read-only observation.
    SiteReadopt,
    /// `certificate_issue` (W462): only its one issuance step.
    CertificateIssue,
    /// `site_update` (W516): its open step or its open rollback.
    SiteUpdate,
    /// `site_restore` (W543): the open step of its open attempt.
    SiteRestore,
    /// `dns_zone_import` (W563): its one import step; once done, the read
    /// of the zone it owns (W565).
    DnsZoneImport,
    /// `dns_change` (W565): its one change step.
    DnsChange,
    /// `app_deploy` (W598, D-099): its open release step.
    AppDeploy,
    /// `app_lifecycle` (W598, D-099): its one unit action.
    AppLifecycle,
    /// `site_credential_rotate` (W609, D-100): MariaDB password rotation & verify.
    SiteCredentialRotate,
}

/// Whether an operation of `verb` may ever request `step`: one step per
/// provision, probe and capture; activation and eject only the OLS
/// observation, test, reload and verify steps (W200), and the bootstrap
/// start and stop (W355).
pub fn step_allowed(verb: Verb, step: AdminStep) -> bool {
    use AdminStep as S;
    match verb {
        // W457 (D-057): an import provision's scrub runs under it.
        // W501 (D-078): a clone provision's scrub runs under it.
        Verb::SiteProvision => {
            matches!(
                step,
                S::ProvisionStep
                    | S::ImportScrub
                    | S::CloneScrub
                    | S::SiteRetire
                    | S::SiteDelete
                    | S::UpdateInventory
                    | S::SiteQuotaSet
            )
        }
        Verb::RestoreProbe => step == S::ProbeRun,
        Verb::BackupCapture => step == S::CaptureRun,
        Verb::SiteReadopt => step == S::ReadoptObserve,
        // W464: an issuance's own step, or a renewal under its grant; the
        // record decides which (`Record::Certificate` or `Record::Renewal`).
        Verb::CertificateIssue => matches!(step, S::CertificateIssue | S::CertificateRenew),
        Verb::SiteUpdate => matches!(step, S::UpdateStep | S::UpdateRollback),
        Verb::SiteRestore => step == S::RestoreStep,
        Verb::DnsZoneImport => matches!(step, S::DnsImport | S::DnsZoneRead),
        Verb::DnsChange => step == S::DnsChange,
        Verb::AppDeploy => matches!(step, S::AppDeployStep | S::AppCaddyActivate),
        Verb::AppLifecycle => step == S::AppLifecycle,
        Verb::SiteCredentialRotate => {
            matches!(step, S::SiteCredentialRotate | S::SiteCredentialVerify)
        }
        Verb::ConfigActivate => ols_step(step),
        // W387 (D-037): only an ejection stops or restores its site's PHP.
        Verb::SiteEject => ols_step(step) || matches!(step, S::EjectPhpStop | S::EjectPhpRestore),
    }
}

/// The steps that every OLS operation, activation or ejection, may ask for.
pub(super) fn ols_step(step: AdminStep) -> bool {
    use AdminStep as S;
    matches!(
        step,
        S::OlsPreflight
            | S::OlsConfigTest
            | S::OlsReload
            | S::OlsVerify
            | S::OlsStart
            | S::OlsStop
            | S::PageCacheInstall
            | S::PageCacheRemove
            | S::OlsBootstrapConfirm
    )
}

impl AdminRequest {
    /// [`AdminRequest::decode`], with anything else an `InvalidRequest`.
    pub fn parse(bytes: &[u8]) -> Result<Self, ExecutorError> {
        Self::decode(bytes).ok_or(ExecutorError::InvalidRequest)
    }
}

/// How often and how far apart [`reach`] looks for the helper socket: up
/// to 10 s for a helper that is starting or restarting.
pub const REACH_ATTEMPTS: u32 = 50;
/// See [`REACH_ATTEMPTS`].
pub const REACH_PAUSE: Duration = Duration::from_millis(200);

/// Asks the helper for the read-only server checks (W202). W361: the helper
/// unit is `Type=simple`, so a status run right after `systemctl start`
/// waits for the socket first.
pub fn ols_status(socket: &Path) -> Result<crate::ols::ServerChecks, ExecutorError> {
    reach(socket, REACH_ATTEMPTS, REACH_PAUSE)?;
    let wait = TIMEOUT;
    let mut stream = UnixStream::connect(socket).map_err(|_| ExecutorError::Unavailable)?;
    stream
        .set_read_timeout(Some(wait))
        .and_then(|()| stream.set_write_timeout(Some(wait)))
        .and_then(|()| stream.write_all(OLS_STATUS_REQUEST))
        .and_then(|()| stream.shutdown(std::net::Shutdown::Write))
        .map_err(|_| ExecutorError::Unavailable)?;
    let mut reply = String::new();
    std::io::Read::take(&mut stream, 1024)
        .read_to_string(&mut reply)
        .map_err(|_| ExecutorError::Unavailable)?;
    match parse_reply(&reply)? {
        Reply::Done(Some(payload)) => {
            crate::ols::ServerChecks::decode(&payload).ok_or(ExecutorError::Unavailable)
        }
        Reply::Done(None) => Err(ExecutorError::Unavailable),
        Reply::Refused(error) => Err(error),
    }
}

/// W372: asks the helper whether the derived site root exists, before a
/// provision's intent. Only `ok absent` is absent; anything else counts as
/// present, and an unreachable helper is an error.
pub fn site_root_present(
    socket: &Path,
    site: &rustiron_contracts::approval::SiteId,
) -> Result<bool, ExecutorError> {
    reach(socket, REACH_ATTEMPTS, REACH_PAUSE)?;
    let mut stream = UnixStream::connect(socket).map_err(|_| ExecutorError::HelperUnreachable)?;
    stream
        .set_read_timeout(Some(TIMEOUT))
        .and_then(|()| stream.set_write_timeout(Some(TIMEOUT)))
        .and_then(|()| stream.write_all(&site_root_request(site)))
        .and_then(|()| stream.shutdown(std::net::Shutdown::Write))
        .map_err(|_| ExecutorError::Unavailable)?;
    let mut reply = String::new();
    std::io::Read::take(&mut stream, 1024)
        .read_to_string(&mut reply)
        .map_err(|_| ExecutorError::Unavailable)?;
    match parse_reply(&reply)? {
        Reply::Done(Some(payload)) => Ok(payload != "absent"),
        Reply::Done(None) => Ok(true),
        Reply::Refused(error) => Err(error),
    }
}

/// The journal record a request names, as the helper reread it.
#[derive(Clone, Copy, Debug)]
pub enum Record<'a> {
    /// A site provision.
    Provision(&'a Provision),
    /// A restore probe.
    Probe(&'a Probe),
    /// A backup capture.
    Capture(&'a Capture),
    /// An OLS activation (W200).
    Ols(&'a Operation),
    /// An OLS operation that ejects the site, from its ejection row (W387).
    Ejection(&'a Operation, &'a rustiron_contracts::approval::SiteId),
    /// A re-adoption (W372).
    Readoption(&'a Readoption),
    /// A certificate issuance (W462).
    Certificate(&'a rustiron_journal::Certificate),
    /// A certificate renewal under its issuance's grant (W464).
    Renewal(&'a rustiron_journal::Renewal),
    /// A WordPress update (W516, D-084).
    Update(&'a rustiron_journal::SiteUpdate),
    /// A restore of a live site (W543, D-089).
    Restore(&'a rustiron_journal::SiteRestore),
    /// A zone import (W563, D-091).
    DnsImport(&'a rustiron_journal::DnsImport),
    /// A record change with its checked signed plan bytes (W565, D-091).
    DnsChange(&'a rustiron_journal::DnsChange, &'a [u8]),
    /// A modern app release deployment (W598, D-099).
    AppRelease(&'a rustiron_journal::AppRelease),
    /// A modern app lifecycle action (W598, D-099).
    AppLifecycle(&'a rustiron_journal::AppLifecycle),
    /// A per-site credential rotation (W609, D-100).
    CredentialRotation(&'a rustiron_journal::CredentialRotation),
}

/// One authorized step with every target derived from the journal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdminAction {
    /// The step to run.
    pub step: AdminStep,
    /// Site or probe account the step acts on.
    pub account: String,
    /// Owned root the step acts on.
    pub root: PathBuf,
}

/// Decides one request from the peer and the reread journal record.
///
/// The peer must be the enrolled executor UID. The record must belong to the
/// request, its verb must allow the step, and the step must match the
/// journal's current unfinished work:
/// - provision: only `provision_step`, while the last step is `Intent`;
/// - probe: only `probe_run` while `Running`;
/// - capture: only `capture_run` while `Running`.
///
/// Probe and capture keep no per-step rows; the helper also refuses a second
/// run of one operation for its own lifetime (see [`Helper`]).
pub fn authorize(
    peer_uid: u32,
    executor_uid: u32,
    request: &AdminRequest,
    record: Record<'_>,
) -> Result<AdminAction, ExecutorError> {
    if peer_uid != executor_uid {
        return Err(ExecutorError::PeerDenied);
    }
    let denied = ExecutorError::BindingDenied;
    let step = request.step;
    let (operation_id, verb, current, account, root) = match record {
        Record::Provision(provision) => {
            let layout = SiteLayout::derive(&provision.intent.site_id);
            // W457: a scrub runs only on an ended provision; the open scrub
            // itself is checked against the import when it runs (W459).
            let current = if step == AdminStep::SiteRetire {
                provision.state == ProvisionState::Quarantined
            } else if step == AdminStep::SiteDelete {
                // W522 (D-085): the journal marked the site deleted.
                provision.state == ProvisionState::Deleted
            } else if matches!(step, AdminStep::UpdateInventory | AdminStep::SiteQuotaSet) {
                // W530 (D-087): any site the journal owns; read only.
                // W535 (D-088): its open quota change is checked when the
                // step runs.
                provision.state.is_owned()
            } else if matches!(step, AdminStep::ImportScrub | AdminStep::CloneScrub) {
                matches!(
                    provision.state,
                    ProvisionState::Quarantined | ProvisionState::Succeeded
                )
            } else {
                provision.state == ProvisionState::Running
                    && provision
                        .steps
                        .last()
                        .is_some_and(|last| last.state == StepState::Intent)
            };
            (
                &provision.intent.operation_id,
                Verb::SiteProvision,
                current,
                layout.account,
                layout.root,
            )
        }
        Record::Probe(probe) => {
            let account = probe.intent.probe_account.clone();
            let current = probe.state == ProbeState::Running;
            let root = Path::new(restore::BASE).join(&account);
            (
                &probe.intent.operation_id,
                Verb::RestoreProbe,
                current,
                account,
                root,
            )
        }
        Record::Capture(capture) => {
            let layout = SiteLayout::derive(&capture.intent.site_id);
            let current = capture.state == CaptureState::Running;
            (
                &capture.intent.operation_id,
                Verb::BackupCapture,
                current,
                layout.account,
                layout.root,
            )
        }
        Record::Ols(operation) => (
            &operation.intent.operation_id,
            Verb::ConfigActivate,
            ols_step_current(operation, step),
            operation.intent.resource_id.as_str().to_owned(),
            PathBuf::from(crate::ols::INCLUDE_DIR),
        ),
        Record::Ejection(operation, _) => (
            &operation.intent.operation_id,
            Verb::SiteEject,
            ols_step_current(operation, step),
            operation.intent.resource_id.as_str().to_owned(),
            PathBuf::from(crate::ols::INCLUDE_DIR),
        ),
        // W372: only while the re-adoption is `verifying`; a settled one
        // is never observed again.
        Record::Readoption(row) => {
            let current = row.state == ReadoptState::Verifying;
            let (account, root) = match &row.intent.site {
                Some((site, _)) => {
                    let layout = SiteLayout::derive(site);
                    (layout.account, layout.root)
                }
                None => (
                    "ols_lab_listener".to_owned(),
                    PathBuf::from(crate::ols::INCLUDE_DIR),
                ),
            };
            (
                &row.intent.operation_id,
                Verb::SiteReadopt,
                current,
                account,
                root,
            )
        }
        // W464: only while the renewal is open.
        Record::Renewal(row) => {
            let layout = SiteLayout::derive(&row.target.site_id);
            (
                &row.renewal_id,
                Verb::CertificateIssue,
                row.state == rustiron_journal::CertificateState::Intent,
                layout.account,
                layout.root,
            )
        }
        // W516: the step only while the journal's last step is open and no
        // rollback began; the rollback only while it is open.
        Record::Update(row) => {
            let layout = SiteLayout::derive(&row.site_id);
            let open = row.state == rustiron_journal::UpdateState::Intent;
            let current = match step {
                AdminStep::UpdateStep => {
                    open && row.rollback.is_none()
                        && row
                            .steps
                            .last()
                            .is_some_and(|last| last.state == StepState::Intent)
                }
                AdminStep::UpdateRollback => open && row.rollback == Some(StepState::Intent),
                _ => false,
            };
            (
                &row.operation_id,
                Verb::SiteUpdate,
                current,
                layout.account,
                layout.root,
            )
        }
        // W543: only the open step of the restore's open attempt.
        Record::Restore(row) => {
            let layout = SiteLayout::derive(&row.site_id);
            let current = row.state == rustiron_journal::RestoreState::Intent
                && row.current().is_some_and(|attempt| {
                    attempt.state == StepState::Intent
                        && attempt
                            .steps
                            .last()
                            .is_some_and(|last| last.state == StepState::Intent)
                });
            (
                &row.operation_id,
                Verb::SiteRestore,
                current,
                layout.account,
                layout.root,
            )
        }
        // W563: only while the import is open. It acts on PowerDNS's own
        // database as the `pdns` user, never on a site.
        // W565: the read of the zone only once the import is done.
        Record::DnsImport(row) => (
            &row.operation_id,
            Verb::DnsZoneImport,
            match step {
                AdminStep::DnsZoneRead => row.state == StepState::Done,
                _ => row.state == StepState::Intent,
            },
            crate::dns::PDNS_USER.to_owned(),
            PathBuf::from(crate::dns::PDNS_STATE_DIR),
        ),
        // W565: only while the change is open.
        Record::DnsChange(row, _) => (
            &row.operation_id,
            Verb::DnsChange,
            row.state == StepState::Intent,
            crate::dns::PDNS_USER.to_owned(),
            PathBuf::from(crate::dns::PDNS_STATE_DIR),
        ),
        // W598 (D-099) & W659 (D-102): `AppDeployStep` while its last step is
        // open; `AppCaddyActivate` while the release is open and `Health` is done.
        Record::AppRelease(row) => {
            let layout = SiteLayout::derive(&row.site_id);
            let current = match step {
                AdminStep::AppDeployStep => {
                    row.state == rustiron_journal::AppReleaseState::Intent
                        && row
                            .steps
                            .last()
                            .is_some_and(|last| last.state == StepState::Intent)
                }
                AdminStep::AppCaddyActivate => {
                    row.state == rustiron_journal::AppReleaseState::Intent
                        && row.steps.iter().any(|s| {
                            s.step == rustiron_journal::AppReleaseStep::Health
                                && s.state == StepState::Done
                        })
                }
                _ => false,
            };
            (
                &row.operation_id,
                Verb::AppDeploy,
                current,
                layout.account,
                layout.root,
            )
        }
        // W598 (D-099): only while the lifecycle operation is open.
        Record::AppLifecycle(row) => {
            let layout = SiteLayout::derive(&row.site_id);
            (
                &row.operation_id,
                Verb::AppLifecycle,
                row.state == StepState::Intent,
                layout.account,
                layout.root,
            )
        }
        // W609 (D-100): rotation runs only in `intent`; read-only verify runs
        // while `intent` or `needs_attention` (for operator reconciliation).
        Record::CredentialRotation(row) => {
            let layout = SiteLayout::derive(&row.site_id);
            let current = match step {
                AdminStep::SiteCredentialRotate => {
                    row.state == rustiron_journal::CredentialRotateState::Intent
                }
                AdminStep::SiteCredentialVerify => row.state.is_open(),
                _ => false,
            };
            (
                &row.operation_id,
                Verb::SiteCredentialRotate,
                current,
                layout.account,
                layout.root,
            )
        }
        // W462: only while the issuance is open.
        Record::Certificate(row) => {
            let layout = SiteLayout::derive(&row.intent.site_id);
            (
                &row.intent.operation_id,
                Verb::CertificateIssue,
                row.state == rustiron_journal::CertificateState::Intent,
                layout.account,
                layout.root,
            )
        }
    };
    if operation_id != &request.operation_id || !step_allowed(verb, step) || !current {
        return Err(denied);
    }
    Ok(AdminAction {
        step,
        account,
        root,
    })
}

/// Whether the journal state of an OLS operation is the one `step` belongs
/// to: the preflight only before the effect mark; the config test only
/// after it; reload and verify after it, during the one compensation, or for
/// the reconcile of an attempted operation left `needs_attention` (both then
/// only on the predecessor, checked when the step runs).
///
/// W355: an operation whose journaled predecessor is the bootstrap
/// generation never reloads. It may start after the effect mark, verify only
/// its target, and stop only during its one compensation. No other
/// operation may start or stop. The bootstrap facts are checked when the
/// step runs.
///
/// W382 (D-033): only a bootstrap operation may ask for the read-only
/// bootstrap confirmation, and only while it is unresolved (`intent`,
/// `needs_attention` or `compensating`), for `reconcile`.
pub fn ols_step_current(operation: &Operation, step: AdminStep) -> bool {
    let attempted = operation.state == RecordedState::Intent && operation.effect_attempted;
    let reconcile = operation.state == RecordedState::NeedsAttention && operation.effect_attempted;
    let compensating = operation.state == RecordedState::Compensating;
    let bootstrap = crate::ols::is_bootstrap_predecessor(
        &operation.intent.predecessor_generation,
        &operation.intent.predecessor_digest,
    );
    match step {
        AdminStep::OlsPreflight => {
            operation.state == RecordedState::Intent && !operation.effect_attempted
        }
        AdminStep::OlsConfigTest => attempted,
        AdminStep::OlsReload => !bootstrap && (attempted || reconcile || compensating),
        AdminStep::OlsVerify if bootstrap => attempted,
        AdminStep::OlsVerify => attempted || reconcile || compensating,
        AdminStep::OlsStart => bootstrap && attempted,
        AdminStep::OlsStop => bootstrap && compensating,
        AdminStep::OlsBootstrapConfirm => bootstrap && operation.state.is_unresolved(),
        // W368: only while the activation itself runs, never in a reconcile
        // or compensation, and never for a bootstrap. The journaled opt-in
        // is required when the step runs.
        AdminStep::PageCacheInstall => !bootstrap && attempted,
        // W370: after the verified target of an opt-out, or after the one
        // compensating restore of any page-cache change; never in a
        // reconcile and never for a bootstrap. The journaled change is
        // required when the step runs.
        AdminStep::PageCacheRemove => !bootstrap && (attempted || compensating),
        // W387 (D-037): the stop only while the ejection runs after its
        // effect mark; the restore in the states of the predecessor reload
        // (the reconcile of an attempted ejection, its one compensation).
        // The step itself requires the target or the predecessor live.
        AdminStep::EjectPhpStop => !bootstrap && attempted,
        AdminStep::EjectPhpRestore => !bootstrap && (attempted || reconcile || compensating),
        _ => false,
    }
}

/// Picks the single record an operation id names; none or several is refused.
pub fn single_record(records: &OperationRecords) -> Result<Record<'_>, ExecutorError> {
    // W372: an adopted site's provision row shares its re-adoption's id.
    let adopted = records.provision.as_ref().is_some_and(|provision| {
        provision.state == ProvisionState::Adopted
            && records
                .readoption
                .as_ref()
                .is_some_and(|row| row.intent.operation_id == provision.intent.operation_id)
    });
    let provision = records.provision.as_ref().filter(|_| !adopted);
    // W871 (item 113): an operation id names exactly one record; every kind below
    // checks only what is particular to it.
    let present = [
        provision.is_some(),
        records.probe.is_some(),
        records.capture.is_some(),
        records.operation.is_some(),
        records.readoption.is_some(),
        records.certificate.is_some(),
        records.renewal.is_some(),
        records.site_update.is_some(),
        records.site_restore.is_some(),
        records.dns_import.is_some(),
        records.dns_change.is_some(),
        records.app_lifecycle.is_some(),
        records.app_release.is_some(),
        records.credential_rotation.is_some(),
    ];
    if present.iter().filter(|kind| **kind).count() != 1 {
        return Err(ExecutorError::BindingDenied);
    }
    if let Some(rotation) = &records.credential_rotation {
        return Ok(Record::CredentialRotation(rotation));
    }
    if let Some(release) = &records.app_release {
        return Ok(Record::AppRelease(release));
    }
    if let Some(lifecycle) = &records.app_lifecycle {
        return Ok(Record::AppLifecycle(lifecycle));
    }
    if let Some(change) = &records.dns_change {
        // W565: a change's operation names no other record, and its plan
        // bytes must be stored.
        let plan = records
            .dns_change_plan
            .as_deref()
            .ok_or(ExecutorError::BindingDenied)?;
        return Ok(Record::DnsChange(change, plan));
    }
    if let Some(import) = &records.dns_import {
        // W563: a zone import's operation names no other record.
        return Ok(Record::DnsImport(import));
    }
    if let Some(restore) = &records.site_restore {
        // W543: a restore's operation names no other record.
        return Ok(Record::Restore(restore));
    }
    if let Some(update) = &records.site_update {
        // W516: an update's operation names no other record.
        return Ok(Record::Update(update));
    }
    if let Some(renewal) = &records.renewal {
        // W464: a renewal id names no other record.
        return Ok(Record::Renewal(renewal));
    }
    if let Some(certificate) = &records.certificate {
        // W462: a certificate id names no other record.
        return Ok(Record::Certificate(certificate));
    }
    if records.static_ejection.is_some()
        && (records.operation.is_none() || records.ejection.is_none())
    {
        return Err(ExecutorError::BindingDenied);
    }
    match (
        provision,
        &records.probe,
        &records.capture,
        &records.operation,
        &records.readoption,
    ) {
        (Some(provision), None, None, None, None) => Ok(Record::Provision(provision)),
        (None, Some(probe), None, None, None) => Ok(Record::Probe(probe)),
        (None, None, Some(capture), None, None) => Ok(Record::Capture(capture)),
        (None, None, None, Some(operation), None) => Ok(match &records.ejection {
            Some(site) => Record::Ejection(operation, site),
            None => Record::Ols(operation),
        }),
        (None, None, None, None, Some(row)) => Ok(Record::Readoption(row)),
        _ => Err(ExecutorError::BindingDenied),
    }
}

/// The allocation the executor journaled before the effect, from the current
/// step's resource text (`uid=` or `level=s0:c`).
pub(super) fn planned(record: Record<'_>, key: &str) -> Result<u32, ExecutorError> {
    let Record::Provision(provision) = record else {
        return Err(ExecutorError::BindingDenied);
    };
    let resource = provision.steps.last().map(|last| last.resource.clone());
    match provision::recorded_numbers(&resource.into_iter().collect::<Vec<_>>(), key)[..] {
        [number] => Ok(number),
        _ => Err(ExecutorError::BindingDenied),
    }
}

/// W335/W341: the quota for the current provision step. The Directories
/// step uses the plan journaled in its intent. Policy limits must equal the
/// policy enrolled now; signed plan limits must be at most its cap. A
/// missing, malformed or no longer permitted plan is refused. Other steps
/// never touch the quota.
pub(crate) fn journaled_quota(
    last: &rustiron_journal::StepRecord,
    enrolled: Option<crate::quota::QuotaLimits>,
) -> Result<crate::quota::QuotaPlan, ExecutorError> {
    use crate::quota::{QuotaPlan, RecordedQuota};
    if last.step != ProvisionStep::Directories {
        return Ok(QuotaPlan::NotEnforced);
    }
    match RecordedQuota::parse(&last.resource) {
        RecordedQuota::Plan(intent) if intent.permitted_by(enrolled) => Ok(intent.plan),
        _ => Err(ExecutorError::BindingDenied),
    }
}
