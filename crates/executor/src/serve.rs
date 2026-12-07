//! Unix-socket front end: frames are read concurrently (bounded in total and
//! per peer UID, W184), then processed one at a time by the single thread
//! that owns the executor, so the journal keeps exactly one writer.
//!
//! The requester is the kernel-reported peer UID; the executor's policy decides
//! whether that UID is enrolled. Socket permissions only limit who can connect.

use std::{
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::Path,
    sync::{Arc, Mutex, mpsc},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use rustiron_contracts::{
    ErrorCode, Id, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, Timestamp,
    approval::{
        PlanKind, PreparedPlan, ProductBackupPlan, ProductBackupTarget, StandingCapturePlan,
    },
    execution::{
        OutcomeState, StatusQuery, SubmissionReply, decode_evidence_query, decode_status_query,
        decode_submission, status_query_request_id,
    },
    local::{self, DEADLINE},
};
use rustiron_journal::{
    Admitted, AppLifecycle, AppRelease, AppReleaseState, Capture, CaptureState, Certificate,
    CertificateState, CloneScrubGrant, CredentialRotateState, CredentialRotation, Deletion,
    DnsChange, DnsImport, ImportScrub, Operation, Probe, ProbeState, Provision, ProvisionState,
    QuotaChange, ReadoptState, Readoption, RecordedState, Renewal, RestoreState, Retirement,
    SiteRestore, SiteUpdate, StepState, UpdateState,
};

use crate::{AdmissionRequest, Executor, ExecutorError, files};

mod replies;

// Items moved into the phase modules keep their old paths.
use replies::{row_reply, stored_outcome};

/// Binds a fresh socket in a trusted directory; never removes an existing entry.
/// The socket is mode 0660 with the process's group, so only members of the
/// service's requester group can connect (connection is not authority: the
/// enrolled peer UID check in [`handle`] still decides).
pub fn bind(path: &Path, owner: u32) -> Result<UnixListener, ExecutorError> {
    let parent = path.parent().ok_or(ExecutorError::AccessDenied)?;
    files::open_traversable_directory(parent, owner)?;
    let listener = UnixListener::bind(path).map_err(|_| ExecutorError::Unavailable)?;
    if std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660)).is_err() {
        let _ = std::fs::remove_file(path);
        return Err(ExecutorError::Unavailable);
    }
    Ok(listener)
}

/// Bounds on connections whose request frame is still being read.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Connections being read at once, across all peers.
    pub total: usize,
    /// Connections being read at once from one peer UID.
    pub per_peer: usize,
}

/// Default limits: an idle peer can hold at most `per_peer` read slots for
/// one deadline each; `total` stays safely within systemd `TasksMax=16`
/// alongside the accept, processor, and bounded reply threads.
pub const LIMITS: Limits = Limits {
    total: 8,
    per_peer: 4,
};

/// Maximum concurrent asynchronous reply threads; excess replies fall back to
/// inline short-timeout writes so thread creation can never exceed `TasksMax`.
const MAX_REPLY_THREADS: usize = 4;

/// How long a refusal or reply written from the accept loop may take.
const REFUSAL_DEADLINE: Duration = Duration::from_millis(100);

#[derive(Default)]
struct Slots {
    total: usize,
    per_peer: std::collections::HashMap<u32, usize>,
}

impl Slots {
    fn take(&mut self, limits: Limits, uid: u32) -> bool {
        let peer = self.per_peer.entry(uid).or_insert(0);
        if self.total >= limits.total || *peer >= limits.per_peer {
            return false;
        }
        *peer += 1;
        self.total += 1;
        true
    }

    fn release(&mut self, uid: u32) {
        if let Some(peer) = self.per_peer.get_mut(&uid) {
            *peer -= 1;
            if *peer == 0 {
                self.per_peer.remove(&uid);
            }
        }
        self.total -= 1;
    }
}

struct SlotGuard {
    slots: Arc<Mutex<Slots>>,
    uid: u32,
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        if let Ok(mut slots) = self.slots.lock() {
            slots.release(self.uid);
        }
    }
}

struct Pending {
    stream: UnixStream,
    uid: u32,
    frame: Result<Vec<u8>, ErrorCode>,
    slot: SlotGuard,
}

/// W464: how often the executor looks for due certificate renewals.
const RENEW_TICK: std::time::Duration = std::time::Duration::from_secs(600);

/// Serves connections with [`LIMITS`].
pub fn serve(executor: &mut Executor, listener: &UnixListener) -> Result<(), ExecutorError> {
    serve_with(executor, listener, LIMITS)
}

/// Accepts connections and reads each frame on its own thread under the
/// limits; a connection over a limit is refused with `UNAVAILABLE` at once.
/// Complete frames are processed in arrival order by one thread holding the
/// only `&mut Executor`, so admission and the journal are unchanged.
pub fn serve_with(
    executor: &mut Executor,
    listener: &UnixListener,
    limits: Limits,
) -> Result<(), ExecutorError> {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct ReplyPermit(Arc<AtomicUsize>);
    impl Drop for ReplyPermit {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }

    let slots = Arc::new(Mutex::new(Slots::default()));
    let replies = Arc::new(AtomicUsize::new(0));
    let (queue, frames) = mpsc::sync_channel::<Pending>(limits.total.max(1));
    std::thread::scope(|scope| {
        scope.spawn(move || {
            // W464 (D-060): between requests, the one thread holding the
            // executor renews due certificates, first a minute after start
            // and then every RENEW_TICK.
            let mut next_renewal = Instant::now() + std::time::Duration::from_secs(60);
            loop {
                match frames.recv_timeout(std::time::Duration::from_secs(60)) {
                    Ok(pending) => {
                        let bytes = reply_bytes(executor, pending.uid, pending.frame);
                        let mut stream = pending.stream;
                        drop(pending.slot);
                        let permit = replies
                            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                                (n < MAX_REPLY_THREADS).then_some(n + 1)
                            })
                            .ok()
                            .map(|_| ReplyPermit(Arc::clone(&replies)));
                        if let Some(permit) = permit {
                            let spawned = std::thread::Builder::new()
                                .name("executor-reply".into())
                                .spawn(move || {
                                    let _permit = permit;
                                    send(&mut stream, bytes, Instant::now() + DEADLINE)
                                });
                            if spawned.is_err() {
                                // `permit` and `stream` were moved and dropped on spawn failure.
                            }
                        } else {
                            let _ = send(&mut stream, bytes, Instant::now() + REFUSAL_DEADLINE);
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
                if Instant::now() >= next_renewal {
                    if let Err(error) = executor.renew_due() {
                        eprintln!(
                            "{}",
                            serde_json::json!({"scope": "certificate_renew", "error": error.code()})
                        );
                    }
                    next_renewal = Instant::now() + RENEW_TICK;
                }
            }
        });
        let result = loop {
            let stream = match listener.accept() {
                Ok((stream, _)) => stream,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::Interrupted
                            | std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                Err(error)
                    if matches!(
                        error.raw_os_error(),
                        Some(code)
                            if code == rustix::io::Errno::MFILE.raw_os_error()
                                || code == rustix::io::Errno::NFILE.raw_os_error()
                    ) =>
                {
                    std::thread::sleep(Duration::from_millis(25));
                    continue;
                }
                Err(_) => break Err(ExecutorError::Unavailable),
            };
            dispatch(stream, limits, &slots, &queue);
        };
        drop(queue);
        result
    })
}

fn dispatch(
    mut stream: UnixStream,
    limits: Limits,
    slots: &Arc<Mutex<Slots>>,
    queue: &mpsc::SyncSender<Pending>,
) {
    let Ok(peer) = rustix::net::sockopt::socket_peercred(&stream) else {
        refuse(&mut stream, ExecutorError::PeerDenied);
        return;
    };
    let uid = peer.uid.as_raw();
    let taken = slots.lock().is_ok_and(|mut slots| slots.take(limits, uid));
    if !taken {
        refuse(&mut stream, ExecutorError::Unavailable);
        return;
    }
    let slot = SlotGuard {
        slots: Arc::clone(slots),
        uid,
    };
    let queue = queue.clone();
    let spawned = std::thread::Builder::new()
        .name("executor-read".into())
        .spawn(move || {
            let frame = local::read_frame(
                &mut stream,
                MAX_REQUEST_BYTES,
                ErrorCode::RequestTooLarge,
                Instant::now() + DEADLINE,
            );
            if let Err(mpsc::TrySendError::Full(mut pending)) = queue.try_send(Pending {
                stream,
                uid,
                frame,
                slot,
            }) {
                refuse(&mut pending.stream, ExecutorError::Unavailable);
            }
        });
    if spawned.is_err() {
        // `slot` was moved into the closure and dropped, freeing the slot;
        // `stream` was also moved and closed cleanly.
    }
}

fn refuse(stream: &mut UnixStream, error: ExecutorError) {
    if let Ok(bytes) = serde_json::to_vec(&error_reply(None, error)) {
        send(stream, Some(bytes), Instant::now() + REFUSAL_DEADLINE);
    }
    // Discard what the client already sent, without waiting, so closing does
    // not reset the connection before the refusal is read. A client that
    // writes later may see a reset instead, which is still a refusal.
    if stream.set_nonblocking(true).is_ok() {
        let mut sink = [0_u8; 8192];
        let mut left = MAX_REQUEST_BYTES + 4;
        while left > 0 {
            match std::io::Read::read(stream, &mut sink) {
                Ok(0) | Err(_) => break,
                Ok(read) => left = left.saturating_sub(read),
            }
        }
    }
}

fn send(stream: &mut UnixStream, bytes: Option<Vec<u8>>, deadline: Instant) -> bool {
    bytes.is_some_and(|bytes| {
        local::write_frame(
            stream,
            &bytes,
            MAX_RESPONSE_BYTES,
            ErrorCode::ResponseTooLarge,
            deadline,
        )
        .is_ok()
    })
}

/// Handles one framed submission on the calling thread; false means no
/// complete reply was delivered.
pub fn handle(executor: &mut Executor, mut stream: UnixStream) -> bool {
    let deadline = Instant::now() + DEADLINE;
    let bytes = match rustix::net::sockopt::socket_peercred(&stream) {
        Ok(peer) => {
            let frame = local::read_frame(
                &mut stream,
                MAX_REQUEST_BYTES,
                ErrorCode::RequestTooLarge,
                deadline,
            );
            reply_bytes(executor, peer.uid.as_raw(), frame)
        }
        Err(_) => serde_json::to_vec(&error_reply(None, ExecutorError::PeerDenied)).ok(),
    };
    // The request had its own deadline; the reply gets a fresh one, since a
    // provision runs for many seconds between reading and replying.
    send(&mut stream, bytes, Instant::now() + DEADLINE)
}

/// The reply for one read frame (or its read error), from the processor.
fn reply_bytes(
    executor: &mut Executor,
    peer_uid: u32,
    frame: Result<Vec<u8>, ErrorCode>,
) -> Option<Vec<u8>> {
    let Ok(frame) = frame else {
        return serde_json::to_vec(&error_reply(None, ExecutorError::InvalidRequest)).ok();
    };
    match rustiron_contracts::draft::peek_method(&frame).as_deref() {
        Some("operation_status") => match decode_status_query(&frame) {
            Ok(query) => serde_json::to_vec(&status_query(executor, peer_uid, query)),
            Err(error) => match status_query_request_id(&frame) {
                Ok(request_id) => serde_json::to_vec(&serde_json::json!({
                    "schema_version": 1, "request_id": request_id, "status": "error",
                    "data": null, "error": error.api_error(),
                })),
                Err(_) => serde_json::to_vec(&process(executor, &frame, peer_uid)),
            },
        },
        Some("evidence_export") => match decode_evidence_query(&frame) {
            Ok(query) => serde_json::to_vec(&evidence_query(executor, peer_uid, query)),
            Err(_) => serde_json::to_vec(&process(executor, &frame, peer_uid)),
        },
        Some("site_records") => {
            match rustiron_contracts::execution::decode_site_records_query(&frame) {
                Ok(query) => serde_json::to_vec(&site_records_query(executor, peer_uid, query)),
                Err(_) => serde_json::to_vec(&process(executor, &frame, peer_uid)),
            }
        }
        Some("host_summary") => {
            match rustiron_contracts::summary::decode_host_summary_query(&frame) {
                Ok(query) => return host_summary_reply_bytes(executor, peer_uid, query),
                Err(_) => serde_json::to_vec(&process(executor, &frame, peer_uid)),
            }
        }
        _ => serde_json::to_vec(&process(executor, &frame, peer_uid)),
    }
    .ok()
}

fn process(executor: &mut Executor, frame: &[u8], peer_uid: u32) -> SubmissionReply {
    let Ok(submission) = decode_submission(frame) else {
        return error_reply(None, ExecutorError::InvalidRequest);
    };
    let operation_id = submission.operation_id.clone();
    // W686: one admission request; each plan kind below decides which verb receives it.
    let request = AdmissionRequest {
        peer_uid,
        plan: submission.plan,
        grant: submission.grant,
        signature: submission.signature.as_bytes(),
        operation_id: submission.operation_id,
        idempotency_key: submission.idempotency_key,
        now: system_time(),
    };
    match route(submission.plan) {
        Route::SiteClone => {
            // W499 (D-078): the clone needs the product store; a lab build
            // stops every clone before intent.
            if !cfg!(rustiron_profile = "product") {
                let error = executor
                    .preflight_site_clone(&request)
                    .err()
                    .unwrap_or(ExecutorError::NotAdmitted);
                return error_reply(Some(operation_id), error);
            }
            admission_reply(
                executor.site_clone(&request),
                executor,
                peer_uid,
                &operation_id,
            )
        }
        Route::StandingCapture => admission_reply(
            executor.product_standing_capture(&request),
            executor,
            peer_uid,
            &operation_id,
        ),
        Route::ProductCapture => admission_reply(
            executor.product_backup_capture(&request),
            executor,
            peer_uid,
            &operation_id,
        ),
        Route::ProductProbe => admission_reply(
            executor.product_restore_probe(&request),
            executor,
            peer_uid,
            &operation_id,
        ),
        Route::Probe => admission_reply(
            executor.restore_probe(&request),
            executor,
            peer_uid,
            &operation_id,
        ),
        Route::Capture => admission_reply(
            executor.backup_capture(&request),
            executor,
            peer_uid,
            &operation_id,
        ),
        Route::Readopt => admission_reply(
            executor.readopt(&request),
            executor,
            peer_uid,
            &operation_id,
        ),
        Route::Eject => admission_reply(
            executor.eject_site(&request),
            executor,
            peer_uid,
            &operation_id,
        ),
        Route::Ols => admission_reply(
            executor.activate_ols(&request),
            executor,
            peer_uid,
            &operation_id,
        ),
        Route::Certificate => admission_reply(
            executor.certificate(&request),
            executor,
            peer_uid,
            &operation_id,
        ),
        Route::SiteUpdate => admission_reply(
            executor.update_site(&request),
            executor,
            peer_uid,
            &operation_id,
        ),
        Route::Retire => admission_reply(
            executor.retire_site(&request),
            executor,
            peer_uid,
            &operation_id,
        ),
        Route::Quota => admission_reply(
            executor.change_quota(&request),
            executor,
            peer_uid,
            &operation_id,
        ),
        Route::CredentialRotate => admission_reply(
            executor.rotate_site_credentials(&request),
            executor,
            peer_uid,
            &operation_id,
        ),
        Route::Restore => admission_reply(
            executor.restore_site(&request),
            executor,
            peer_uid,
            &operation_id,
        ),
        Route::DnsChange => admission_reply(
            executor.change_dns(&request),
            executor,
            peer_uid,
            &operation_id,
        ),
        Route::DnsImport => admission_reply(
            executor.import_dns_zone(&request),
            executor,
            peer_uid,
            &operation_id,
        ),
        Route::CloneScrub => admission_reply(
            executor.scrub_clone(&request),
            executor,
            peer_uid,
            &operation_id,
        ),
        Route::Delete => admission_reply(
            executor.delete_site(&request),
            executor,
            peer_uid,
            &operation_id,
        ),
        Route::Scrub => {
            admission_reply(executor.scrub(&request), executor, peer_uid, &operation_id)
        }
        Route::Proxy => admission_reply(
            executor.provision_proxy(&request),
            executor,
            peer_uid,
            &operation_id,
        ),
        Route::AppProvision => admission_reply(
            executor.provision_app(&request),
            executor,
            peer_uid,
            &operation_id,
        ),
        Route::AppDeploy => admission_reply(
            executor.deploy_app(&request),
            executor,
            peer_uid,
            &operation_id,
        ),
        Route::AppLifecycle => admission_reply(
            executor.app_lifecycle(&request),
            executor,
            peer_uid,
            &operation_id,
        ),
        Route::Import => {
            admission_reply(executor.import(&request), executor, peer_uid, &operation_id)
        }
        Route::Provision => admission_reply(
            executor.provision(&request),
            executor,
            peer_uid,
            &operation_id,
        ),
        Route::Generic => generic_submit(executor, &request, peer_uid, operation_id),
    }
}

/// W688: the verb a submitted plan goes to, decided once from its validated
/// kind. The match is exhaustive, so a new plan kind cannot be left unrouted;
/// a plan no closed kind accepts takes the generic (fixture) path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Route {
    /// W499 (D-078): a staging clone; a lab build stops it before intent.
    SiteClone,
    /// D-035 (W386): one run of a standing capture grant (product only).
    StandingCapture,
    /// W319: a product capture, admitted durably (product only).
    ProductCapture,
    /// W320: a product restore probe, admitted durably (product only).
    ProductProbe,
    /// A lab restore probe.
    Probe,
    /// A lab backup capture.
    Capture,
    /// W372: re-adoption records only.
    Readopt,
    /// A signed site ejection.
    Eject,
    /// A signed OLS configuration activation.
    Ols,
    /// W462 (D-059): a signed certificate issuance.
    Certificate,
    /// W515 (D-084): a signed WordPress plugin and theme update.
    SiteUpdate,
    /// W508 (D-080): a signed retirement of a quarantined site.
    Retire,
    /// W535 (D-088): a signed change of a site's quota.
    Quota,
    /// W609 (D-100): a signed per-site MariaDB credential rotation.
    CredentialRotate,
    /// W543 (D-089): a signed restore of a live site from its own capture.
    Restore,
    /// W565 (D-091): a signed change of an owned zone's record sets.
    DnsChange,
    /// W563 (D-091): a signed import of one DNS zone.
    DnsImport,
    /// W538 (D-078): a signed scrub of a quarantined clone.
    CloneScrub,
    /// W522 (D-085): a signed deletion of a live site that is offline.
    Delete,
    /// W459 (D-057): a signed scrub of an ended import's leftovers.
    Scrub,
    /// W572 (D-095): the provision steps of a proxy site.
    Proxy,
    /// W598 (D-099): P27 app provision.
    AppProvision,
    /// W598 (D-099): P27 app release deploy.
    AppDeploy,
    /// W598 (D-099): P27 app start, stop, or restart.
    AppLifecycle,
    /// W446 (D-053): the provision steps with a site import.
    Import,
    /// A WordPress site provision.
    Provision,
    /// No closed kind: the generic (fixture) path.
    Generic,
}

fn route(plan: &[u8]) -> Route {
    let Ok(prepared) = PreparedPlan::decode(plan) else {
        return Route::Generic;
    };
    match prepared.kind() {
        PlanKind::SiteClone => Route::SiteClone,
        PlanKind::BackupCapture | PlanKind::RestoreProbe => backup_route(plan),
        PlanKind::SiteReadopt => Route::Readopt,
        PlanKind::SiteEject => Route::Eject,
        PlanKind::ConfigActivate => Route::Ols,
        PlanKind::CertificateIssue => Route::Certificate,
        PlanKind::SiteUpdate => Route::SiteUpdate,
        PlanKind::SiteRetire => Route::Retire,
        PlanKind::SiteQuota => Route::Quota,
        PlanKind::SiteCredentialRotate => Route::CredentialRotate,
        PlanKind::SiteRestore => Route::Restore,
        PlanKind::DnsChange => Route::DnsChange,
        PlanKind::DnsZoneImport => Route::DnsImport,
        PlanKind::CloneScrub => Route::CloneScrub,
        PlanKind::SiteDelete => Route::Delete,
        PlanKind::ImportScrub => Route::Scrub,
        PlanKind::ProxySiteProvision => Route::Proxy,
        PlanKind::AppProvision => Route::AppProvision,
        PlanKind::AppDeploy => Route::AppDeploy,
        PlanKind::AppLifecycle => Route::AppLifecycle,
        PlanKind::SiteImport => Route::Import,
        PlanKind::SiteProvision => Route::Provision,
    }
}

/// Capture and probe kinds split by schema version between four forms; the
/// standing and product forms are admitted only by a product build.
fn backup_route(plan: &[u8]) -> Route {
    if cfg!(rustiron_profile = "product") {
        if StandingCapturePlan::decode(plan).is_ok() {
            return Route::StandingCapture;
        }
        if let Ok(plan) = ProductBackupPlan::decode(plan) {
            return match plan.target() {
                ProductBackupTarget::BackupCapture { .. } => Route::ProductCapture,
                ProductBackupTarget::RestoreProbe { .. } => Route::ProductProbe,
            };
        }
    }
    if rustiron_contracts::approval::ProbePlan::decode(plan).is_ok() {
        return Route::Probe;
    }
    if rustiron_contracts::approval::CapturePlan::decode(plan).is_ok() {
        return Route::Capture;
    }
    Route::Generic
}

/// A plan no closed kind accepts: the journal's generic submit, then execute.
fn generic_submit(
    executor: &mut Executor,
    request: &AdmissionRequest<'_>,
    peer_uid: u32,
    operation_id: Id,
) -> SubmissionReply {
    match executor.submit(request) {
        Ok(Admitted::Existing(operation)) => row_reply(&operation, true, None),
        Ok(Admitted::New(_)) => match executor.execute(&operation_id, system_time()) {
            Ok(operation) => row_reply(&operation, false, None),
            Err(error) => match stored_for_peer::<Operation>(executor, peer_uid, &operation_id) {
                Some(operation) => row_reply(&operation, false, Some(error)),
                None => error_reply(Some(operation_id), error),
            },
        },
        Err(error) => error_reply(Some(operation_id), error),
    }
}

/// W686: the reply every admitted verb shares. A refusal after intent replies with the
/// stored row and its code; with no stored row visible to this peer it is a plain error.
fn admission_reply<Row: ReplyRow>(
    result: Result<Admitted<Row>, ExecutorError>,
    executor: &Executor,
    peer_uid: u32,
    operation_id: &Id,
) -> SubmissionReply {
    match result {
        Ok(admitted) => {
            let (row, existing) = admitted.into_row();
            row_reply(&row, existing, None)
        }
        Err(error) => match stored_for_peer::<Row>(executor, peer_uid, operation_id) {
            Some(row) => row_reply(&row, false, Some(error)),
            None => error_reply(Some(operation_id.clone()), error),
        },
    }
}

/// W329/W332: stored status for a refused submission of any verb, only for
/// a peer a status query would answer. A refusal to any other peer carries
/// no state, even when it names an existing operation.
fn stored_for_peer<Row: ReplyRow>(
    executor: &Executor,
    peer_uid: u32,
    operation_id: &Id,
) -> Option<Row> {
    executor
        .authorize_status_peer(peer_uid)
        .and_then(|()| Row::stored(executor, operation_id))
        .ok()
        .flatten()
}

fn evidence_query(
    executor: &Executor,
    peer_uid: u32,
    query: rustiron_contracts::execution::EvidenceQuery,
) -> serde_json::Value {
    let result = (|| {
        executor
            .authorize_status_peer(peer_uid)
            .map_err(|error| match error {
                ExecutorError::PeerDenied => ErrorCode::UnauthorizedPeer,
                _ => ErrorCode::DependencyUnavailable,
            })?;
        match executor.evidence(&query.operation_id) {
            Ok(Some(receipt)) => Ok(receipt),
            Ok(None) => Err(ErrorCode::NotFound),
            Err(ExecutorError::NotAdmitted) => Err(ErrorCode::NotFound),
            Err(_) => Err(ErrorCode::DependencyUnavailable),
        }
    })();
    match result {
        Ok(receipt) => serde_json::json!({
            "schema_version": 1, "request_id": query.request_id, "status": "ok",
            "data": {"kind": "evidence_export", "value": {"operation_id": query.operation_id, "receipt": receipt}},
            "error": null,
        }),
        Err(error) => serde_json::json!({
            "schema_version": 1, "request_id": query.request_id, "status": "error",
            "data": null, "error": rustiron_contracts::ApiError::new(error),
        }),
    }
}

/// D-104 (W779): the bounded host summary serialized directly in one pass.
/// Same peer check as status; an answer over the response limit is refused, never cut.
fn host_summary_reply_bytes(
    executor: &Executor,
    peer_uid: u32,
    query: rustiron_contracts::summary::HostSummaryQuery,
) -> Option<Vec<u8>> {
    let result = (|| {
        executor
            .authorize_status_peer(peer_uid)
            .map_err(|error| match error {
                ExecutorError::PeerDenied => ErrorCode::UnauthorizedPeer,
                _ => ErrorCode::DependencyUnavailable,
            })?;
        let summary = executor
            .host_summary()
            .map_err(|_| ErrorCode::DependencyUnavailable)?;
        let encoded =
            serde_json::to_string(&summary).map_err(|_| ErrorCode::DependencyUnavailable)?;
        // Leave room for the reply envelope around the value.
        if encoded.len() > rustiron_contracts::MAX_RESPONSE_BYTES - 1024 {
            return Err(ErrorCode::DependencyUnavailable);
        }
        serde_json::value::RawValue::from_string(encoded)
            .map_err(|_| ErrorCode::DependencyUnavailable)
    })();
    match result {
        Ok(raw_value) => {
            #[derive(serde::Serialize)]
            struct Data<'a> {
                kind: &'static str,
                value: &'a serde_json::value::RawValue,
            }
            #[derive(serde::Serialize)]
            struct Envelope<'a> {
                schema_version: u16,
                request_id: &'a Id,
                status: &'static str,
                data: Data<'a>,
                error: Option<()>,
            }
            serde_json::to_vec(&Envelope {
                schema_version: 1,
                request_id: &query.request_id,
                status: "ok",
                data: Data {
                    kind: "host_summary",
                    value: &raw_value,
                },
                error: None,
            })
            .ok()
        }
        Err(error) => serde_json::to_vec(&serde_json::json!({
            "schema_version": 1, "request_id": query.request_id, "status": "error",
            "data": null, "error": rustiron_contracts::ApiError::new(error),
        }))
        .ok(),
    }
}

/// D-103 (W778): the owned sites, for a coordinator with no inventory
/// report. Same peer check as status; IDs and hostnames only.
fn site_records_query(
    executor: &Executor,
    peer_uid: u32,
    query: rustiron_contracts::execution::SiteRecordsQuery,
) -> serde_json::Value {
    let result = (|| {
        executor
            .authorize_status_peer(peer_uid)
            .map_err(|error| match error {
                ExecutorError::PeerDenied => ErrorCode::UnauthorizedPeer,
                _ => ErrorCode::DependencyUnavailable,
            })?;
        let sites = executor
            .owned_sites()
            .map_err(|_| ErrorCode::DependencyUnavailable)?;
        if sites.len() > rustiron_contracts::MAX_INVENTORY_SITES {
            return Err(ErrorCode::DependencyUnavailable);
        }
        Ok(sites
            .into_iter()
            .map(|(site_id, hostname, adopted)| {
                serde_json::json!({"site_id": site_id, "hostname": hostname, "adopted": adopted})
            })
            .collect::<Vec<_>>())
    })();
    match result {
        Ok(sites) => serde_json::json!({
            "schema_version": 1, "request_id": query.request_id, "status": "ok",
            "data": {"kind": "site_records", "value": {"sites": sites}},
            "error": null,
        }),
        Err(error) => serde_json::json!({
            "schema_version": 1, "request_id": query.request_id, "status": "error",
            "data": null, "error": rustiron_contracts::ApiError::new(error),
        }),
    }
}

fn status_query(executor: &Executor, peer_uid: u32, query: StatusQuery) -> serde_json::Value {
    let result = (|| {
        executor
            .authorize_status_peer(peer_uid)
            .map_err(|error| match error {
                ExecutorError::PeerDenied => ErrorCode::UnauthorizedPeer,
                _ => ErrorCode::DependencyUnavailable,
            })?;
        let id = &query.operation_id;
        // The provision must stay second: a re-adopted site's provision row
        // shares the id of its re-adoption, which answers for both (W372).
        // W462-F2, W508, W515, W544-F1, W563, W565, W609, W646: every signed
        // row answers status, so a long effect is never reported as unknown.
        let candidates = [
            stored_outcome::<Operation>(executor, id),
            stored_outcome::<Provision>(executor, id),
            stored_outcome::<Capture>(executor, id),
            stored_outcome::<Probe>(executor, id),
            stored_outcome::<Readoption>(executor, id),
            stored_outcome::<ImportScrub>(executor, id),
            stored_outcome::<Certificate>(executor, id),
            stored_outcome::<SiteUpdate>(executor, id),
            stored_outcome::<Retirement>(executor, id),
            stored_outcome::<Deletion>(executor, id),
            stored_outcome::<QuotaChange>(executor, id),
            stored_outcome::<CloneScrubGrant>(executor, id),
            stored_outcome::<SiteRestore>(executor, id),
            stored_outcome::<DnsImport>(executor, id),
            stored_outcome::<DnsChange>(executor, id),
            stored_outcome::<CredentialRotation>(executor, id),
            stored_outcome::<AppRelease>(executor, id),
            stored_outcome::<AppLifecycle>(executor, id),
            stored_outcome::<Renewal>(executor, id),
        ];
        let readopted = matches!(candidates[4], Ok(Some(_)));
        let mut found = None;
        for (index, candidate) in candidates.into_iter().enumerate() {
            if readopted && index == 1 {
                continue;
            }
            if let Some(state) = candidate.map_err(|_| ErrorCode::DependencyUnavailable)?
                && found.replace(state).is_some()
            {
                return Err(ErrorCode::DependencyUnavailable);
            }
        }
        found.ok_or(ErrorCode::NotFound)
    })();
    match result {
        Ok(state) => serde_json::json!({
            "schema_version": 1, "request_id": query.request_id, "status": "ok",
            "data": {"kind": "operation_status", "value": {"operation_id": query.operation_id, "state": state}}, "error": null,
        }),
        Err(error) => {
            let error = if error == ErrorCode::NotFound {
                serde_json::json!({"code": "NOT_FOUND", "message": "Operation not found in the journal.", "retryable": false, "operation_id": null, "details": []})
            } else {
                serde_json::json!(rustiron_contracts::ApiError::new(error))
            };
            serde_json::json!({
                "schema_version": 1, "request_id": query.request_id, "status": "error",
                "data": null, "error": error,
            })
        }
    }
}

/// Current system time; its trustworthiness is a lab assumption, not proven.
fn system_time() -> Option<Timestamp> {
    let seconds = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    Timestamp::try_from(seconds).ok()
}

/// W709 (pass 33, fix 2): what a submission reply and a status query need
/// from a stored row: its operation, its state on the wire, and how to find
/// it again. Each journal row type maps its own states here, once.
trait ReplyRow: Sized {
    fn operation_id(&self) -> &Id;
    fn outcome(&self) -> OutcomeState;
    /// Only a failed capture names a snapshot it could not claim.
    fn unclaimed_snapshot_id(&self) -> Option<String> {
        None
    }
    /// The stored row for `operation`, read through the executor.
    fn stored(executor: &Executor, operation: &Id) -> Result<Option<Self>, ExecutorError>;
}

pub(crate) fn error_reply(operation_id: Option<Id>, error: ExecutorError) -> SubmissionReply {
    SubmissionReply {
        schema_version: 1,
        operation_id,
        state: None,
        replay: false,
        error: Some(error.code().to_owned()),
        unclaimed_snapshot_id: None,
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod route_tests;
