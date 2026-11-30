//! Wire contract for the proposed one-shot administration helper (W171).
//!
//! The steady executor asks the helper for one fixed step of one journaled
//! operation. The request carries only the operation id and the step name.
//! The helper rereads the durable intent and derives every path, account,
//! context and unit from it; nothing else crosses this boundary.
//! [`authorize()`] decides, [`handle`] serves one connection, and [`request`]
//! is the executor's client. Every provision step is routed as
//! `provision_step` (W173); a whole capture as `capture_run` and a whole
//! restore probe, with its cleanup, as `probe_run` (W174). Capture and probe
//! replies carry the bounded result the executor journals.

use std::{
    io::{Read, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    time::Duration,
};

use rustiron_contracts::Id;
use rustiron_journal::{
    Capture, CaptureState, FixtureJournal, Operation, OperationRecords, Probe, ProbeState,
    Provision, ProvisionState, ProvisionStep, ReadoptState, Readoption, RecordedState, StepState,
};

use crate::{ExecutorError, TrustAnchor, durable, provision, provision::SiteLayout, restore};

/// Lab helper socket, bound by `rustiron-admin-helper`.
pub const LAB_SOCKET: &str = crate::layout::ADMIN_SOCKET;
const TIMEOUT: Duration = Duration::from_secs(120);

mod authorize;
mod boot_restore;
mod capture_codec;
mod helper_capture;
mod helper_ols;
mod helper_provision;
mod helper_serve;
mod server;
mod wire;

// W848: items moved into the phase modules keep their `admin_helper::` paths.
pub(crate) use authorize::journaled_quota;
use authorize::planned;
pub use authorize::{
    AdminAction, REACH_ATTEMPTS, REACH_PAUSE, Record, Verb, authorize, ols_status,
    ols_step_current, single_record, site_root_present, step_allowed,
};
pub use capture_codec::{
    decode_capture, decode_capture_for, decode_capture_for_kind, decode_probe, encode_capture,
    encode_probe, probe_outcome, product_capture_effects, product_capture_effects_for,
    product_capture_effects_for_app_db,
};
use helper_provision::{clone_scrub, import_scrub};
pub use server::{
    MAX_PENDING_READS, READ_DEADLINE, Reply, handle, parse_reply, reach, request, route,
    serve_helper,
};
use server::{REPLY_TIMEOUT, read_request};

pub use boot_restore::{BootRestoreOutcome, boot_restore_ejected_php};
pub use wire::{
    AdminRequest, AdminStep, MAX_ADMIN_REPLY_BYTES, MAX_ADMIN_REQUEST_BYTES, OLS_STATUS_REQUEST,
    ReplyLine, decode_reply, decode_site_root, is_ols_status, site_root_request,
};

fn installed_chain<'a>(
    records: &'a OperationRecords,
    site: &rustiron_contracts::approval::SiteId,
) -> Option<&'a rustiron_contracts::approval::Sha256Digest> {
    records
        .certificates
        .iter()
        .find_map(|(candidate, digest)| (site == candidate).then_some(digest))
}

fn verify_alias_tls(
    policy: &crate::policy::OlsPolicy,
    include: &std::os::fd::OwnedFd,
    generation: &Id,
    sites: &[crate::ols::ServedSite],
    pairs: &[(
        rustiron_contracts::approval::SiteId,
        rustiron_contracts::approval::Hostname,
        rustiron_contracts::approval::Sha256Digest,
    )],
    restoring: bool,
    ejecting: Option<&rustiron_contracts::approval::SiteId>,
) -> Result<(), ExecutorError> {
    if pairs.is_empty() {
        return Ok(());
    }
    let config = crate::ols::stored_generation(include, generation)?;
    for (site, alias, sha) in pairs {
        let account = SiteLayout::derive(site).account;
        let Some(served) = sites.iter().find(|served| served.account == account) else {
            continue;
        };
        if served.alias_hostname.as_ref() != Some(alias) {
            return Err(ExecutorError::PreconditionChanged);
        }
        if !crate::ols::maps_alias_pair(&config, &account, &served.hostname, alias, true) {
            // A first TLS activation may restore the verified HTTP-only generation.
            if restoring && !served.ejected && ejecting != Some(site) {
                continue;
            }
            return Err(ExecutorError::PreconditionChanged);
        }
        let listener = policy
            .tls_address
            .as_deref()
            .ok_or(ExecutorError::Unavailable)?;
        crate::certificate::verify_pair_leaf(listener, &account, &served.hostname, alias, sha)?;
    }
    Ok(())
}

/// D-097: the journaled single-name static ejection, if any: its hostname
/// and site, bound to a served single-name site with no alias, proxy, or
/// certificate pair. Any other shape is `BindingDenied`.
fn static_ejection_binding(
    records: &OperationRecords,
) -> Result<
    Option<(
        &rustiron_contracts::approval::Hostname,
        &rustiron_contracts::approval::SiteId,
    )>,
    ExecutorError,
> {
    let Some(hostname) = records.static_ejection.as_ref() else {
        return Ok(None);
    };
    let site = records
        .ejection
        .as_ref()
        .ok_or(ExecutorError::BindingDenied)?;
    let provision = records
        .served
        .iter()
        .find(|provision| &provision.intent.site_id == site)
        .ok_or(ExecutorError::BindingDenied)?;
    if &provision.intent.hostname != hostname
        || records.served_aliases.contains_key(site.as_str())
        || records.served_proxies.contains_key(site.as_str())
        || records
            .certificate_pairs
            .iter()
            .any(|(candidate, _, _)| candidate == site)
    {
        return Err(ExecutorError::BindingDenied);
    }
    Ok(Some((hostname, site)))
}

/// D-097: validates the journaled single-name static ejection's binding
/// against the live predecessor generation and any installed single-name
/// leaf before the switch. Refusal leaves the operation `untouched`.
fn preflight_static_ejection(
    policy: &crate::policy::OlsPolicy,
    intent: &rustiron_journal::Intent,
    records: &OperationRecords,
) -> Result<(), ExecutorError> {
    let Some((hostname, site)) = static_ejection_binding(records)? else {
        return Ok(());
    };
    let account = SiteLayout::derive(site).account;
    let installed = installed_chain(records, site);
    let include = crate::ols::open_include()?;
    let (live, digest) = crate::ols::observe(&include)?;
    if live != intent.predecessor_generation || digest != intent.predecessor_digest {
        return Err(ExecutorError::PreconditionChanged);
    }
    let config = crate::ols::stored_generation(&include, &live)?;
    if !crate::ols::single_static_maps_ok(&config, &account, hostname, installed.is_some())
        || !crate::ols::single_static_vhost_ok(&config, &account, installed.is_some(), false)
    {
        return Err(ExecutorError::PreconditionChanged);
    }
    if let Some(sha) = installed {
        let listener = policy
            .tls_address
            .as_deref()
            .ok_or(ExecutorError::Unavailable)?;
        crate::certificate::verify_single_leaf(listener, &account, hostname, sha)?;
    } else if !matches!(
        std::fs::symlink_metadata(crate::ols::tls_live(&account)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    ) {
        return Err(ExecutorError::Drift);
    }
    Ok(())
}

/// D-097: verifies the single-name static ejection's target generation (or
/// restored managed predecessor during compensation/reconcile), its exact
/// listener maps, standalone vhost bytes, and any installed single-name leaf.
fn verify_static_ejection(
    policy: &crate::policy::OlsPolicy,
    include: &std::os::fd::OwnedFd,
    generation: &Id,
    records: &OperationRecords,
    restoring: bool,
) -> Result<(), ExecutorError> {
    let Some((hostname, site)) = static_ejection_binding(records)? else {
        return Ok(());
    };
    let account = SiteLayout::derive(site).account;
    let installed = installed_chain(records, site);
    let config = crate::ols::stored_generation(include, generation)?;
    if !crate::ols::single_static_maps_ok(&config, &account, hostname, installed.is_some())
        || !crate::ols::single_static_vhost_ok(&config, &account, installed.is_some(), !restoring)
    {
        return Err(ExecutorError::PreconditionChanged);
    }
    if !restoring {
        let expected_vhost = crate::ols::ejected_single_static_vhost(
            &account,
            hostname.as_str(),
            installed.is_some(),
        );
        let expected_digest = rustiron_contracts::approval::Sha256Digest::from_bytes(
            <sha2::Sha256 as sha2::Digest>::digest(expected_vhost.as_bytes()).into(),
        );
        if crate::ols::ejected_digest(&account).as_ref() != Some(&expected_digest) {
            return Err(ExecutorError::Drift);
        }
    }
    if let Some(sha) = installed {
        let listener = policy
            .tls_address
            .as_deref()
            .ok_or(ExecutorError::Unavailable)?;
        crate::certificate::verify_single_leaf(listener, &account, hostname, sha)?;
        crate::ols::probe_identity_tls(listener, &account, hostname)?;
    } else {
        if !matches!(
            std::fs::symlink_metadata(crate::ols::tls_live(&account)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound
        ) {
            return Err(ExecutorError::Drift);
        }
        crate::ols::probe_identity(&policy.address, &account, hostname)?;
    }
    Ok(())
}

/// SELinux type of a context string `user:role:type:level`.
pub fn context_type(context: &str) -> Option<&str> {
    let mut fields = context.trim_end_matches(['\0', '\n']).split(':');
    match (fields.next(), fields.next(), fields.next()) {
        (Some(_), Some(_), Some(kind)) if !kind.is_empty() => Some(kind),
        _ => None,
    }
}

/// SELinux type of a live process, read from `/proc/<pid>/attr/current`.
/// Unreadable or malformed is `None`, which every check treats as refusal.
pub fn process_type(pid: &str) -> Option<String> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/attr/current")).ok()?;
    context_type(&text).map(str::to_owned)
}

/// Lab confined domains: the helper refuses to serve outside its own, and
/// serves only peers in the executor's.
pub const LAB_HELPER_TYPE: &str = "rustiron_admin_t";
/// Peer domain the confined lab helper requires.
pub const LAB_EXECUTOR_TYPE: &str = "rustiron_executor_t";

/// How long the executor waits for a whole capture or probe.
const RUN_TIMEOUT: Duration = Duration::from_mins(45);

/// One helper process: the anchor, the peer domain it requires (`None`
/// only for unconfined tests), the database password carried from the
/// Database step to the Credentials step of the same operation, and the
/// captures and probes it already ran (never run twice by this process).
pub struct Helper {
    anchor: TrustAnchor,
    peer_type: Option<String>,
    password: Option<(Id, String)>,
    ran: Vec<Id>,
    ols_ran: Vec<(Id, AdminStep, RecordedState)>,
    started: u64,
}

impl Helper {
    /// A helper for `anchor` that requires peers of `peer_type`.
    pub fn new(anchor: TrustAnchor, peer_type: Option<String>) -> Self {
        Self {
            anchor,
            peer_type,
            password: None,
            ran: Vec::new(),
            ols_ran: Vec::new(),
            started: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(u64::MAX, |elapsed| elapsed.as_secs()),
        }
    }

    /// Serves one connection on the calling thread: kernel peer (UID, then
    /// SELinux type), one bounded request, journal reread, decision, effect,
    /// one reply line (`ok`, `ok <json>` or the stable error code).
    pub fn handle(&mut self, mut stream: UnixStream) {
        let bytes = read_request(&mut stream);
        self.answer(stream, bytes);
    }

    /// Decides and replies for a request already read from `stream`.
    fn answer(&mut self, mut stream: UnixStream, bytes: Result<Vec<u8>, ExecutorError>) {
        let outcome = self.serve(&stream, bytes);
        let reply = match &outcome {
            Ok(payload) => ReplyLine::Done(payload.as_deref()),
            Err(error) => ReplyLine::Code(error.code()),
        }
        .encode();
        // A peer that stops reading cannot hold the helper (W186).
        let _ = stream.set_write_timeout(Some(REPLY_TIMEOUT));
        let _ = stream.write_all(reply.as_bytes());
    }

    fn serve(
        &mut self,
        stream: &UnixStream,
        bytes: Result<Vec<u8>, ExecutorError>,
    ) -> Result<Option<String>, ExecutorError> {
        let anchor = &self.anchor;
        let peer = rustix::net::sockopt::socket_peercred(stream)
            .map_err(|_| ExecutorError::PeerDenied)?
            .uid
            .as_raw();
        let bytes = bytes?;
        // Refused before parsing or any journal read; the bounded read lets
        // the refusal arrive instead of a connection reset.
        if peer != anchor.owner_uid {
            return Err(ExecutorError::PeerDenied);
        }
        if let Some(required) = &self.peer_type {
            // D-020 (W331): the label the kernel captured at connect time,
            // not the pid's current label, so pid reuse cannot satisfy it.
            let label = crate::peer_label::peer_label(stream);
            if label.as_deref().and_then(context_type) != Some(required.as_str()) {
                return Err(ExecutorError::PeerDenied);
            }
        }
        if is_ols_status(&bytes) {
            // Read-only: no journal, no step, no run-once entry.
            let policy = self.enrolled_ols()?;
            return server_checks(&policy).map(|checks| Some(checks.encode()));
        }
        if let Some(site) = decode_site_root(&bytes) {
            // W372, read-only: the path comes from the site ID grammar.
            let present = crate::readopt::site_root_present(&SiteLayout::derive(&site));
            return Ok(Some(if present { "present" } else { "absent" }.to_owned()));
        }
        let request = AdminRequest::parse(&bytes)?;
        // W508: a refusal before the step names its stage in the journal
        // (step name and error code only, no request content).
        let refused = |stage: &str, error: ExecutorError| {
            eprintln!(
                "{}",
                serde_json::json!({
                    "scope": "admin_helper_refusal",
                    "step": request.step.name(),
                    "stage": stage,
                    "error": error.code(),
                })
            );
            error
        };
        let (host, epoch) = durable::prepare(anchor).map_err(|e| refused("policy", e))?;
        let records = FixtureJournal::records_as_process_owner(
            &anchor.journal_dir,
            &host,
            &epoch,
            &request.operation_id,
            // W360: the bootstrap generation is the OLS baseline.
            Some(&crate::ols::bootstrap_generation()),
        )
        .map_err(|e| refused("journal", e.into()))?;
        let record = single_record(&records).map_err(|e| refused("record", e))?;
        let action = authorize(peer, anchor.owner_uid, &request, record)
            .map_err(|e| refused("authorize", e))?;
        match (action.step, record) {
            (AdminStep::ProvisionStep, Record::Provision(provision)) => self
                .provision_step(
                    &action,
                    provision,
                    records.import.as_ref(),
                    records.site_clone.as_ref(),
                    records.app.as_ref(),
                    records.app_fullstack.as_ref(),
                    records.proxy.is_some(),
                )
                .map(|()| None),
            (AdminStep::AppDeployStep, Record::AppRelease(release)) => {
                self.serve_app_deploy(&action, &records, release)
            }
            (AdminStep::AppCaddyActivate, Record::AppRelease(release)) => {
                self.serve_app_caddy_activate(&action, &records, release)
            }
            (AdminStep::AppLifecycle, Record::AppLifecycle(lifecycle)) => {
                let facts = records.app.as_ref().ok_or(ExecutorError::BindingDenied)?;
                crate::app_site::run_lifecycle_for(
                    &action.account,
                    facts.worker_entrypoint.is_some(),
                    records.app_fullstack.as_ref(),
                    lifecycle.action,
                )
                .map(|()| None)
            }
            (
                AdminStep::SiteCredentialRotate | AdminStep::SiteCredentialVerify,
                Record::CredentialRotation(rotation),
            ) => self.serve_credential(&action, &records, rotation),
            (AdminStep::CertificateIssue, Record::Certificate(row)) => self
                .certificate_run(
                    &action,
                    &row.intent.operation_id,
                    &row.intent.hostname,
                    row.intent.alias_hostname.as_ref(),
                    installed_chain(&records, &row.intent.site_id),
                )
                .map(Some),
            (AdminStep::CertificateRenew, Record::Renewal(row)) => self
                .certificate_run(
                    &action,
                    &row.renewal_id,
                    &row.target.hostname,
                    row.target.alias_hostname.as_ref(),
                    installed_chain(&records, &row.target.site_id),
                )
                .map(Some),
            (AdminStep::ImportScrub, Record::Provision(provision)) => {
                import_scrub(&action, provision, records.import.as_ref()).map(|()| None)
            }
            (AdminStep::SiteRetire, Record::Provision(provision)) => {
                // W508 (D-080): only for the journal's open retirement.
                if records
                    .retirement
                    .as_ref()
                    .is_none_or(|retirement| retirement.state != StepState::Intent)
                {
                    return Err(ExecutorError::BindingDenied);
                }
                crate::site_retire::remove(provision).map(|()| None)
            }
            (AdminStep::SiteQuotaSet, Record::Provision(provision)) => {
                self.serve_site_quota(&records, provision)
            }
            (AdminStep::UpdateInventory, Record::Provision(provision)) => {
                // W530 (D-087): read only, as the site; the report is the
                // reply.
                crate::site_update::inventory(&SiteLayout::derive(&provision.intent.site_id))
                    .map(|report| Some(report.to_string()))
            }
            (AdminStep::SiteDelete, Record::Provision(provision)) => {
                // W522 (D-085) & W658 (D-102 C2): only for the journal's open deletion.
                if records
                    .deletion
                    .as_ref()
                    .is_none_or(|deletion| deletion.state != StepState::Intent)
                {
                    return Err(ExecutorError::BindingDenied);
                }
                let app_db = records.app_fullstack.as_ref().map(|s| s.database);
                crate::site_delete::remove_with_app_db(provision, app_db).map(|()| None)
            }
            (AdminStep::UpdateStep | AdminStep::UpdateRollback, Record::Update(update)) => {
                self.serve_update(&action, &records, update, &host, &epoch)
            }
            (AdminStep::RestoreStep, Record::Restore(restore)) => {
                self.serve_restore(&action, &records, restore, &host, &epoch)
            }
            (AdminStep::DnsImport, Record::DnsImport(import)) => {
                self.serve_dns_import(&action, import)
            }
            (AdminStep::DnsZoneRead, Record::DnsImport(import)) => {
                // W565: read only; the zone the done import owns. W566-F1:
                // a reply payload is one line, so the listing goes as one
                // JSON string.
                crate::dns_change::read_zone(&mut crate::dns_import::SystemPdns, &import.zone)
                    .and_then(|bytes| {
                        String::from_utf8(bytes).map_err(|_| ExecutorError::StepFailed)
                    })
                    .and_then(|text| {
                        serde_json::to_string(&text).map_err(|_| ExecutorError::StepFailed)
                    })
                    .map(Some)
            }
            (AdminStep::DnsChange, Record::DnsChange(change, plan)) => {
                // W565 (D-091): the signed plan stored at admission and the
                // sets the executor read before intent.
                let plan = rustiron_contracts::approval::DnsChangePlan::decode(plan)
                    .map_err(|_| ExecutorError::BindingDenied)?;
                let outcome =
                    crate::dns_change::run(&mut crate::dns_import::SystemPdns, change, &plan);
                if let Err(error) = &outcome {
                    eprintln!(
                        "{}",
                        serde_json::json!({
                            "scope": "admin_helper_step",
                            "step": action.step.name(),
                            "error": error.code(),
                        })
                    );
                }
                outcome.map(|()| None)
            }
            (AdminStep::CloneScrub, Record::Provision(provision)) => {
                clone_scrub(&action, provision, records.site_clone.as_ref()).map(|()| None)
            }
            (AdminStep::CaptureRun, Record::Capture(capture)) => {
                self.once(&capture.intent.operation_id, capture.started_at.get())?;
                self.capture_run(
                    &action,
                    capture,
                    records.app.as_ref(),
                    records.app_fullstack.as_ref().map(|s| s.database),
                )
                .map(Some)
            }
            (AdminStep::ProbeRun, Record::Probe(probe)) => {
                let source = records
                    .probe_source
                    .as_ref()
                    .filter(|source| source.state.is_owned())
                    .ok_or(ExecutorError::BindingDenied)?;
                self.once(&probe.intent.operation_id, probe.started_at.get())?;
                self.probe_run(probe, source).map(Some)
            }
            (step, Record::Ols(operation) | Record::Ejection(operation, _)) => {
                self.ols_once(operation, step)?;
                self.ols_step(step, operation, &records)
            }
            (AdminStep::ReadoptObserve, Record::Readoption(row)) => {
                self.readopt_observe(row, &records).map(Some)
            }
            _ => Err(ExecutorError::BindingDenied),
        }
    }

    /// W372: the read-only facts of a `verifying` re-adoption, as root.
    /// The site, or the listed sites and their hostnames, come from the
    /// journaled plan (whose digest the journal checked) and the journal's
    /// owned provisions; nothing comes from the request.
    fn readopt_observe(
        &self,
        row: &Readoption,
        records: &OperationRecords,
    ) -> Result<String, ExecutorError> {
        let plan = rustiron_contracts::approval::ReadoptPlan::decode(row.intent.plan.as_bytes())
            .map_err(|_| ExecutorError::BindingDenied)?;
        if plan.digest() != row.intent.plan_digest {
            return Err(ExecutorError::BindingDenied);
        }
        if let Some((site, _, _)) = plan.site() {
            return Ok(crate::readopt::observe_host_site(&SiteLayout::derive(site)).encode());
        }
        let (_, _, listed) = plan.generation().ok_or(ExecutorError::BindingDenied)?;
        let policy = self.enrolled_ols()?;
        let sites = listed
            .iter()
            .map(|site| {
                let provision = records
                    .served
                    .iter()
                    .find(|provision| &provision.intent.site_id == site)
                    .ok_or(ExecutorError::BindingDenied)?;
                Ok(crate::ols::ServedSite {
                    account: SiteLayout::derive(site).account,
                    hostname: provision.intent.hostname.clone(),
                    alias_hostname: records.served_aliases.get(site.as_str()).cloned(),
                    ejected: false,
                    static_ejected: false,
                    lscache: false,
                    tls_alias: None,
                    tls: None,
                    acme: false,
                    proxy: records.served_proxies.get(site.as_str()).cloned(),
                })
            })
            .collect::<Result<Vec<_>, ExecutorError>>()?;
        crate::readopt::observe_host_generation(&policy, &sites).map(|facts| facts.encode())
    }
}

/// The recipe that a provision step runs with: the one that the journal's
/// Recipe step record names. The Recipe and Verify steps read it, so both
/// refuse a provision without that record (W399: the Verify step had read
/// its own record, which names no recipe). Earlier steps do not read it.
pub(crate) fn step_recipe(
    provision: &Provision,
    step: ProvisionStep,
) -> Result<rustiron_contracts::approval::SiteRecipe, ExecutorError> {
    let recorded = provision
        .steps
        .iter()
        .find(|record| record.step == ProvisionStep::Recipe)
        .and_then(|record| record.resource.rsplit_once(" recipe="))
        .and_then(|(_, name)| durable::recipe_from_name(name));
    match (step, recorded) {
        (_, Some(recipe)) => Ok(recipe),
        (ProvisionStep::Recipe | ProvisionStep::Verify, None) => Err(ExecutorError::BindingDenied),
        (_, None) => Ok(rustiron_contracts::approval::SiteRecipe::Wordpress713V1),
    }
}

/// W356: the product write gate as the helper applies it, right after the
/// bind. A closed gate is `NOT_ADMITTED_FOR_EFFECT`: the executor records
/// the capture `failed` with no snapshot.
pub(crate) fn gate(writes_enabled: bool) -> Result<(), ExecutorError> {
    if writes_enabled {
        Ok(())
    } else {
        Err(ExecutorError::NotAdmitted)
    }
}

#[cfg(test)]
#[path = "admin_helper_tests.rs"]
mod tests;

/// The helper-side drift checks from the enrolled OLS policy.
pub(crate) fn server_checks(
    policy: &crate::policy::OlsPolicy,
) -> Result<crate::ols::ServerChecks, ExecutorError> {
    let adopted: Vec<&str> = policy.adopted.iter().map(|s| s.name.as_str()).collect();
    let listener = policy
        .address
        .parse::<std::net::SocketAddr>()
        .map_err(|_| ExecutorError::Unavailable)?
        .port();
    Ok(crate::ols::ServerChecks::observe(
        &policy.parent_sha256,
        (policy.webadmin_port, listener),
        &adopted,
    ))
}
