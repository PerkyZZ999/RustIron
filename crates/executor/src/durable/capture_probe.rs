//! W846 (item 79): backup captures and restore probes, their reconciliation, and their status reads.

use super::*;

impl Executor {
    /// Signed lab `backup_capture`: durable intent, then the contained
    /// per-site dump, snapshot (tagged with the operation) and repository
    /// check, then the recorded outcome. Ejected sites are no longer managed
    /// and are refused. Nothing on the site or in the store is deleted.
    pub fn backup_capture(
        &mut self,
        request: &AdmissionRequest<'_>,
    ) -> Result<Admitted<Capture>, ExecutorError> {
        let (plan, grant, enrolled) = verified_capture(&self.anchor, request)?;
        self.check_enrolled_identity(&enrolled)?;
        let backup = enrolled.backup.clone().ok_or(ExecutorError::Unavailable)?;
        let site = plan.site_id().clone();
        let intent = CaptureIntent {
            operation_id: request.operation_id.clone(),
            idempotency_key: request.idempotency_key.clone(),
            grant_id: grant.grant_id().clone(),
            nonce: grant.nonce().clone(),
            plan_digest: plan.digest(),
            grant_digest: grant_digest(grant.as_bytes()),
            host_id: enrolled.host_id.clone(),
            host_epoch: enrolled.host_epoch,
            site_id: site.clone(),
            expires_at: grant.expires_at(),
        };
        let now = request.now.ok_or(ExecutorError::TimeDenied)?;
        if self.journal.ejected_sites()?.contains(&site) {
            if let Some(existing) = self.journal.capture_status(&intent.operation_id)?
                && existing.intent == intent
            {
                return Ok(Admitted::Existing(existing));
            }
            return Err(ExecutorError::PreconditionChanged);
        }
        let layout = provision::SiteLayout::derive(&site);
        if self.journal.capture_status(&intent.operation_id)?.is_none() {
            // Like a restore probe: only a site this journal provisioned
            // successfully is captured (W187), whatever credentials exist.
            self.journal
                .provision_for_site(&site)?
                .filter(|provision| provision.state.is_owned())
                .ok_or(ExecutorError::PreconditionChanged)?;
            self.refuse_proxy_site(&site)?;
            if !capture::credentials_enrolled(&layout) {
                return Err(ExecutorError::Unavailable);
            }
        }
        let method = match plan.target().1 {
            CaptureRecipe::SiteFilesDbV1 => CaptureMethod::SiteFilesDbV1,
            CaptureRecipe::SiteFilesDbFrozenV1 => CaptureMethod::SiteFilesDbFrozenV1,
        };
        let backup_digest = backup.digest()?;
        let Admitted::New(_) = self.admit(signed_inputs(request)?, |journal| {
            journal.record_capture(&intent, now, method, backup.retention_days, &backup_digest)
        })?
        else {
            let existing = self
                .journal
                .capture_status(&intent.operation_id)?
                .ok_or(ExecutorError::Unavailable)?;
            return Ok(Admitted::Existing(existing));
        };
        let is_app = self
            .journal
            .app_facts_by_site(&site)
            .ok()
            .flatten()
            .is_some();
        let outcome = match self.anchor.admin_socket.as_deref() {
            // A lost or unreadable reply is uncertain: the helper may have
            // written a snapshot, so the capture stays `running`.
            Some(socket) => match admin_helper::request(
                socket,
                &AdminRequest {
                    operation_id: intent.operation_id.clone(),
                    step: AdminStep::CaptureRun,
                },
            ) {
                Ok(admin_helper::Reply::Done(Some(payload))) => {
                    admin_helper::decode_capture_for_kind(
                        &payload,
                        &layout.root.to_string_lossy(),
                        method == CaptureMethod::SiteFilesDbFrozenV1,
                        is_app,
                    )
                }
                Ok(admin_helper::Reply::Done(None)) => capture::CaptureOutcome::Uncertain {
                    error: ExecutorError::Unavailable,
                    snapshot: None,
                },
                // Refused before anything ran: a known failure.
                Ok(admin_helper::Reply::Refused(error)) => {
                    capture::CaptureOutcome::NotStarted(error)
                }
                Err(error) => capture::CaptureOutcome::Uncertain {
                    error,
                    snapshot: None,
                },
            },
            None => {
                let destination = capture::Destination {
                    repository_base: &backup.repository_base,
                    store_address: &backup.store_address.to_string(),
                };
                capture::capture_site(
                    &layout,
                    &destination,
                    intent.operation_id.as_str(),
                    method == CaptureMethod::SiteFilesDbFrozenV1,
                )
            }
        };
        let finished = system_now().unwrap_or(now);
        let finished = if finished.get() >= now.get() {
            finished
        } else {
            now
        };
        self.record_capture_outcome(&intent.operation_id, outcome, finished, "backup_capture")
    }

    /// Journals a capture outcome (lab W033/W203, product W356): succeeded
    /// with the snapshot, its counts, label and stored manifest; failed when
    /// nothing was started; otherwise left `running` for recovery.
    pub(crate) fn record_capture_outcome(
        &mut self,
        operation_id: &Id,
        outcome: capture::CaptureOutcome,
        finished: rustiron_contracts::Timestamp,
        scope: &str,
    ) -> Result<Admitted<Capture>, ExecutorError> {
        match outcome {
            capture::CaptureOutcome::Succeeded(snapshot) => {
                // W203: the file is stored before the row; any failure only
                // leaves the manifest unrecorded.
                let directory = self.anchor.journal_dir.with_file_name("manifests");
                let manifest = snapshot.manifest.as_ref().and_then(|built| {
                    match crate::manifest::store(&directory, self.anchor.owner_uid, built) {
                        Ok(()) => Some(crate::manifest::record(built)),
                        Err(error) => {
                            eprintln!(
                                "{}",
                                serde_json::json!({"scope": scope,
                                    "operation_id": operation_id.as_str(),
                                    "outcome": "manifest_not_recorded",
                                    "error": error.code()})
                            );
                            None
                        }
                    }
                });
                Ok(Admitted::New(self.journal.finish_capture_succeeded(
                    operation_id,
                    finished,
                    rustiron_journal::CaptureSuccess {
                        snapshot_id: &snapshot.id,
                        extent: snapshot.extent(),
                        manifest: manifest.as_ref(),
                        consistency: Some(&snapshot.consistency),
                        retention: snapshot.retention.as_ref(),
                    },
                )?))
            }
            // W391 (v18): the failure keeps its stable refusal code.
            capture::CaptureOutcome::NotStarted(error) => {
                self.journal
                    .refuse_capture(operation_id, finished, error.code())?;
                Err(error)
            }
            // A snapshot may exist: never record failed. The capture stays
            // `running` (reply `intent` with the error) and blocks new
            // captures until `capture-reconcile` finds it by its tag.
            capture::CaptureOutcome::Uncertain { error, snapshot } => {
                eprintln!(
                    "{}",
                    serde_json::json!({
                        "scope": scope,
                        "operation_id": operation_id.as_str(),
                        "outcome": "uncertain_reconcile_required",
                        "error": error.code(),
                        "snapshot_seen": snapshot,
                    })
                );
                Err(error)
            }
        }
    }

    /// Admin recovery for a capture left `running` by a crash or an
    /// uncertain outcome: look up the snapshot tagged with its operation id.
    /// An empty lookup records failure once the site's units are idle.
    /// The lab can recover one verified snapshot. The product path leaves
    /// tagged snapshots unresolved until it has evidence of a complete write.
    pub fn reconcile_capture(&mut self, operation_id: &Id) -> Result<Capture, ExecutorError> {
        let existing = self
            .journal
            .capture_status(operation_id)?
            .ok_or(ExecutorError::NotAdmitted)?;
        if existing.state != CaptureState::Running {
            return Ok(existing);
        }
        if cfg!(rustiron_profile = "product") {
            return self
                .reconcile_product_capture(existing, crate::product_capture::Recovery::Reconcile);
        }
        let backup = crate::policy::load_bound_backup(
            &self.anchor,
            &existing.intent.host_id,
            &existing.intent.host_epoch,
            existing.backup_policy_digest.as_ref(),
        )?;
        let destination = capture::Destination {
            repository_base: &backup.repository_base,
            store_address: &backup.store_address.to_string(),
        };
        let layout = provision::SiteLayout::derive(&existing.intent.site_id);
        let found = capture::find_snapshot(&layout, &destination, operation_id.as_str())?;
        let now = system_now().ok_or(ExecutorError::TimeDenied)?;
        Ok(self.journal.reconcile_finish_capture(
            operation_id,
            found.as_deref(),
            if now.get() >= existing.started_at.get() {
                now
            } else {
                existing.started_at
            },
        )?)
    }

    /// W366 admin settlement of a product capture left `running` whose
    /// tagged snapshot cannot be claimed (a lost helper reply, a partial
    /// write, or a check that failed after the write). It runs the same
    /// fresh checks as [`Self::reconcile_capture`]: the bound projection,
    /// idle site units, the store namespace and credentials, the enrolled
    /// repository ID, and exactly one snapshot with the operation tag. Then
    /// it records `failed` and keeps that snapshot only as unclaimed
    /// evidence. No tag records plain `failed`; any failed check records
    /// nothing. It never records `succeeded`. A capture that is not
    /// `running` returns its stored status unchanged, with no store use.
    /// Lab builds refuse it: their reconcile already records a found tag.
    pub fn settle_capture_unclaimed(
        &mut self,
        operation_id: &Id,
    ) -> Result<Capture, ExecutorError> {
        if !cfg!(rustiron_profile = "product") {
            return Err(ExecutorError::InvalidRequest);
        }
        let existing = self
            .journal
            .capture_status(operation_id)?
            .ok_or(ExecutorError::NotAdmitted)?;
        if existing.state != CaptureState::Running {
            return Ok(existing);
        }
        self.reconcile_product_capture(existing, crate::product_capture::Recovery::SettleUnclaimed)
    }

    /// Signed lab `restore_probe`: the throwaway probe account is chosen and
    /// journaled with the intent before any sandbox resource exists; then
    /// the contained restore, application check and cleanup run, and the
    /// seven-field receipt is recorded. The source site is never written.
    pub fn restore_probe(
        &mut self,
        request: &AdmissionRequest<'_>,
    ) -> Result<Admitted<Probe>, ExecutorError> {
        let (plan, grant, enrolled) = verified_probe(&self.anchor, request)?;
        self.check_enrolled_identity(&enrolled)?;
        let backup = enrolled.backup.clone().ok_or(ExecutorError::Unavailable)?;
        let site = plan.site_id().clone();
        let now = request.now.ok_or(ExecutorError::TimeDenied)?;
        let digests = (plan.digest(), grant_digest(grant.as_bytes()));
        if let Some(existing) = self.journal.probe_status(&request.operation_id)? {
            return if existing.intent.idempotency_key == request.idempotency_key
                && existing.intent.plan_digest == digests.0
                && existing.intent.grant_digest == digests.1
            {
                Ok(Admitted::Existing(existing))
            } else {
                Err(ExecutorError::ReplayDenied)
            };
        }
        let provision = self
            .journal
            .provision_for_site(&site)?
            .filter(|provision| provision.state.is_owned())
            .ok_or(ExecutorError::PreconditionChanged)?;
        let layout = provision::SiteLayout::derive(&site);
        if self.journal.ejected_sites()?.contains(&site) {
            return Err(ExecutorError::PreconditionChanged);
        }
        self.refuse_proxy_site(&site)?;
        if !restore::fetch_enrolled(&layout.account) {
            return Err(ExecutorError::Unavailable);
        }
        let mut random = [0_u8; 3];
        rustix::rand::getrandom(&mut random, rustix::rand::GetRandomFlags::empty())
            .map_err(|_| ExecutorError::Unavailable)?;
        let probe_account: String = random.iter().fold("rp_".to_owned(), |mut name, byte| {
            name.push_str(&format!("{byte:02x}"));
            name
        });
        let intent = ProbeIntent {
            operation_id: request.operation_id.clone(),
            idempotency_key: request.idempotency_key.clone(),
            grant_id: grant.grant_id().clone(),
            nonce: grant.nonce().clone(),
            plan_digest: digests.0,
            grant_digest: digests.1,
            host_id: enrolled.host_id.clone(),
            host_epoch: enrolled.host_epoch,
            site_id: site,
            snapshot_id: plan.snapshot_id().clone(),
            probe_account,
            expires_at: grant.expires_at(),
        };
        let backup_digest = backup.digest()?;
        let Admitted::New(_) = self.admit(signed_inputs(request)?, |journal| {
            journal.record_probe(&intent, now, &backup_digest)
        })?
        else {
            return Err(ExecutorError::ReplayDenied);
        };
        let repository = format!("{}/{}", backup.repository_base, layout.account);
        let store = backup.store_address.to_string();
        let target = restore::ProbeTarget {
            account: &layout.account,
            hostname: provision.intent.hostname.as_str(),
            snapshot: intent.snapshot_id.as_str(),
            probe: &intent.probe_account,
        };
        let lab = restore::LabStore {
            repository: &repository,
            store_address: &store,
        };
        let (receipt, state) = match self.anchor.admin_socket.as_deref() {
            // An unknown outcome leaves the probe `running` for the admin
            // cleanup (`cleanup_probe`); it is never recorded as failed.
            Some(socket) => admin_helper::probe_outcome(
                admin_helper::request(
                    socket,
                    &AdminRequest {
                        operation_id: intent.operation_id.clone(),
                        step: AdminStep::ProbeRun,
                    },
                )?,
                &intent.probe_account,
            )?,
            None => restore::run_probe(&target, &lab, now.get()),
        };
        let finished = system_now().filter(|t| t.get() >= now.get()).unwrap_or(now);
        Ok(Admitted::New(self.journal.finish_probe(
            &intent.operation_id,
            state,
            &receipt.to_string(),
            finished,
        )?))
    }

    /// Admin cleanup for a probe left `running` (crash) or
    /// `cleanup_incomplete`: remove exactly its journaled sandbox resources;
    /// with nothing left it is recorded `failed` (it never claims a pass).
    pub fn cleanup_probe(&mut self, operation_id: &Id) -> Result<Probe, ExecutorError> {
        let existing = self
            .journal
            .probe_status(operation_id)?
            .ok_or(ExecutorError::NotAdmitted)?;
        if !matches!(
            existing.state,
            ProbeState::Running | ProbeState::CleanupIncomplete
        ) {
            return Ok(existing);
        }
        let layout = provision::SiteLayout::derive(&existing.intent.site_id);
        let target = restore::ProbeTarget {
            account: &layout.account,
            hostname: "",
            snapshot: existing.intent.snapshot_id.as_str(),
            probe: &existing.intent.probe_account,
        };
        let cleanup = restore::cleanup(&target);
        let now = system_now().ok_or(ExecutorError::TimeDenied)?;
        let now = if now.get() >= existing.started_at.get() {
            now
        } else {
            existing.started_at
        };
        finish_probe_cleanup(&mut self.journal, &existing, &cleanup, now)
    }

    /// Recorded probe status only.
    pub fn probe_status(&self, operation_id: &Id) -> Result<Option<Probe>, ExecutorError> {
        Ok(self.journal.probe_status(operation_id)?)
    }

    /// Recorded capture status only.
    pub fn capture_status(&self, operation_id: &Id) -> Result<Option<Capture>, ExecutorError> {
        Ok(self.journal.capture_status(operation_id)?)
    }
}
