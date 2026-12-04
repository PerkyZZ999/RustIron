//! W846 (item 79): proxy and app sites: provision, deploy, lifecycle, and their status reads.

use super::*;

impl Executor {
    /// W572 (D-095): admits one signed `proxy_site_provision` and runs the
    /// provision steps of a proxy site, in journal order. The routes are
    /// journaled with the reservation; nothing contacts a port behind the
    /// site. An exact verified repeat returns stored status.
    pub fn provision_proxy(
        &mut self,
        request: &AdmissionRequest<'_>,
    ) -> Result<Admitted<Provision>, ExecutorError> {
        let crate::VerifiedProxy {
            intent,
            enrolled,
            facts,
        } = crate::verified_proxy(&self.anchor, request)?;
        self.check_identity(&intent.host_id, &intent.host_epoch)?;
        let now = request.now.ok_or(ExecutorError::TimeDenied)?;
        if let Some(existing) = self.journal.provision_status(&intent.operation_id)? {
            let recorded = self.journal.proxy_facts(&intent.operation_id)?;
            return if existing.intent == intent && recorded.as_ref() == Some(&facts) {
                Ok(Admitted::Existing(existing))
            } else {
                Err(ExecutorError::ReplayDenied)
            };
        }
        self.provision_collision(&provision::SiteLayout::derive(&intent.site_id))?;
        let operation = match self.admit(signed_inputs(request)?, |journal| {
            journal.record_proxy_provision(&intent, &facts, now)
        })? {
            Admitted::Existing(existing) => return Ok(Admitted::Existing(existing)),
            Admitted::New(created) => created.intent.operation_id,
        };
        // The plan signs no quota: the enrolled policy limits apply.
        let quota = crate::quota::QuotaIntent::select(None, enrolled.quota);
        self.run_provision_steps(&operation, &intent, &enrolled, quota, StepRecipe::Proxy)
    }

    /// W598 (D-099) & W659 (D-102): admits one signed `app_provision` (v1 or v2
    /// full-stack/Caddy/PostgreSQL 18) and runs its confined provision steps in
    /// journal order.
    pub fn provision_app(
        &mut self,
        request: &AdmissionRequest<'_>,
    ) -> Result<Admitted<Provision>, ExecutorError> {
        let crate::VerifiedAppProvision {
            intent,
            enrolled,
            facts,
            fullstack,
        } = crate::verified_app_provision(&self.anchor, request)?;
        self.check_identity(&intent.host_id, &intent.host_epoch)?;
        let now = request.now.ok_or(ExecutorError::TimeDenied)?;
        if let Some(existing) = self.journal.provision_status(&intent.operation_id)? {
            let recorded = self.journal.app_facts(&intent.operation_id)?;
            let recorded_spec = self.journal.app_fullstack_spec(&intent.operation_id)?;
            return if existing.intent == intent
                && recorded.as_ref() == Some(&facts)
                && recorded_spec == fullstack
            {
                Ok(Admitted::Existing(existing))
            } else {
                Err(ExecutorError::ReplayDenied)
            };
        }
        self.provision_collision(&provision::SiteLayout::derive(&intent.site_id))?;
        let block_hard_kib = facts.quota_mib.saturating_mul(1024);
        let requested_quota = match enrolled.quota {
            Some(cap) => {
                if block_hard_kib > cap.block_hard_kib {
                    return Err(ExecutorError::BindingDenied);
                }
                Some(crate::quota::QuotaLimits {
                    block_hard_kib,
                    inode_hard: cap.inode_hard,
                })
            }
            None => None,
        };
        let operation = match self.admit(signed_inputs(request)?, |journal| match &fullstack {
            Some(spec) => journal.record_fullstack_app_provision(&intent, &facts, spec, now),
            None => journal.record_app_provision(&intent, &facts, now),
        })? {
            Admitted::Existing(existing) => return Ok(Admitted::Existing(existing)),
            Admitted::New(created) => created.intent.operation_id,
        };
        let quota = crate::quota::QuotaIntent::select(requested_quota, enrolled.quota);
        self.run_provision_steps(
            &operation,
            &intent,
            &enrolled,
            quota,
            StepRecipe::App(&facts, fullstack.as_ref()),
        )
    }

    /// W598 (D-099) & W659 (D-102): admits one signed `app_deploy` release
    /// bundle and runs `Unpack` -> optional `Migrate` -> `Activate` -> `Health`
    /// -> optional blue/green Caddy cutover, automatically running `Rollback`
    /// on any failure.
    pub fn deploy_app(
        &mut self,
        request: &AdmissionRequest<'_>,
    ) -> Result<Admitted<rustiron_journal::AppRelease>, ExecutorError> {
        let crate::VerifiedAppDeploy {
            intent,
            blue_green_cutover,
        } = crate::verified_app_deploy(&self.anchor, request)?;
        self.check_identity(&intent.host_id, &intent.host_epoch)?;
        let now = request.now.ok_or(ExecutorError::TimeDenied)?;
        // Pre-intent checks: site must exist as an app, runtime must match, and
        // blue/green cutover requires a blue/green-provisioned app.
        if self.journal.app_release(&intent.operation_id)?.is_none() {
            let Some(facts) = self.journal.app_facts_by_site(&intent.site_id)? else {
                return Err(ExecutorError::PreconditionChanged);
            };
            if facts.runtime != intent.runtime {
                return Err(ExecutorError::BindingDenied);
            }
            let spec = self.journal.app_fullstack_spec_by_site(&intent.site_id)?;
            if blue_green_cutover && !spec.as_ref().is_some_and(|s| s.blue_green) {
                return Err(ExecutorError::BindingDenied);
            }
        }
        let previous = self
            .journal
            .latest_app_release(&intent.site_id)?
            .map(|r| r.release_id);
        let release = match self.admit(signed_inputs(request)?, |journal| {
            journal.record_app_release(&intent, now)
        })? {
            rustiron_journal::Admitted::Existing(existing) => {
                return Ok(rustiron_journal::Admitted::Existing(existing));
            }
            rustiron_journal::Admitted::New(created) => created,
        };
        let facts = self
            .journal
            .app_facts_by_site(&intent.site_id)?
            .ok_or(ExecutorError::PreconditionChanged)?;
        let spec = self.journal.app_fullstack_spec_by_site(&intent.site_id)?;
        let effective_bg = blue_green_cutover && spec.as_ref().is_some_and(|s| s.blue_green);
        let layout = provision::SiteLayout::derive(&intent.site_id);
        let mut steps = vec![rustiron_journal::AppReleaseStep::Unpack];
        if release.migration_entrypoint.is_some() {
            steps.push(rustiron_journal::AppReleaseStep::Migrate);
        }
        steps.push(rustiron_journal::AppReleaseStep::Activate);
        steps.push(rustiron_journal::AppReleaseStep::Health);
        let mut failed_error = None;
        for step in steps {
            self.journal
                .begin_app_release_step(&intent.operation_id, step)?;
            let outcome = admin_helper::route(
                self.anchor.admin_socket.as_deref(),
                &AdminRequest {
                    operation_id: intent.operation_id.clone(),
                    step: AdminStep::AppDeployStep,
                },
                || {
                    crate::app_site::run_deploy_step(
                        step,
                        &layout,
                        &facts,
                        spec.as_ref(),
                        &release,
                        previous.as_deref(),
                        effective_bg,
                    )
                },
            );
            self.journal
                .finish_app_release_step(&intent.operation_id, step, outcome.is_ok())?;
            if let Err(err) = outcome {
                failed_error = Some(err);
                break;
            }
        }
        // W659 (D-102): post-health zero-downtime blue/green slot flip and/or
        // Caddy generation activation. Any failure reverts the slot in journal
        // and runs `Rollback` before settling.
        if failed_error.is_none()
            && let Some(ref s) = spec
            && (effective_bg || s.ingress == rustiron_contracts::approval::IngressEngine::Caddy)
        {
            let prov_op = self
                .journal
                .provision_for_site(&intent.site_id)?
                .map(|p| p.intent.operation_id)
                .ok_or(ExecutorError::PreconditionChanged)?;
            let old_slot = s.active_slot;
            if effective_bg {
                self.journal
                    .set_app_active_slot(&prov_op, old_slot.opposite())?;
            }
            let cutover_res = self.activate_app_ingress(
                &intent,
                now,
                &layout,
                &facts,
                s,
                &release,
                old_slot,
                effective_bg,
            );
            if let Err(err) = cutover_res {
                if effective_bg {
                    // W674: an unrecorded slot revert leaves the release open.
                    self.journal.set_app_active_slot(&prov_op, old_slot)?;
                }
                failed_error = Some(err);
            }
        }
        if let Some(err) = failed_error {
            self.journal.begin_app_release_step(
                &intent.operation_id,
                rustiron_journal::AppReleaseStep::Rollback,
            )?;
            let rb = admin_helper::route(
                self.anchor.admin_socket.as_deref(),
                &AdminRequest {
                    operation_id: intent.operation_id.clone(),
                    step: AdminStep::AppDeployStep,
                },
                || {
                    crate::app_site::run_deploy_step(
                        rustiron_journal::AppReleaseStep::Rollback,
                        &layout,
                        &facts,
                        spec.as_ref(),
                        &release,
                        previous.as_deref(),
                        effective_bg,
                    )
                },
            );
            self.journal.finish_app_release_step(
                &intent.operation_id,
                rustiron_journal::AppReleaseStep::Rollback,
                rb.is_ok(),
            )?;
            // W674: when Caddy could not be restored, the units are back but
            // ingress is unknown; the release stays open for reconciliation.
            if rb.is_ok() && err != ExecutorError::RollbackFailed {
                let settled = self.journal.finish_app_release(
                    &intent.operation_id,
                    rustiron_journal::AppReleaseState::RolledBack,
                )?;
                return Ok(rustiron_journal::Admitted::New(settled));
            }
            return Err(err);
        }
        let settled = self.journal.finish_app_release(
            &intent.operation_id,
            rustiron_journal::AppReleaseState::Done,
        )?;
        Ok(rustiron_journal::Admitted::New(settled))
    }

    /// W598 (D-099) & W659 (D-102): admits one signed `app_lifecycle`
    /// (`start`/`stop`/`restart`) and applies it through the admin helper.
    pub fn app_lifecycle(
        &mut self,
        request: &AdmissionRequest<'_>,
    ) -> Result<Admitted<rustiron_journal::AppLifecycle>, ExecutorError> {
        let intent = crate::verified_app_lifecycle(&self.anchor, request)?;
        self.check_identity(&intent.host_id, &intent.host_epoch)?;
        let now = request.now.ok_or(ExecutorError::TimeDenied)?;
        if self.journal.app_lifecycle(&intent.operation_id)?.is_none()
            && self
                .journal
                .app_fullstack_spec_by_site(&intent.site_id)?
                .is_some_and(|s| s.topology == rustiron_contracts::approval::AppTopology::StaticSpa)
        {
            return Err(ExecutorError::BindingDenied);
        }
        let lifecycle = match self.admit(signed_inputs(request)?, |journal| {
            journal.record_app_lifecycle(&intent, now)
        })? {
            rustiron_journal::Admitted::Existing(existing) => {
                return Ok(rustiron_journal::Admitted::Existing(existing));
            }
            rustiron_journal::Admitted::New(created) => created,
        };
        let facts = self
            .journal
            .app_facts_by_site(&intent.site_id)?
            .ok_or(ExecutorError::PreconditionChanged)?;
        let spec = self.journal.app_fullstack_spec_by_site(&intent.site_id)?;
        let layout = provision::SiteLayout::derive(&intent.site_id);
        let outcome = admin_helper::route(
            self.anchor.admin_socket.as_deref(),
            &AdminRequest {
                operation_id: intent.operation_id.clone(),
                step: AdminStep::AppLifecycle,
            },
            || {
                crate::app_site::run_lifecycle_for(
                    &layout.account,
                    facts.worker_entrypoint.is_some(),
                    spec.as_ref(),
                    lifecycle.action,
                )
            },
        );
        let settled = self
            .journal
            .finish_app_lifecycle(&intent.operation_id, outcome.is_ok())?;
        outcome?;
        Ok(rustiron_journal::Admitted::New(settled))
    }

    /// Stored `app_deploy` release status, if recorded.
    pub fn app_release_status(
        &self,
        operation_id: &Id,
    ) -> Result<Option<rustiron_journal::AppRelease>, ExecutorError> {
        Ok(self.journal.app_release(operation_id)?)
    }

    /// Stored `app_lifecycle` status, if recorded.
    pub fn app_lifecycle_status(
        &self,
        operation_id: &Id,
    ) -> Result<Option<rustiron_journal::AppLifecycle>, ExecutorError> {
        Ok(self.journal.app_lifecycle(operation_id)?)
    }
}

impl Executor {
    /// W873 (item 115): after the health check, activates the Caddy generation that
    /// serves the release (through the helper, or in process in the lab) and records it,
    /// or finishes the blue-green slot flip; the caller reverts the slot on failure.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one fact of the admitted release; a struct would only rename them"
    )]
    fn activate_app_ingress(
        &mut self,
        intent: &rustiron_journal::AppReleaseIntent,
        now: Timestamp,
        layout: &provision::SiteLayout,
        facts: &rustiron_journal::AppFacts,
        s: &rustiron_journal::AppFullstackSpec,
        release: &rustiron_journal::AppRelease,
        old_slot: rustiron_journal::AppSlot,
        effective_bg: bool,
    ) -> Result<(), ExecutorError> {
        if s.ingress == rustiron_contracts::approval::IngressEngine::Caddy {
            let owner = self.anchor.owner_uid;
            let loaded = policy::load(
                &files::open_trusted_directory(&self.anchor.policy_dir, owner)?,
                owner,
            )?;
            let caddy_policy = loaded
                .policy
                .caddy
                .as_ref()
                .ok_or(ExecutorError::Unavailable)?;
            let render_cfg = crate::caddy::render_config_from_policy(caddy_policy)?;
            let payload = if let Some(socket) = self.anchor.admin_socket.as_deref() {
                match admin_helper::request(
                    socket,
                    &AdminRequest {
                        operation_id: intent.operation_id.clone(),
                        step: AdminStep::AppCaddyActivate,
                    },
                )? {
                    admin_helper::Reply::Done(Some(text)) => text,
                    admin_helper::Reply::Done(None) => {
                        return Err(ExecutorError::Unavailable);
                    }
                    admin_helper::Reply::Refused(err) => return Err(err),
                }
            } else {
                let records = FixtureJournal::records_as_process_owner(
                    &self.anchor.journal_dir,
                    &intent.host_id,
                    &intent.host_epoch,
                    &intent.operation_id,
                    Some(&crate::ols::bootstrap_generation()),
                )?;
                let sites = crate::caddy::sites_from_records(caddy_policy, &records)?;
                let generation = crate::caddy::render(&render_cfg, &sites)?;
                let (gen_id, gen_digest, _) = crate::caddy::activate_live(
                    &generation,
                    &intent.operation_id,
                    &caddy_policy.binary_sha256,
                    &|| Ok(()),
                )?;
                if effective_bg {
                    crate::app_site::finish_blue_green_cutover(
                        layout,
                        facts,
                        s,
                        &release.release_id,
                        old_slot,
                    )?;
                }
                format!(
                    "{} {} {}",
                    gen_id.as_str(),
                    gen_digest.as_str(),
                    sites.len()
                )
            };
            let parts: Vec<&str> = payload.split_whitespace().collect();
            if parts.len() != 3 {
                return Err(ExecutorError::Unavailable);
            }
            let gen_id =
                Id::try_from(parts[0].to_owned()).map_err(|_| ExecutorError::Unavailable)?;
            let config_sha256 = Sha256Digest::try_from(parts[1].to_owned())
                .map_err(|_| ExecutorError::Unavailable)?;
            let site_count: u64 = parts[2].parse().map_err(|_| ExecutorError::Unavailable)?;
            self.journal
                .record_active_caddy_generation(&rustiron_journal::CaddyGeneration {
                    generation_id: gen_id,
                    operation_id: intent.operation_id.clone(),
                    ingress_mode: render_cfg.mode,
                    config_sha256,
                    site_count,
                    created_at: now,
                    state: rustiron_journal::CaddyGenerationState::Active,
                })?;
        } else if effective_bg {
            crate::app_site::finish_blue_green_cutover(
                layout,
                facts,
                s,
                &release.release_id,
                old_slot,
            )?;
        }
        Ok(())
    }
}
