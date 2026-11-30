//! W853 (item 79): the journal methods for proxy and app sites, their releases, lifecycle actions, and Caddy generations.

use super::*;

impl FixtureJournal {
    /// Records a new app site provision with its runtime facts and proxy routes
    /// in one transaction, or returns the exact earlier status.
    pub fn record_app_provision(
        &mut self,
        intent: &ProvisionIntent,
        facts: &AppFacts,
        now: Timestamp,
    ) -> Result<Admitted<Provision>, JournalError> {
        if !facts.is_valid() {
            return Err(JournalError::Conflict);
        }
        self.admit_provision(intent, Origin::App(facts, None), now)
    }

    /// W656 (D-102): records a schema v2 full-stack app provision (`static_spa`,
    /// `backend_api`, `fullstack_split`, or `fullstack_dual_ssr`) with Caddy/OLS
    /// ingress, optional blue/green slots, and selectable DB engine in one transaction.
    pub fn record_fullstack_app_provision(
        &mut self,
        intent: &ProvisionIntent,
        facts: &AppFacts,
        spec: &AppFullstackSpec,
        now: Timestamp,
    ) -> Result<Admitted<Provision>, JournalError> {
        if !spec.is_valid_with(facts) {
            return Err(JournalError::Conflict);
        }
        self.admit_provision(intent, Origin::App(facts, Some(spec)), now)
    }

    /// Reads the D-102 full-stack spec of a provision operation, if present.
    pub fn app_fullstack_spec(
        &self,
        operation_id: &Id,
    ) -> Result<Option<AppFullstackSpec>, JournalError> {
        fullstack_spec(&self.connection, operation_id)
    }

    /// Reads the D-102 full-stack spec for a site ID, if present.
    pub fn app_fullstack_spec_by_site(
        &self,
        site_id: &SiteId,
    ) -> Result<Option<AppFullstackSpec>, JournalError> {
        let op: Option<String> = self
            .connection
            .query_row(
                "SELECT operation_id FROM provisions WHERE site_id=?1",
                [site_id.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(storage::unavailable)?;
        let Some(op) = op else {
            return Ok(None);
        };
        let id = Id::try_from(op).map_err(|_| JournalError::Unavailable)?;
        fullstack_spec(&self.connection, &id)
    }

    /// Switches the recorded active blue/green slot (`a` <-> `b`) of an app.
    pub fn set_app_active_slot(
        &mut self,
        operation_id: &Id,
        slot: AppSlot,
    ) -> Result<AppFullstackSpec, JournalError> {
        let transaction = self
            .connection
            .transaction()
            .map_err(storage::unavailable)?;
        let Some(current) = fullstack_spec(&transaction, operation_id)? else {
            return Err(JournalError::Conflict);
        };
        if !current.blue_green {
            return Err(JournalError::Conflict);
        }
        transaction
            .execute(
                "UPDATE app_fullstack_specs SET active_slot=?1 WHERE operation_id=?2",
                params![slot.as_str(), operation_id.as_str()],
            )
            .map_err(storage::unavailable)?;
        let updated =
            fullstack_spec(&transaction, operation_id)?.ok_or(JournalError::Unavailable)?;
        transaction.commit().map_err(storage::unavailable)?;
        Ok(updated)
    }

    /// Stages a validated Caddy configuration generation (journal v45, D-102).
    pub fn record_caddy_generation(
        &mut self,
        generation: &CaddyGeneration,
    ) -> Result<(), JournalError> {
        if generation.state != CaddyGenerationState::Staged {
            return Err(JournalError::Conflict);
        }
        let transaction = self
            .connection
            .transaction()
            .map_err(storage::unavailable)?;
        let exists: bool = transaction
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM caddy_generations WHERE generation_id=?1)",
                [generation.generation_id.as_str()],
                |row| row.get(0),
            )
            .map_err(storage::unavailable)?;
        if exists {
            return Err(JournalError::Conflict);
        }
        transaction
            .execute(
                "INSERT INTO caddy_generations VALUES(?1,?2,?3,?4,?5,?6,'staged')",
                params![
                    generation.generation_id.as_str(),
                    generation.operation_id.as_str(),
                    generation.ingress_mode.as_str(),
                    generation.config_sha256.as_str(),
                    generation.site_count,
                    generation.created_at.get(),
                ],
            )
            .map_err(storage::unavailable)?;
        transaction.commit().map_err(storage::unavailable)?;
        Ok(())
    }

    /// Atomically promotes a staged Caddy generation to `active` (retiring any prior active row).
    pub fn activate_caddy_generation(
        &mut self,
        generation_id: &Id,
    ) -> Result<CaddyGeneration, JournalError> {
        let transaction = self
            .connection
            .transaction()
            .map_err(storage::unavailable)?;
        let current =
            load_caddy_generation(&transaction, generation_id)?.ok_or(JournalError::Conflict)?;
        if current.state != CaddyGenerationState::Staged {
            return Err(JournalError::Conflict);
        }
        transaction
            .execute(
                "UPDATE caddy_generations SET state='rolled_back' WHERE state='active'",
                [],
            )
            .map_err(storage::unavailable)?;
        transaction
            .execute(
                "UPDATE caddy_generations SET state='active' WHERE generation_id=?1",
                [generation_id.as_str()],
            )
            .map_err(storage::unavailable)?;
        let updated =
            load_caddy_generation(&transaction, generation_id)?.ok_or(JournalError::Unavailable)?;
        transaction.commit().map_err(storage::unavailable)?;
        Ok(updated)
    }

    /// W659 (D-102): records or reactivates a validated Caddy generation as the
    /// single `active` generation, supporting repeated blue/green `A <-> B`
    /// transitions that reuse an identical content-addressed `generation_id`.
    /// Refuses with `Conflict` if an existing `generation_id` has a different
    /// `config_sha256`.
    pub fn record_active_caddy_generation(
        &mut self,
        generation: &CaddyGeneration,
    ) -> Result<CaddyGeneration, JournalError> {
        let transaction = self
            .connection
            .transaction()
            .map_err(storage::unavailable)?;
        transaction
            .execute(
                "UPDATE caddy_generations SET state='rolled_back' WHERE state='active'",
                [],
            )
            .map_err(storage::unavailable)?;
        if let Some(existing) = load_caddy_generation(&transaction, &generation.generation_id)? {
            if existing.config_sha256 != generation.config_sha256 {
                return Err(JournalError::Conflict);
            }
            transaction
                .execute(
                    "UPDATE caddy_generations \
                     SET operation_id=?1, ingress_mode=?2, site_count=?3, created_at=?4, state='active' \
                     WHERE generation_id=?5",
                    params![
                        generation.operation_id.as_str(),
                        generation.ingress_mode.as_str(),
                        generation.site_count,
                        generation.created_at.get(),
                        generation.generation_id.as_str(),
                    ],
                )
                .map_err(storage::unavailable)?;
        } else {
            transaction
                .execute(
                    "INSERT INTO caddy_generations VALUES(?1,?2,?3,?4,?5,?6,'active')",
                    params![
                        generation.generation_id.as_str(),
                        generation.operation_id.as_str(),
                        generation.ingress_mode.as_str(),
                        generation.config_sha256.as_str(),
                        generation.site_count,
                        generation.created_at.get(),
                    ],
                )
                .map_err(storage::unavailable)?;
        }
        let updated = load_caddy_generation(&transaction, &generation.generation_id)?
            .ok_or(JournalError::Unavailable)?;
        transaction.commit().map_err(storage::unavailable)?;
        Ok(updated)
    }

    /// Marks a staged or active Caddy generation `rolled_back` (and optionally restores `restore_id` to `active`).
    pub fn rollback_caddy_generation(
        &mut self,
        generation_id: &Id,
        restore_id: Option<&Id>,
    ) -> Result<CaddyGeneration, JournalError> {
        let transaction = self
            .connection
            .transaction()
            .map_err(storage::unavailable)?;
        let current =
            load_caddy_generation(&transaction, generation_id)?.ok_or(JournalError::Conflict)?;
        if current.state == CaddyGenerationState::RolledBack {
            return Err(JournalError::Conflict);
        }
        transaction
            .execute(
                "UPDATE caddy_generations SET state='rolled_back' WHERE generation_id=?1",
                [generation_id.as_str()],
            )
            .map_err(storage::unavailable)?;
        if let Some(prev) = restore_id {
            let prev_row =
                load_caddy_generation(&transaction, prev)?.ok_or(JournalError::Conflict)?;
            if prev_row.generation_id == current.generation_id {
                return Err(JournalError::Conflict);
            }
            transaction
                .execute(
                    "UPDATE caddy_generations SET state='rolled_back' WHERE state='active'",
                    [],
                )
                .map_err(storage::unavailable)?;
            transaction
                .execute(
                    "UPDATE caddy_generations SET state='active' WHERE generation_id=?1",
                    [prev.as_str()],
                )
                .map_err(storage::unavailable)?;
        }
        let updated =
            load_caddy_generation(&transaction, generation_id)?.ok_or(JournalError::Unavailable)?;
        transaction.commit().map_err(storage::unavailable)?;
        Ok(updated)
    }

    /// Returns the currently active Caddy generation, if any.
    pub fn active_caddy_generation(&self) -> Result<Option<CaddyGeneration>, JournalError> {
        let id: Option<String> = self
            .connection
            .query_row(
                "SELECT generation_id FROM caddy_generations WHERE state='active'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(storage::unavailable)?;
        let Some(id) = id else {
            return Ok(None);
        };
        let gen_id = Id::try_from(id).map_err(|_| JournalError::Unavailable)?;
        load_caddy_generation(&self.connection, &gen_id)
    }

    /// Lists all recorded Caddy generations ordered by creation time.
    pub fn caddy_generations(&self) -> Result<Vec<CaddyGeneration>, JournalError> {
        let mut stmt = self
            .connection
            .prepare(
                "SELECT generation_id FROM caddy_generations ORDER BY created_at, generation_id",
            )
            .map_err(storage::unavailable)?;
        let ids = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(storage::unavailable)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(storage::unavailable)?;
        let mut out = Vec::with_capacity(ids.len());
        for raw in ids {
            let id = Id::try_from(raw).map_err(|_| JournalError::Unavailable)?;
            if let Some(row) = load_caddy_generation(&self.connection, &id)? {
                out.push(row);
            }
        }
        Ok(out)
    }

    /// Reads the app facts of a provision operation, if it is an app site.
    pub fn app_facts(&self, operation_id: &Id) -> Result<Option<AppFacts>, JournalError> {
        facts(&self.connection, operation_id)
    }

    /// Reads the app facts of a site ID, if it is an app site.
    pub fn app_facts_by_site(&self, site_id: &SiteId) -> Result<Option<AppFacts>, JournalError> {
        facts_by_site(&self.connection, site_id)
    }

    /// Reads one app release record by operation ID, if recorded.
    pub fn app_release(&self, operation_id: &Id) -> Result<Option<AppRelease>, JournalError> {
        load_release(&self.connection, operation_id)
    }

    /// Reads one app lifecycle record by operation ID, if recorded.
    pub fn app_lifecycle(&self, operation_id: &Id) -> Result<Option<AppLifecycle>, JournalError> {
        load_lifecycle(&self.connection, operation_id)
    }

    /// Records a new signed `app_deploy` release intent in one transaction, or
    /// returns the exact earlier state on idempotent retry.
    pub fn record_app_release(
        &mut self,
        intent: &AppReleaseIntent,
        now: Timestamp,
    ) -> Result<Admitted<AppRelease>, JournalError> {
        let signed = self.take_signed(&crate::signed::Expected {
            plan_digest: &intent.plan_digest,
            grant_digest: &intent.grant_digest,
        })?;
        if intent.host_id != self.host_id
            || intent.host_epoch != self.host_epoch
            || !intent.is_valid()
        {
            return Err(JournalError::Conflict);
        }
        let transaction = self
            .connection
            .transaction()
            .map_err(storage::unavailable)?;
        if let Some((exact, existing)) = stored_release(&transaction, intent)? {
            return if exact {
                Ok(Admitted::Existing(existing))
            } else {
                Err(JournalError::Conflict)
            };
        }
        if storage::consumed_ids(
            &transaction,
            &intent.operation_id,
            &intent.grant_id,
            &intent.nonce,
        )? {
            return Err(JournalError::Conflict);
        }
        storage::check_clock(&transaction, now)?;
        if now.get() >= intent.expires_at.get() {
            return Err(JournalError::Expired);
        }
        if storage::readoption_verifying(&transaction)? {
            return Err(JournalError::Busy);
        }
        if !release_basis_holds(&transaction, intent, now)? {
            return Err(JournalError::SourceChanged);
        }
        transaction
            .execute(
                "INSERT INTO app_releases VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,'intent')",
                params![
                    intent.operation_id.as_str(),
                    intent.site_id.as_str(),
                    intent.release_id,
                    intent.runtime.as_str(),
                    intent.artifact_sha256.as_str(),
                    intent.manifest_sha256.as_str(),
                    intent.file_count,
                    intent.total_bytes,
                    intent.migration_entrypoint.as_deref(),
                    intent.capture_operation_id.as_ref().map(Id::as_str),
                    intent.health_path,
                    intent.idempotency_key.as_str(),
                    intent.grant_id.as_str(),
                    intent.nonce.as_str(),
                    intent.plan_digest.as_str(),
                    intent.grant_digest.as_str(),
                    intent.expires_at.get(),
                ],
            )
            .map_err(storage::unavailable)?;
        crate::signed::insert(&transaction, &intent.operation_id, signed.as_ref(), now)?;
        storage::set_clock(&transaction, now)?;
        let recorded =
            load_release(&transaction, &intent.operation_id)?.ok_or(JournalError::Unavailable)?;
        transaction.commit().map_err(storage::unavailable)?;
        Ok(Admitted::New(recorded))
    }

    /// Records the durable `intent` of one release step before its host effect.
    pub fn begin_app_release_step(
        &mut self,
        operation_id: &Id,
        step: AppReleaseStep,
    ) -> Result<AppRelease, JournalError> {
        let transaction = self
            .connection
            .transaction()
            .map_err(storage::unavailable)?;
        let current = load_release(&transaction, operation_id)?.ok_or(JournalError::Conflict)?;
        if current.state != AppReleaseState::Intent
            || current.steps.iter().any(|s| s.state == StepState::Intent)
            || current.steps.iter().any(|s| s.step == step)
        {
            return Err(JournalError::Conflict);
        }
        let can_begin = match step {
            AppReleaseStep::Unpack => current.steps.is_empty(),
            AppReleaseStep::Migrate => {
                current.migration_entrypoint.is_some()
                    && step_is_done(&current.steps, AppReleaseStep::Unpack)
            }
            AppReleaseStep::Activate => {
                step_is_done(&current.steps, AppReleaseStep::Unpack)
                    && (current.migration_entrypoint.is_none()
                        || step_is_done(&current.steps, AppReleaseStep::Migrate))
            }
            AppReleaseStep::Health => step_is_done(&current.steps, AppReleaseStep::Activate),
            AppReleaseStep::Rollback => current.steps.iter().any(|s| s.state == StepState::Failed),
        };
        if !can_begin {
            return Err(JournalError::Conflict);
        }
        transaction
            .execute(
                "INSERT INTO app_release_steps VALUES(?1,?2,'intent')",
                params![operation_id.as_str(), step.position()],
            )
            .map_err(storage::unavailable)?;
        let updated = load_release(&transaction, operation_id)?.ok_or(JournalError::Unavailable)?;
        transaction.commit().map_err(storage::unavailable)?;
        Ok(updated)
    }

    /// Records the outcome (`done` or `failed`) of an in-progress release step.
    pub fn finish_app_release_step(
        &mut self,
        operation_id: &Id,
        step: AppReleaseStep,
        done: bool,
    ) -> Result<AppRelease, JournalError> {
        let transaction = self
            .connection
            .transaction()
            .map_err(storage::unavailable)?;
        let current = load_release(&transaction, operation_id)?.ok_or(JournalError::Conflict)?;
        if current.state != AppReleaseState::Intent
            || !current
                .steps
                .iter()
                .any(|s| s.step == step && s.state == StepState::Intent)
        {
            return Err(JournalError::Conflict);
        }
        let state = if done { "done" } else { "failed" };
        transaction
            .execute(
                "UPDATE app_release_steps SET state=?1 WHERE operation_id=?2 AND position=?3",
                params![state, operation_id.as_str(), step.position()],
            )
            .map_err(storage::unavailable)?;
        let updated = load_release(&transaction, operation_id)?.ok_or(JournalError::Unavailable)?;
        transaction.commit().map_err(storage::unavailable)?;
        Ok(updated)
    }

    /// Settles an open app release deployment to `Done` or `RolledBack`.
    pub fn finish_app_release(
        &mut self,
        operation_id: &Id,
        state: AppReleaseState,
    ) -> Result<AppRelease, JournalError> {
        let transaction = self
            .connection
            .transaction()
            .map_err(storage::unavailable)?;
        let current = load_release(&transaction, operation_id)?.ok_or(JournalError::Conflict)?;
        if current.state != AppReleaseState::Intent {
            return Err(JournalError::Conflict);
        }
        let allowed = match state {
            AppReleaseState::Intent => false,
            AppReleaseState::Done => step_is_done(&current.steps, AppReleaseStep::Health),
            AppReleaseState::RolledBack => step_is_done(&current.steps, AppReleaseStep::Rollback),
        };
        if !allowed {
            return Err(JournalError::Conflict);
        }
        transaction
            .execute(
                "UPDATE app_releases SET state=?1 WHERE operation_id=?2",
                params![state.as_str(), operation_id.as_str()],
            )
            .map_err(storage::unavailable)?;
        let updated = load_release(&transaction, operation_id)?.ok_or(JournalError::Unavailable)?;
        transaction.commit().map_err(storage::unavailable)?;
        Ok(updated)
    }

    /// Returns the newest `done` release for an app site, if any.
    pub fn latest_app_release(&self, site_id: &SiteId) -> Result<Option<AppRelease>, JournalError> {
        let operation_id: Option<String> = self
            .connection
            .query_row(
                "SELECT operation_id FROM app_releases WHERE site_id=?1 AND state='done' \
                 ORDER BY rowid DESC LIMIT 1",
                [site_id.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(storage::unavailable)?;
        let Some(operation_id) = operation_id else {
            return Ok(None);
        };
        let id = Id::try_from(operation_id).map_err(|_| JournalError::Unavailable)?;
        load_release(&self.connection, &id)
    }

    /// Records a new signed `app_lifecycle` intent in one transaction, or
    /// returns the exact earlier state on idempotent retry.
    pub fn record_app_lifecycle(
        &mut self,
        intent: &AppLifecycleIntent,
        now: Timestamp,
    ) -> Result<Admitted<AppLifecycle>, JournalError> {
        let signed = self.take_signed_for_host(
            &crate::signed::Expected {
                plan_digest: &intent.plan_digest,
                grant_digest: &intent.grant_digest,
            },
            &intent.host_id,
            &intent.host_epoch,
        )?;
        let transaction = self
            .connection
            .transaction()
            .map_err(storage::unavailable)?;
        if let Some((exact, existing)) = stored_lifecycle(&transaction, intent)? {
            return if exact {
                Ok(Admitted::Existing(existing))
            } else {
                Err(JournalError::Conflict)
            };
        }
        if storage::consumed_ids(
            &transaction,
            &intent.operation_id,
            &intent.grant_id,
            &intent.nonce,
        )? {
            return Err(JournalError::Conflict);
        }
        storage::check_clock(&transaction, now)?;
        if now.get() >= intent.expires_at.get() {
            return Err(JournalError::Expired);
        }
        if storage::readoption_verifying(&transaction)? {
            return Err(JournalError::Busy);
        }
        if !lifecycle_basis_holds(&transaction, &intent.site_id)? {
            return Err(JournalError::SourceChanged);
        }
        transaction
            .execute(
                "INSERT INTO app_lifecycles VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,'intent')",
                params![
                    intent.operation_id.as_str(),
                    intent.site_id.as_str(),
                    intent.action.as_str(),
                    intent.idempotency_key.as_str(),
                    intent.grant_id.as_str(),
                    intent.nonce.as_str(),
                    intent.plan_digest.as_str(),
                    intent.grant_digest.as_str(),
                    intent.expires_at.get(),
                ],
            )
            .map_err(storage::unavailable)?;
        crate::signed::insert(&transaction, &intent.operation_id, signed.as_ref(), now)?;
        storage::set_clock(&transaction, now)?;
        let recorded =
            load_lifecycle(&transaction, &intent.operation_id)?.ok_or(JournalError::Unavailable)?;
        transaction.commit().map_err(storage::unavailable)?;
        Ok(Admitted::New(recorded))
    }

    /// Settles an open `app_lifecycle` operation to `done` or `failed`.
    pub fn finish_app_lifecycle(
        &mut self,
        operation_id: &Id,
        done: bool,
    ) -> Result<AppLifecycle, JournalError> {
        let transaction = self
            .connection
            .transaction()
            .map_err(storage::unavailable)?;
        let current = load_lifecycle(&transaction, operation_id)?.ok_or(JournalError::Conflict)?;
        if current.state != StepState::Intent {
            return Err(JournalError::Conflict);
        }
        let state = if done { "done" } else { "failed" };
        transaction
            .execute(
                "UPDATE app_lifecycles SET state=?1 WHERE operation_id=?2",
                params![state, operation_id.as_str()],
            )
            .map_err(storage::unavailable)?;
        let updated =
            load_lifecycle(&transaction, operation_id)?.ok_or(JournalError::Unavailable)?;
        transaction.commit().map_err(storage::unavailable)?;
        Ok(updated)
    }
}
