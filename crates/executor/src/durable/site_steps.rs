//! W846 (item 79): site provisioning and import, the shared step runner, clone steps, and scrubs.

use super::*;

impl Executor {
    /// Admits one signed `site_provision` and runs its steps in journal order.
    /// Each step's intent is durable before its effect; any failure leaves the
    /// created resources and quarantines the provision. An exact verified
    /// repeat returns stored status and runs nothing.
    pub fn provision(
        &mut self,
        request: &AdmissionRequest<'_>,
    ) -> Result<Admitted<Provision>, ExecutorError> {
        let crate::VerifiedSite {
            intent,
            enrolled,
            recipe,
            quota_limits,
        } = verified_site(&self.anchor, request)?;
        self.check_identity(&intent.host_id, &intent.host_epoch)?;
        let now = request.now.ok_or(ExecutorError::TimeDenied)?;
        // W372: an exact repeat answers from the journal, before the live
        // collision check (a succeeded provision's account exists).
        if let Some(existing) = self.journal.provision_status(&intent.operation_id)? {
            // W446: an import with the same intent is not this provision.
            let import = self.journal.import_status(&intent.operation_id)?;
            let proxy = self.journal.proxy_facts(&intent.operation_id)?;
            return if existing.intent == intent && import.is_none() && proxy.is_none() {
                Ok(Admitted::Existing(existing))
            } else {
                Err(ExecutorError::ReplayDenied)
            };
        }
        // W372 (W369 finding): an existing account, group or site root is a
        // collision before intent, so it records nothing and the site ID
        // stays free for a re-adoption.
        self.provision_collision(&provision::SiteLayout::derive(&intent.site_id))?;
        let operation = match self.admit(signed_inputs(request)?, |journal| {
            journal.record_provision(&intent, now)
        })? {
            Admitted::Existing(existing) => return Ok(Admitted::Existing(existing)),
            Admitted::New(created) => created.intent.operation_id,
        };
        let quota = crate::quota::QuotaIntent::select(quota_limits, enrolled.quota);
        self.run_provision_steps(
            &operation,
            &intent,
            &enrolled,
            quota,
            StepRecipe::Site(recipe),
        )
    }

    /// W446 (D-053): admits one signed `site_import` and runs the provision
    /// steps with the import steps inside the Recipe step, in journal order.
    /// Before intent the intake archive is checked, so a wrong archive
    /// creates nothing. An exact verified repeat returns stored status.
    pub fn import(
        &mut self,
        request: &AdmissionRequest<'_>,
    ) -> Result<Admitted<Provision>, ExecutorError> {
        let crate::VerifiedImport {
            intent,
            enrolled,
            quota_limits,
            archive_sha256,
            manifest_sha256,
            file_entries,
            file_bytes,
            dump_bytes,
            target_php,
            source_hostname,
            alias_hostname,
        } = crate::verified_import(&self.anchor, request)?;
        self.check_identity(&intent.host_id, &intent.host_epoch)?;
        let now = request.now.ok_or(ExecutorError::TimeDenied)?;
        let facts = rustiron_journal::ImportFacts {
            archive_sha256,
            manifest_sha256,
            file_entries,
            file_bytes,
            dump_bytes,
            target_php,
            source_hostname,
            alias_hostname,
        };
        if let Some(existing) = self.journal.provision_status(&intent.operation_id)? {
            let recorded = self.journal.import_status(&intent.operation_id)?;
            return if existing.intent == intent
                && recorded.is_some_and(|import| import.facts == facts)
            {
                Ok(Admitted::Existing(existing))
            } else {
                Err(ExecutorError::ReplayDenied)
            };
        }
        self.provision_collision(&provision::SiteLayout::derive(&intent.site_id))?;
        crate::import::intake(
            std::path::Path::new(crate::layout::MIGRATION_INTAKE_DIR),
            self.anchor.owner_uid,
            &intent.site_id,
            &facts.archive_sha256,
            crate::import::MAX_ARCHIVE_BYTES,
        )?;
        let operation = match self.admit(signed_inputs(request)?, |journal| {
            journal.record_import(&intent, &facts, now)
        })? {
            Admitted::Existing(existing) => return Ok(Admitted::Existing(existing)),
            Admitted::New(created) => created.intent.operation_id,
        };
        let quota = crate::quota::QuotaIntent::select(Some(quota_limits), enrolled.quota);
        self.run_provision_steps(
            &operation,
            &intent,
            &enrolled,
            quota,
            StepRecipe::Import(&facts),
        )
    }

    /// The provision steps of a newly admitted provision or import.
    pub(super) fn run_provision_steps(
        &mut self,
        operation: &Id,
        intent: &rustiron_journal::ProvisionIntent,
        enrolled: &policy::ProvisioningPolicy,
        quota: crate::quota::QuotaIntent,
        recipe: StepRecipe<'_>,
    ) -> Result<Admitted<Provision>, ExecutorError> {
        let operation = operation.clone();
        let layout = provision::SiteLayout::derive(&intent.site_id);
        let ranges = provision::Ranges {
            uid: (enrolled.uid_min, enrolled.uid_max),
            category: (enrolled.category_min, enrolled.category_max),
        };
        let mut password = None;
        // W335/W341: the signed v2 limits or, for a v1 plan, the enrolled
        // policy limits; journaled with their source in the Directories intent.
        for step in ProvisionStep::ALL {
            // Allocations are chosen and journaled before the effect and
            // excluded from every later provision, even after a removal.
            // W372: also every adopted site's allocation and the highest
            // signed allocation floor, which only move the next value up.
            let retired = |key| -> Result<Vec<u32>, ExecutorError> {
                let mut numbers =
                    provision::recorded_numbers(&self.journal.recorded_resources(step)?, key);
                let (uids, categories) = self.journal.adopted_allocations()?;
                let floor = self.journal.allocation_floor()?;
                if key == "uid=" {
                    numbers.extend(uids);
                    numbers.extend(floor.map(|(uid, _)| uid));
                } else {
                    numbers.extend(categories);
                    numbers.extend(floor.map(|(_, category)| category));
                }
                Ok(numbers)
            };
            let plain = format!("{step:?} {}", layout.account);
            let allocation = match step {
                ProvisionStep::Account => retired("uid=")
                    .and_then(|ids| provision::choose_uid(ranges, &ids))
                    .map(|uid| (format!("{plain} uid={uid}"), uid)),
                ProvisionStep::Labels => retired("level=s0:c")
                    .and_then(|ids| provision::choose_category(ranges, &ids))
                    .map(|category| (format!("{plain} level=s0:c{category}"), category)),
                ProvisionStep::Directories => Ok((format!("{plain} {}", quota.resource()), 0)),
                ProvisionStep::Recipe => Ok((format!("{plain} recipe={}", recipe.name()), 0)),
                // W572: a proxy site journals these steps without an effect.
                _ if matches!(recipe, StepRecipe::Proxy) && crate::proxy_site::skips(step) => {
                    Ok((format!("{plain} not used (proxy site)"), 0))
                }
                // W598 (D-099) & W658 (D-102 C2): an app site skips PHP units
                // always, and skips DB/Credentials only for none/sqlite.
                _ if matches!(recipe, StepRecipe::App(_, _)) && {
                    let db = match recipe {
                        StepRecipe::App(_, spec) => app_database(spec),
                        _ => rustiron_contracts::approval::AppDatabase::Sqlite,
                    };
                    crate::app_site::skips(step, db)
                } =>
                {
                    Ok((format!("{plain} not used (app site)"), 0))
                }
                _ => Ok((plain.clone(), 0)),
            };
            let (planned, allocated) = match allocation {
                Ok(chosen) => chosen,
                Err(error) => {
                    // Nothing was attempted; record the step failed so the
                    // provision is quarantined, never left running.
                    self.journal.begin_step(&operation, step, &plain)?;
                    self.journal.finish_step(&operation, step, false)?;
                    return Err(error);
                }
            };
            let recorded = self.journal.begin_step(&operation, step, &planned)?;
            self.fault(Fault::AfterProvisionStepBegin)?;
            // W572 (D-095): a proxy site's own steps. The skipped steps
            // change nothing; Recipe and Verify run in the helper.
            if matches!(recipe, StepRecipe::Proxy) {
                if crate::proxy_site::skips(step) {
                    self.journal.finish_step(&operation, step, true)?;
                    continue;
                }
                if matches!(step, ProvisionStep::Recipe | ProvisionStep::Verify) {
                    self.routed_provision_step(&operation, step, || {
                        crate::proxy_site::run_step(step, &layout)
                    })?;
                    continue;
                }
            }
            if let StepRecipe::App(facts, spec) = recipe {
                let app_db = app_database(spec);
                if crate::app_site::skips(step, app_db) {
                    self.journal.finish_step(&operation, step, true)?;
                    continue;
                }
                if matches!(
                    step,
                    ProvisionStep::Database
                        | ProvisionStep::Credentials
                        | ProvisionStep::Recipe
                        | ProvisionStep::Verify
                ) {
                    self.routed_provision_step(&operation, step, || match step {
                        ProvisionStep::Database => {
                            crate::app_site::run_database_step(&layout, app_db)
                                .map(|secret| password = Some(secret))
                        }
                        ProvisionStep::Credentials => match password.take() {
                            Some(secret) => {
                                crate::app_site::run_credentials_step(&layout, app_db, &secret)
                            }
                            None => Err(ExecutorError::StepFailed),
                        },
                        _ => crate::app_site::run_provision_step(step, &layout, facts, spec),
                    })?;
                    continue;
                }
            }
            if let StepRecipe::Clone(facts) = recipe {
                if step == ProvisionStep::Recipe {
                    self.run_clone_steps(&operation, intent, &layout, facts)?;
                    self.journal.finish_step(&operation, step, true)?;
                    continue;
                }
                if step == ProvisionStep::Verify {
                    // W499: a clone is verified as a WordPress import is.
                    self.routed_provision_step(&operation, step, || {
                        crate::import::verify_import(&layout, &intent.hostname, false)
                    })?;
                    continue;
                }
            }
            if let StepRecipe::Import(facts) = recipe {
                if step == ProvisionStep::Recipe {
                    self.run_import_steps(&operation, intent, &layout, facts)?;
                    self.journal.finish_step(&operation, step, true)?;
                    continue;
                }
                if step == ProvisionStep::Verify {
                    // W451: the import's own Verify, routed like every step.
                    self.routed_provision_step(&operation, step, || {
                        crate::import::verify_import(&layout, &intent.hostname, facts.is_static())
                    })?;
                    continue;
                }
            }
            let site = SiteStep {
                layout: &layout,
                allocated,
                recipe: recipe.site(),
                hostname: &intent.hostname,
                wordpress: &enrolled.wordpress_713_sha256,
                recipes_dir: &self.anchor.recipes_dir,
                quota: quota.plan,
                site_uid: journaled_uid(&recorded),
            };
            let outcome = admin_helper::route(
                self.anchor.admin_socket.as_deref(),
                &AdminRequest {
                    operation_id: operation.clone(),
                    step: AdminStep::ProvisionStep,
                },
                || run_site_step(step, &site, &mut password),
            );
            let recorded = self
                .journal
                .finish_step(&operation, step, outcome.is_ok())?;
            if let Err(error) = outcome {
                debug_assert_eq!(recorded.state, ProvisionState::Quarantined);
                return Err(error);
            }
        }
        self.journal
            .provision_status(&operation)?
            .map(Admitted::New)
            .ok_or(ExecutorError::Unavailable)
    }

    /// The import steps inside an import's open Recipe step. Each intent is
    /// durable before its effect; a failure quarantines the provision.
    pub(super) fn run_import_steps(
        &mut self,
        operation: &Id,
        intent: &rustiron_journal::ProvisionIntent,
        layout: &provision::SiteLayout,
        facts: &rustiron_journal::ImportFacts,
    ) -> Result<(), ExecutorError> {
        let owner = self.anchor.owner_uid;
        for step in rustiron_journal::ImportStep::ALL {
            self.journal.begin_import_step(operation, step)?;
            let context = crate::import::ImportStepContext {
                layout,
                site_id: &intent.site_id,
                hostname: &intent.hostname,
                facts,
                owner,
            };
            let outcome = admin_helper::route(
                self.anchor.admin_socket.as_deref(),
                &AdminRequest {
                    operation_id: operation.clone(),
                    step: AdminStep::ProvisionStep,
                },
                || crate::import::run_import_step(step, &context),
            );
            self.journal
                .finish_import_step(operation, step, outcome.is_ok())?;
            if let Err(error) = outcome {
                // W457 (D-057 option B): the failed import is quarantined;
                // remove its leftover secrets under its own authority. The
                // step's error is returned whatever the scrub's outcome.
                self.failed_step_scrub(operation)?;
                return Err(error);
            }
        }
        Ok(())
    }

    /// W499 (D-078): the clone steps inside a clone's open Recipe step. Each
    /// intent is durable before its effect; a failure quarantines the
    /// provision and leaves the target unserved.
    pub(super) fn run_clone_steps(
        &mut self,
        operation: &Id,
        intent: &rustiron_journal::ProvisionIntent,
        layout: &provision::SiteLayout,
        facts: &rustiron_journal::CloneFacts,
    ) -> Result<(), ExecutorError> {
        for step in rustiron_journal::CloneStep::ALL {
            self.journal.begin_clone_step(operation, step)?;
            let context = crate::staging_clone::CloneStepContext {
                anchor: &self.anchor,
                layout,
                hostname: &intent.hostname,
                facts,
            };
            let outcome = admin_helper::route(
                self.anchor.admin_socket.as_deref(),
                &AdminRequest {
                    operation_id: operation.clone(),
                    step: AdminStep::ProvisionStep,
                },
                || crate::staging_clone::run_clone_step(step, &context),
            );
            self.journal
                .finish_clone_step(operation, step, outcome.is_ok())?;
            if let Err(error) = outcome {
                // W501: the failed clone is quarantined; remove the source's
                // data it fetched under its own authority. The step's error
                // is returned whatever the scrub's outcome.
                self.failed_clone_scrub(operation)?;
                return Err(error);
            }
        }
        Ok(())
    }

    /// W501 (D-078): the scrub after a failed clone step, as the target.
    pub(super) fn failed_clone_scrub(&mut self, operation: &Id) -> Result<(), ExecutorError> {
        self.journal.begin_clone_scrub(operation)?;
        let outcome = admin_helper::route(
            self.anchor.admin_socket.as_deref(),
            &AdminRequest {
                operation_id: operation.clone(),
                step: AdminStep::CloneScrub,
            },
            || {
                let provision = self
                    .journal
                    .provision_status(operation)?
                    .ok_or(ExecutorError::Unavailable)?;
                crate::staging_clone::scrub_site(&provision::SiteLayout::derive(
                    &provision.intent.site_id,
                ))
            },
        );
        self.journal
            .finish_clone_scrub(operation, outcome.is_ok())?;
        Ok(())
    }

    /// W459 (D-057): admits one signed `import_scrub` of an ended import and
    /// runs it: the helper removes `tmp/import` and the archive copy as the
    /// site, then the executor removes the intake archive. The scrub is
    /// `done` only when both succeed; any failure records it `failed`. An
    /// exact repeat returns the stored scrub and runs nothing.
    pub fn scrub(
        &mut self,
        request: &AdmissionRequest<'_>,
    ) -> Result<Admitted<rustiron_journal::ImportScrub>, ExecutorError> {
        let intent = crate::verified_scrub(&self.anchor, request)?;
        self.check_identity(&intent.host_id, &intent.host_epoch)?;
        let now = request.now.ok_or(ExecutorError::TimeDenied)?;
        let scrub = match self.admit(signed_inputs(request)?, |journal| {
            journal.record_scrub(&intent, now)
        })? {
            rustiron_journal::Admitted::Existing(existing) => {
                return Ok(rustiron_journal::Admitted::Existing(existing));
            }
            rustiron_journal::Admitted::New(scrub) => scrub,
        };
        let site = admin_helper::route(
            self.anchor.admin_socket.as_deref(),
            &AdminRequest {
                operation_id: intent.import_operation_id.clone(),
                step: AdminStep::ImportScrub,
            },
            || crate::import::scrub_site(&provision::SiteLayout::derive(&intent.site_id)),
        );
        let outcome = site.and_then(|()| {
            crate::import::remove_intake(
                std::path::Path::new(crate::layout::MIGRATION_INTAKE_DIR),
                self.anchor.owner_uid,
                &intent.site_id,
                &intent.archive_sha256,
            )
        });
        let import = self
            .journal
            .finish_import_scrub(&scrub.operation_id, outcome.is_ok())?;
        outcome?;
        import
            .scrubs
            .into_iter()
            .find(|row| row.operation_id == scrub.operation_id)
            .map(rustiron_journal::Admitted::New)
            .ok_or(ExecutorError::Unavailable)
    }

    /// W459: the stored signed scrub, for status and replies.
    pub fn scrub_status(
        &self,
        operation_id: &Id,
    ) -> Result<Option<rustiron_journal::ImportScrub>, ExecutorError> {
        Ok(self
            .journal
            .signed_scrub_status(operation_id)?
            .map(|(scrub, _)| scrub))
    }

    /// W457: the automatic scrub of a failed import, intent first. A failed
    /// scrub stays recorded as failed; a signed `import_scrub` removes the
    /// leftovers later.
    pub(super) fn failed_step_scrub(&mut self, operation: &Id) -> Result<(), ExecutorError> {
        self.journal.begin_failed_step_scrub(operation)?;
        let outcome = admin_helper::route(
            self.anchor.admin_socket.as_deref(),
            &AdminRequest {
                operation_id: operation.clone(),
                step: AdminStep::ImportScrub,
            },
            || {
                let provision = self
                    .journal
                    .provision_status(operation)?
                    .ok_or(ExecutorError::Unavailable)?;
                crate::import::scrub_site(&provision::SiteLayout::derive(&provision.intent.site_id))
            },
        );
        self.journal
            .finish_import_scrub(operation, outcome.is_ok())?;
        Ok(())
    }
}

/// Journal name of a site recipe, recorded in the Recipe step's resource.
/// What a provision's Recipe step does: a site recipe, or (W446, D-053) the
/// import steps with the import's signed facts.
#[derive(Clone, Copy)]
pub(crate) enum StepRecipe<'a> {
    Site(SiteRecipe),
    Import(&'a rustiron_journal::ImportFacts),
    /// W499 (D-078): the clone steps with the clone's signed source facts.
    Clone(&'a rustiron_journal::CloneFacts),
    /// W572 (D-095): a proxy site: the identity file only, no PHP or database.
    Proxy,
    /// W598 (D-099) & W658 (D-102): a modern app site (Node.js, Bun, or Static SPA)
    /// with optional v2 full-stack/DB specification.
    App(
        &'a rustiron_journal::AppFacts,
        Option<&'a rustiron_journal::AppFullstackSpec>,
    ),
}

/// W499 (D-078): the Recipe step's recorded name of a staging clone.
pub(crate) const CLONE_RECIPE: &str = "site_clone_v1";

/// The Recipe step's recorded name of an import.
pub(crate) const IMPORT_RECIPE: &str = "import_v1";
/// D-074: the Recipe step's recorded name of a static import.
pub(crate) const IMPORT_STATIC_RECIPE: &str = "import_static_v1";

impl StepRecipe<'_> {
    fn name(self) -> &'static str {
        match self {
            Self::Site(recipe) => recipe_name(recipe),
            Self::Import(facts) if facts.is_static() => IMPORT_STATIC_RECIPE,
            Self::Import(_) => IMPORT_RECIPE,
            Self::Clone(_) => CLONE_RECIPE,
            Self::Proxy => crate::proxy_site::PROXY_RECIPE,
            Self::App(_, _) => crate::app_site::APP_RECIPE,
        }
    }

    /// The site recipe the shared steps take; an import's shared steps
    /// (every step but Recipe and Verify) do not read it.
    fn site(self) -> SiteRecipe {
        match self {
            Self::Site(recipe) => recipe,
            Self::Import(_) | Self::Clone(_) | Self::Proxy | Self::App(_, _) => {
                SiteRecipe::Wordpress713InstallV1
            }
        }
    }
}

pub(crate) fn recipe_name(recipe: SiteRecipe) -> &'static str {
    match recipe {
        SiteRecipe::Wordpress713V1 => "wordpress713_v1",
        SiteRecipe::Wordpress713InstallV1 => "wordpress713_install_v1",
    }
}

/// Inverse of [`recipe_name`]; anything else is not a recorded recipe.
pub(crate) fn recipe_from_name(name: &str) -> Option<SiteRecipe> {
    [
        SiteRecipe::Wordpress713V1,
        SiteRecipe::Wordpress713InstallV1,
    ]
    .into_iter()
    .find(|recipe| recipe_name(*recipe) == name)
}

/// Everything one provision step needs, derived from the journal and the
/// trusted policy; nothing comes from a helper request.
pub(crate) struct SiteStep<'a> {
    pub layout: &'a provision::SiteLayout,
    pub allocated: u32,
    pub recipe: SiteRecipe,
    pub hostname: &'a rustiron_contracts::approval::Hostname,
    pub wordpress: &'a Sha256Digest,
    pub recipes_dir: &'a std::path::Path,
    /// W335: the quota journaled in the Directories step's intent.
    pub quota: crate::quota::QuotaPlan,
    /// W335: the uid journaled by the Account step, if it was recorded.
    pub site_uid: Option<u32>,
}

/// The uid the provision's Account step journaled (`uid=<n>`), if any.
pub(crate) fn journaled_uid(provision: &Provision) -> Option<u32> {
    let first = provision.steps.first()?;
    if first.step != ProvisionStep::Account {
        return None;
    }
    match provision::recorded_numbers(std::slice::from_ref(&first.resource), "uid=")[..] {
        [uid] => Some(uid),
        _ => None,
    }
}

/// Runs the effect of one provision step, in this process or the helper.
/// The database password lives only in `password`, from Database to
/// Credentials; if it is lost in between, Credentials fails closed.
pub(crate) fn run_site_step(
    step: ProvisionStep,
    site: &SiteStep<'_>,
    password: &mut Option<String>,
) -> Result<(), ExecutorError> {
    let layout = site.layout;
    match step {
        ProvisionStep::Account => provision::create_account(layout, site.allocated).map(drop),
        // W335: the quota is set and read back before any site directory
        // exists, so a quota failure leaves no tree behind.
        ProvisionStep::Directories => crate::quota::apply(
            &mut crate::quota::SystemQuota,
            site.quota,
            &layout.account,
            site.site_uid,
        )
        .and_then(|_| provision::create_directories(layout))
        .map(drop),
        ProvisionStep::Labels => provision::apply_labels(layout, site.allocated).map(drop),
        ProvisionStep::Database => {
            provision::create_database(layout).map(|(_, secret)| *password = Some(secret))
        }
        ProvisionStep::Credentials => match password.take() {
            Some(secret) => provision::write_credentials(layout, &secret).map(drop),
            None => Err(ExecutorError::StepFailed),
        },
        ProvisionStep::Recipe => provision::unpack_recipe(
            layout,
            site.recipes_dir,
            WORDPRESS_713_FILE,
            site.wordpress,
            WORDPRESS_713_MARKER,
        )
        .and_then(|_| provision::write_wp_config(layout))
        .and_then(|_| provision::write_site_marker(layout))
        .and_then(|_| crate::certificate::prepare_webroot(&layout.account))
        .and_then(|()| match site.recipe {
            SiteRecipe::Wordpress713V1 => Ok(()),
            SiteRecipe::Wordpress713InstallV1 => {
                provision::install_wordpress(layout, site.hostname).map(drop)
            }
        }),
        ProvisionStep::PhpUnits => provision::install_php_units(layout).map(drop),
        ProvisionStep::Verify => Sha256Digest::try_from(WORDPRESS_713_CHECKSUMS_SHA256.to_owned())
            .map_err(|_| ExecutorError::Unavailable)
            .and_then(|pinned| {
                provision::read_pinned(site.recipes_dir, WORDPRESS_713_CHECKSUMS_FILE, &pinned)
            })
            .and_then(|checksums| {
                let installed = site.recipe == SiteRecipe::Wordpress713InstallV1;
                provision::verify_site(layout, &checksums, installed)
            })
            .map(drop),
    }
}

impl Executor {
    /// W875 (item 116): runs one provision step through the admin helper (or in
    /// process in the lab) and journals its outcome before returning it.
    fn routed_provision_step(
        &mut self,
        operation: &Id,
        step: ProvisionStep,
        run: impl FnOnce() -> Result<(), ExecutorError>,
    ) -> Result<(), ExecutorError> {
        let outcome = admin_helper::route(
            self.anchor.admin_socket.as_deref(),
            &AdminRequest {
                operation_id: operation.clone(),
                step: AdminStep::ProvisionStep,
            },
            run,
        );
        self.journal.finish_step(operation, step, outcome.is_ok())?;
        outcome
    }
}

/// W875: an app site's database; an app with no full-stack spec uses SQLite.
fn app_database(
    spec: Option<&rustiron_journal::AppFullstackSpec>,
) -> rustiron_contracts::approval::AppDatabase {
    spec.map_or(rustiron_contracts::approval::AppDatabase::Sqlite, |s| {
        s.database
    })
}
