//! W848 (item 79): the helper's provision steps.

use super::*;

impl Helper {
    /// Runs the provision step the journal records as current.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one journaled fact of the step; a struct would only rename them"
    )]
    pub(super) fn provision_step(
        &mut self,
        action: &AdminAction,
        provision: &Provision,
        import: Option<&rustiron_journal::Import>,
        site_clone: Option<&rustiron_journal::SiteClone>,
        app: Option<&rustiron_journal::AppFacts>,
        app_fullstack: Option<&rustiron_journal::AppFullstackSpec>,
        proxy: bool,
    ) -> Result<(), ExecutorError> {
        let last = provision.steps.last().ok_or(ExecutorError::BindingDenied)?;
        let layout = SiteLayout {
            account: action.account.clone(),
            root: action.root.clone(),
        };
        // W598 (D-099) & W658 (D-102 C2): a modern app site, known from its journaled app row.
        if let Some(facts) = app {
            let app_db = app_fullstack
                .map_or(rustiron_contracts::approval::AppDatabase::Sqlite, |s| {
                    s.database
                });
            let operation = &provision.intent.operation_id;
            return match last.step {
                step if crate::app_site::skips(step, app_db) => Err(ExecutorError::BindingDenied),
                ProvisionStep::Database => {
                    let secret = crate::app_site::run_database_step(&layout, app_db)?;
                    self.password = Some((operation.clone(), secret));
                    Ok(())
                }
                ProvisionStep::Credentials => {
                    let secret = match self.password.take() {
                        Some((id, secret)) if &id == operation => secret,
                        _ => return Err(ExecutorError::StepFailed),
                    };
                    crate::app_site::run_credentials_step(&layout, app_db, &secret)
                }
                ProvisionStep::Recipe | ProvisionStep::Verify => {
                    crate::app_site::run_provision_step(last.step, &layout, facts, app_fullstack)
                }
                _ => self.shared_provision_step(provision, last, &layout),
            };
        }
        // W572 (D-095): a proxy site, known from its journaled routes. Its
        // Recipe and Verify are its own; the executor journals the skipped
        // steps without asking the helper, so a request for one is refused.
        if proxy {
            return match last.step {
                ProvisionStep::Recipe | ProvisionStep::Verify => {
                    crate::proxy_site::run_step(last.step, &layout)
                }
                step if crate::proxy_site::skips(step) => Err(ExecutorError::BindingDenied),
                _ => self.shared_provision_step(provision, last, &layout),
            };
        }
        // W499 (D-078): a clone's open Recipe step runs its open clone step,
        // read from the journal; its Verify is the import Verify.
        if let Some(clone) = site_clone {
            return match last.step {
                ProvisionStep::Recipe => {
                    let open = clone
                        .steps
                        .last()
                        .filter(|record| record.state == StepState::Intent)
                        .ok_or(ExecutorError::BindingDenied)?;
                    crate::staging_clone::run_clone_step(
                        open.step,
                        &crate::staging_clone::CloneStepContext {
                            anchor: &self.anchor,
                            layout: &layout,
                            hostname: &provision.intent.hostname,
                            facts: &clone.facts,
                        },
                    )
                }
                ProvisionStep::Verify => {
                    crate::import::verify_import(&layout, &provision.intent.hostname, false)
                }
                _ => self.shared_provision_step(provision, last, &layout),
            };
        }
        // W446 (D-053): an import's open Recipe step runs its open import
        // step, read from the journal; W451: its Verify runs the import Verify.
        if let Some(import) = import {
            return match last.step {
                ProvisionStep::Recipe => {
                    let open = import
                        .steps
                        .last()
                        .filter(|record| record.state == StepState::Intent)
                        .ok_or(ExecutorError::BindingDenied)?;
                    crate::import::run_import_step(
                        open.step,
                        &crate::import::ImportStepContext {
                            layout: &layout,
                            site_id: &provision.intent.site_id,
                            hostname: &provision.intent.hostname,
                            facts: &import.facts,
                            owner: self.anchor.owner_uid,
                        },
                    )
                }
                // W451: the import's own Verify.
                ProvisionStep::Verify => crate::import::verify_import(
                    &layout,
                    &provision.intent.hostname,
                    import.facts.is_static(),
                ),
                _ => self.shared_provision_step(provision, last, &layout),
            };
        }
        self.shared_provision_step(provision, last, &layout)
    }

    /// A provision step that a site provision and an import share.
    pub(super) fn shared_provision_step(
        &mut self,
        provision: &Provision,
        last: &rustiron_journal::StepRecord,
        layout: &SiteLayout,
    ) -> Result<(), ExecutorError> {
        let record = Record::Provision(provision);
        let allocated = match last.step {
            ProvisionStep::Account => planned(record, "uid=")?,
            ProvisionStep::Labels => planned(record, "level=s0:c")?,
            _ => 0,
        };
        let recipe = step_recipe(provision, last.step)?;
        let owner = self.anchor.owner_uid;
        let loaded = crate::policy::load(
            &crate::files::open_trusted_directory(&self.anchor.policy_dir, owner)?,
            owner,
        )?;
        let provisioning = loaded
            .policy
            .provisioning
            .ok_or(ExecutorError::Unavailable)?;
        let quota = journaled_quota(last, provisioning.quota)?;
        let operation = &provision.intent.operation_id;
        let mut password = match self.password.take() {
            Some((id, secret)) if &id == operation => Some(secret),
            _ => None,
        };
        let outcome = durable::run_site_step(
            last.step,
            &durable::SiteStep {
                layout,
                allocated,
                recipe,
                hostname: &provision.intent.hostname,
                wordpress: &provisioning.wordpress_713_sha256,
                recipes_dir: &self.anchor.recipes_dir,
                quota,
                site_uid: durable::journaled_uid(provision),
            },
            &mut password,
        );
        self.password = password.map(|secret| (operation.clone(), secret));
        outcome
    }
}

/// W457 (D-057): the open scrub of an ended import, read from the journal.
/// The request names the import's operation; the journal allows at most one
/// open scrub for it. W459: a signed scrub also runs on a succeeded import.
/// The paths come from the journaled site.
/// W501 (D-078): the open scrub of a clone quarantined by a failed clone
/// step, read from the journal.
pub(super) fn clone_scrub(
    action: &AdminAction,
    provision: &Provision,
    site_clone: Option<&rustiron_journal::SiteClone>,
) -> Result<(), ExecutorError> {
    // W501: after a failed clone step; W538 (D-078 signed clone scrub): or
    // under an open signed scrub, also when an interruption left the last
    // clone step at `intent`.
    let open = site_clone.is_some_and(|clone| {
        clone.scrub == Some(StepState::Intent)
            && (clone.steps.last().map(|record| record.state) == Some(StepState::Failed)
                || clone.signed_scrub == Some(StepState::Intent))
    }) && provision.state == ProvisionState::Quarantined;
    if !open {
        return Err(ExecutorError::BindingDenied);
    }
    crate::staging_clone::scrub_site(&SiteLayout {
        account: action.account.clone(),
        root: action.root.clone(),
    })
}

pub(super) fn import_scrub(
    action: &AdminAction,
    provision: &Provision,
    import: Option<&rustiron_journal::Import>,
) -> Result<(), ExecutorError> {
    let open = import
        .and_then(|import| {
            import
                .scrubs
                .iter()
                .find(|scrub| scrub.state == StepState::Intent)
        })
        .filter(|scrub| match scrub.origin {
            rustiron_journal::ScrubOrigin::FailedStep => {
                scrub.operation_id == provision.intent.operation_id
                    && provision.state == ProvisionState::Quarantined
            }
            rustiron_journal::ScrubOrigin::Signed => matches!(
                provision.state,
                ProvisionState::Quarantined | ProvisionState::Succeeded
            ),
        });
    if open.is_none() {
        return Err(ExecutorError::BindingDenied);
    }
    crate::import::scrub_site(&SiteLayout {
        account: action.account.clone(),
        root: action.root.clone(),
    })
}
