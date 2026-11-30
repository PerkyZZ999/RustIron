//! W867 (item 109): the larger admin steps `Helper::serve` dispatches to, one method each.

use super::*;
use rustiron_contracts::Id;
use rustiron_journal::OperationRecords;

/// An app database password rotation (MariaDB or PostgreSQL 18).
type AppRotate = fn(
    &SiteLayout,
    &rustiron_journal::AppFacts,
    &Id,
) -> Result<crate::credential_rotate::RotateOutcome, ExecutorError>;

impl Helper {
    /// W867 (item 109): Runs the open step of an app release.
    pub(super) fn serve_app_deploy(
        &mut self,
        action: &AdminAction,
        records: &OperationRecords,
        release: &rustiron_journal::AppRelease,
    ) -> Result<Option<String>, ExecutorError> {
        let facts = records.app.as_ref().ok_or(ExecutorError::BindingDenied)?;
        let open = release
            .steps
            .last()
            .filter(|s| s.state == StepState::Intent)
            .ok_or(ExecutorError::BindingDenied)?;
        let layout = SiteLayout {
            account: action.account.clone(),
            root: action.root.clone(),
        };
        let blue_green_cutover = records.app_fullstack.as_ref().is_some_and(|s| s.blue_green);
        crate::app_site::run_deploy_step(
            open.step,
            &layout,
            facts,
            records.app_fullstack.as_ref(),
            release,
            records.app_previous_release_id.as_deref(),
            blue_green_cutover,
        )
        .map(|()| None)
    }

    /// W867 (item 109): Activates the Caddy generation that serves an app release, then drains the old blue-green slot.
    pub(super) fn serve_app_caddy_activate(
        &mut self,
        action: &AdminAction,
        records: &OperationRecords,
        release: &rustiron_journal::AppRelease,
    ) -> Result<Option<String>, ExecutorError> {
        let facts = records.app.as_ref().ok_or(ExecutorError::BindingDenied)?;
        let spec = records
            .app_fullstack
            .as_ref()
            .ok_or(ExecutorError::BindingDenied)?;
        if spec.ingress != rustiron_contracts::approval::IngressEngine::Caddy {
            return Err(ExecutorError::BindingDenied);
        }
        let caddy_policy = self.enrolled_caddy()?;
        let render_cfg = crate::caddy::render_config_from_policy(&caddy_policy)?;
        let sites = crate::caddy::sites_from_records(&caddy_policy, records)?;
        let generation = crate::caddy::render(&render_cfg, &sites)?;
        let (gen_id, gen_digest, _) = crate::caddy::activate_live(
            &generation,
            &release.operation_id,
            &caddy_policy.binary_sha256,
            &|| Ok(()),
        )?;
        if spec.blue_green {
            let layout = SiteLayout {
                account: action.account.clone(),
                root: action.root.clone(),
            };
            // `active_slot` was already flipped to the new slot in the journal;
            // drain the opposite (old) slot now that Caddy serves the new slot.
            let drained_slot = spec.active_slot.opposite();
            crate::app_site::finish_blue_green_cutover(
                &layout,
                facts,
                spec,
                &release.release_id,
                drained_slot,
            )?;
        }
        Ok(Some(format!(
            "{} {} {}",
            gen_id.as_str(),
            gen_digest.as_str(),
            sites.len()
        )))
    }

    /// W867 (item 109): Sets and reads back a site's quota limits.
    pub(super) fn serve_site_quota(
        &mut self,
        records: &OperationRecords,
        provision: &Provision,
    ) -> Result<Option<String>, ExecutorError> {
        // W535 (D-088): only the journal's open change of this site,
        // with its signed limits.
        let change = records
            .quota_change
            .as_ref()
            .filter(|change| {
                change.state == StepState::Intent && change.site_id == provision.intent.site_id
            })
            .ok_or(ExecutorError::BindingDenied)?;
        crate::quota::change(
            &mut crate::quota::SystemQuota,
            &SiteLayout::derive(&provision.intent.site_id).account,
            crate::quota::QuotaLimits {
                block_hard_kib: change.block_hard_kib,
                inode_hard: change.inode_hard,
            },
        )
        .map(|_| None)
    }

    /// W867 (item 109): Runs a WordPress update step or its rollback.
    pub(super) fn serve_update(
        &mut self,
        action: &AdminAction,
        records: &OperationRecords,
        update: &rustiron_journal::SiteUpdate,
        host: &Id,
        epoch: &Id,
    ) -> Result<Option<String>, ExecutorError> {
        let anchor = &self.anchor;
        // W516 (D-084): every value from the journal and the policy.
        let policy = self.enrolled_ols()?;
        let hostname = &records
            .served
            .iter()
            .find(|provision| provision.intent.site_id == update.site_id)
            .ok_or(ExecutorError::BindingDenied)?
            .intent
            .hostname;
        // W517: the capture's record, for the rollback's restore.
        let capture_records = FixtureJournal::records_as_process_owner(
            &anchor.journal_dir,
            host,
            epoch,
            &update.capture_operation_id,
            None,
        )?;
        let context = crate::site_update::UpdateContext {
            update,
            hostname,
            address: &policy.address,
            tls_address: policy.tls_address.as_deref(),
            intake_dir: std::path::Path::new(crate::layout::UPDATE_INTAKE_DIR),
            owner: anchor.owner_uid,
            anchor,
            capture: capture_records.capture.as_ref(),
        };
        let outcome = if action.step == AdminStep::UpdateRollback {
            crate::site_update::rollback(&context)
        } else {
            let step = update
                .steps
                .last()
                .ok_or(ExecutorError::BindingDenied)?
                .step;
            crate::site_update::run_step(&context, step)
        };
        // W518: an update step's failure names its step and code.
        if let Err(error) = &outcome {
            eprintln!(
                "{}",
                serde_json::json!({
                    "scope": "admin_helper_step",
                    "step": action.step.name(),
                    "update_step": update.steps.last().map(|last| format!("{:?}", last.step)),
                    "error": error.code(),
                })
            );
        }
        outcome.map(|()| None)
    }

    /// W867 (item 109): Runs the open step of a live-site restore.
    pub(super) fn serve_restore(
        &mut self,
        action: &AdminAction,
        records: &OperationRecords,
        restore: &rustiron_journal::SiteRestore,
        host: &Id,
        epoch: &Id,
    ) -> Result<Option<String>, ExecutorError> {
        let anchor = &self.anchor;
        // W543 (D-089): every value from the journal and the policy.
        let policy = self.enrolled_ols()?;
        let hostname = &records
            .served
            .iter()
            .find(|provision| provision.intent.site_id == restore.site_id)
            .ok_or(ExecutorError::BindingDenied)?
            .intent
            .hostname;
        let attempt = restore.current().ok_or(ExecutorError::BindingDenied)?;
        let step = attempt
            .steps
            .last()
            .ok_or(ExecutorError::BindingDenied)?
            .step;
        let capture_records = FixtureJournal::records_as_process_owner(
            &anchor.journal_dir,
            host,
            epoch,
            restore.capture_of(attempt.from),
            None,
        )?;
        let capture = capture_records
            .capture
            .as_ref()
            .ok_or(ExecutorError::BindingDenied)?;
        let context = crate::site_restore::RestoreContext {
            restore,
            capture,
            hostname,
            address: &policy.address,
            tls_address: policy.tls_address.as_deref(),
            anchor,
            app: records.app.as_ref(),
            app_database: records.app_fullstack.as_ref().map(|s| s.database),
        };
        let outcome = crate::site_restore::run_step(&context, step);
        if let Err(error) = &outcome {
            eprintln!(
                "{}",
                serde_json::json!({
                    "scope": "admin_helper_step",
                    "step": action.step.name(),
                    "restore_step": step.as_str(),
                    "error": error.code(),
                })
            );
        }
        outcome.map(|()| None)
    }

    /// W867 (item 109): Imports a recorded DNS zone.
    pub(super) fn serve_dns_import(
        &mut self,
        action: &AdminAction,
        import: &rustiron_journal::DnsImport,
    ) -> Result<Option<String>, ExecutorError> {
        let anchor = &self.anchor;
        // W563 (D-091): every value from the journal, the intake
        // file, and the enrolled `dns` section.
        let dns = self.enrolled_dns()?;
        let outcome = crate::dns_import::run(
            &mut crate::dns_import::SystemPdns,
            import,
            &dns,
            std::path::Path::new(crate::layout::DNS_INTAKE_DIR),
            anchor.owner_uid,
        );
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

    /// W867 (item 109): Rotates or verifies a site credential (MariaDB for WordPress, the app's MariaDB or PostgreSQL 18).
    pub(super) fn serve_credential(
        &mut self,
        action: &AdminAction,
        records: &OperationRecords,
        rotation: &rustiron_journal::CredentialRotation,
    ) -> Result<Option<String>, ExecutorError> {
        let served = records
            .served
            .iter()
            .find(|p| p.intent.site_id == rotation.site_id)
            .ok_or(ExecutorError::BindingDenied)?;
        if served.intent.hostname != rotation.hostname
            || records.ejected.contains(&rotation.site_id)
        {
            return Err(ExecutorError::BindingDenied);
        }
        let layout = SiteLayout {
            account: action.account.clone(),
            root: action.root.clone(),
        };
        use rustiron_contracts::approval::{AppDatabase, CredentialTarget};
        match rotation.target {
            CredentialTarget::MariadbUserPassword => {
                let policy = self.enrolled_ols()?;
                if action.step == AdminStep::SiteCredentialVerify {
                    crate::credential_rotate::verify_live_credentials(
                        &layout,
                        &rotation.hostname,
                        &policy.address,
                        policy.tls_address.as_deref(),
                    )
                    .map(|()| None)
                } else {
                    crate::credential_rotate::rotate_mariadb_password(
                        &layout,
                        &rotation.hostname,
                        &rotation.operation_id,
                        &policy.address,
                        policy.tls_address.as_deref(),
                    )
                    .map(|outcome| Some(outcome.as_str().to_owned()))
                }
            }
            CredentialTarget::AppMariadbPassword | CredentialTarget::AppPostgresql18Password => {
                // The app's database must be the one the rotation names.
                let (database, rotate): (AppDatabase, AppRotate) = match rotation.target {
                    CredentialTarget::AppMariadbPassword => (
                        AppDatabase::Mariadb,
                        crate::credential_rotate::rotate_app_mariadb_password,
                    ),
                    _ => (
                        AppDatabase::Postgresql18,
                        crate::credential_rotate::rotate_app_postgres_password,
                    ),
                };
                let facts = records.app.as_ref().ok_or(ExecutorError::BindingDenied)?;
                let spec = records
                    .app_fullstack
                    .as_ref()
                    .ok_or(ExecutorError::BindingDenied)?;
                if spec.database != database {
                    return Err(ExecutorError::BindingDenied);
                }
                if action.step == AdminStep::SiteCredentialVerify {
                    crate::credential_rotate::verify_live_app_credentials(
                        &layout,
                        facts,
                        rotation.target,
                        &rotation.operation_id,
                    )
                    .map(|()| None)
                } else {
                    rotate(&layout, facts, &rotation.operation_id)
                        .map(|outcome| Some(outcome.as_str().to_owned()))
                }
            }
        }
    }
}
