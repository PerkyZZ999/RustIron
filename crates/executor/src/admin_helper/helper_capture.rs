//! W848 (item 79): the helper's capture and restore-probe runs.

use super::*;

impl Helper {
    /// A capture or probe runs at most once: never twice in this process,
    /// and never one journaled before this process started (in the same
    /// second included), so a restart cannot lose the guard (W177). The
    /// executor sends a request right after journaling it; an older
    /// `running` operation goes to operator recovery instead. An unreadable
    /// clock sets the start to the maximum, refusing everything.
    pub(super) fn once(&mut self, operation: &Id, journaled_at: u64) -> Result<(), ExecutorError> {
        if journaled_at <= self.started || self.ran.contains(operation) {
            return Err(ExecutorError::ReplayDenied);
        }
        self.ran.push(operation.clone());
        Ok(())
    }

    pub(super) fn capture_run(
        &self,
        action: &AdminAction,
        capture: &Capture,
        app: Option<&rustiron_journal::AppFacts>,
        app_database: Option<rustiron_contracts::approval::AppDatabase>,
    ) -> Result<String, ExecutorError> {
        if cfg!(rustiron_profile = "product") {
            return self.product_capture_run(capture, app, app_database);
        }
        let backup = crate::policy::load_bound_backup(
            &self.anchor,
            &capture.intent.host_id,
            &capture.intent.host_epoch,
            capture.backup_policy_digest.as_ref(),
        )?;
        let layout = SiteLayout {
            account: action.account.clone(),
            root: action.root.clone(),
        };
        let store = backup.store_address.to_string();
        let destination = crate::capture::Destination {
            repository_base: &backup.repository_base,
            store_address: &store,
        };
        let outcome = crate::capture::capture_site(
            &layout,
            &destination,
            capture.intent.operation_id.as_str(),
            capture.method == Some(rustiron_journal::CaptureMethod::SiteFilesDbFrozenV1),
        );
        Ok(encode_capture(&outcome))
    }

    /// W319/W356: a product capture re-binds the journaled projection digest
    /// (design step 1). With the write gate closed (lab builds; D-029 opens
    /// it in product builds) it then refuses with `NOT_ADMITTED_FOR_EFFECT`,
    /// before any store check, secret, network, dump or restic. With the
    /// gate open it runs steps 2 to 10 and replies
    /// with the capture outcome; from the start of the snapshot worker that
    /// reply is never a refusal, so the executor keeps the capture `running`
    /// unless the write was verified.
    pub(super) fn product_capture_run(
        &self,
        capture: &Capture,
        app: Option<&rustiron_journal::AppFacts>,
        app_database: Option<rustiron_contracts::approval::AppDatabase>,
    ) -> Result<String, ExecutorError> {
        let destination = crate::policy::load_bound_product_backup(
            &self.anchor,
            &capture.intent.host_id,
            &capture.intent.host_epoch,
            capture.backup_policy_digest.as_ref(),
        )?;
        // `authorize` derived the action's account and root from this same
        // site ID; the effects derive them again from it.
        product_capture_effects_for_app_db(
            &self.anchor,
            &destination,
            &capture.intent.site_id,
            &capture.intent.operation_id,
            capture.method == Some(rustiron_journal::CaptureMethod::SiteFilesDbFrozenV1),
            app,
            app_database,
        )
    }

    /// W320, D-031 (W373): a product restore probe re-binds the journaled
    /// projection digest and verifies the site's repository identity with
    /// the fetch credential. Either failure is a refusal before any sandbox
    /// exists. Then the lab probe phases run with the product store half:
    /// the size check and the fetch through the store worker in the store
    /// namespace, as the probe account at the probe level. The reply is the
    /// probe outcome with its receipt, cleanup included.
    pub(super) fn product_probe_run(
        &self,
        probe: &Probe,
        source: &Provision,
    ) -> Result<String, ExecutorError> {
        let destination = crate::policy::load_bound_product_backup(
            &self.anchor,
            &probe.intent.host_id,
            &probe.intent.host_epoch,
            probe.backup_policy_digest.as_ref(),
        )?;
        let layout = SiteLayout::derive(&probe.intent.site_id);
        let level = crate::capture::site_level(&layout)?;
        crate::store_network::check_repository(
            &self.anchor,
            &destination,
            &probe.intent.site_id,
            &level,
        )?;
        let store = restore::ProductStore {
            anchor: &self.anchor,
            policy: &destination,
            site: &probe.intent.site_id,
            site_level: &level,
        };
        let target = restore::ProbeTarget {
            account: &layout.account,
            hostname: source.intent.hostname.as_str(),
            snapshot: probe.intent.snapshot_id.as_str(),
            probe: &probe.intent.probe_account,
        };
        let (receipt, state) = restore::run_probe_with(&target, &store, probe.started_at.get());
        Ok(encode_probe(&receipt, state))
    }

    pub(super) fn probe_run(
        &self,
        probe: &Probe,
        source: &Provision,
    ) -> Result<String, ExecutorError> {
        if cfg!(rustiron_profile = "product") {
            return self.product_probe_run(probe, source);
        }
        let backup = crate::policy::load_bound_backup(
            &self.anchor,
            &probe.intent.host_id,
            &probe.intent.host_epoch,
            probe.backup_policy_digest.as_ref(),
        )?;
        let layout = SiteLayout::derive(&probe.intent.site_id);
        let repository = format!("{}/{}", backup.repository_base, layout.account);
        let store = backup.store_address.to_string();
        let target = restore::ProbeTarget {
            account: &layout.account,
            hostname: source.intent.hostname.as_str(),
            snapshot: probe.intent.snapshot_id.as_str(),
            probe: &probe.intent.probe_account,
        };
        let lab = restore::LabStore {
            repository: &repository,
            store_address: &store,
        };
        let (receipt, state) = restore::run_probe(&target, &lab, probe.started_at.get());
        Ok(encode_probe(&receipt, state))
    }
}
