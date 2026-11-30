//! W848 (item 79): the helper's OLS steps, certificate runs, and the enrolled DNS, OLS, and Caddy policies.

use super::*;

impl Helper {
    /// An OLS step runs at most once per operation and journal state in this
    /// process (W200): the activation's reload and verify, and then those of
    /// its one compensation. The `operations` table keeps no start time, so
    /// unlike [`Self::once`] a restarted helper relies on the journal state
    /// alone; every OLS step is an observation, a test or the fixed reload.
    ///
    /// W382 (D-033): the bootstrap confirmation changes nothing, so it keeps
    /// no run-once entry, like `ols_status`.
    pub(super) fn ols_once(
        &mut self,
        operation: &Operation,
        step: AdminStep,
    ) -> Result<(), ExecutorError> {
        if step == AdminStep::OlsBootstrapConfirm {
            return Ok(());
        }
        let key = (operation.intent.operation_id.clone(), step, operation.state);
        if self.ols_ran.contains(&key) {
            return Err(ExecutorError::ReplayDenied);
        }
        self.ols_ran.push(key);
        Ok(())
    }

    /// W462 (D-059), W464 (D-060): the open issuance or renewal, once per
    /// helper process. Every value comes from the journal row and the
    /// enrolled policy. The reply is the installed chain's SHA-256 and its
    /// expiry in Unix seconds.
    pub(super) fn certificate_run(
        &mut self,
        action: &AdminAction,
        operation: &Id,
        hostname: &rustiron_contracts::approval::Hostname,
        alias: Option<&rustiron_contracts::approval::Hostname>,
        previous_chain: Option<&rustiron_contracts::approval::Sha256Digest>,
    ) -> Result<String, ExecutorError> {
        if self.ran.contains(operation) {
            return Err(ExecutorError::ReplayDenied);
        }
        self.ran.push(operation.clone());
        let owner = self.anchor.owner_uid;
        let loaded = crate::policy::load(
            &crate::files::open_trusted_directory(&self.anchor.policy_dir, owner)?,
            owner,
        )?;
        let mut served_pair = None;
        if let Some(alias) = alias {
            if !loaded.policy.alias_certificate_enabled() {
                return Err(ExecutorError::Unavailable);
            }
            let ols = loaded
                .policy
                .ols
                .as_ref()
                .ok_or(ExecutorError::Unavailable)?;
            durable::parent_unchanged(ols)?;
            crate::certificate::require_pair_mapping(&action.account, hostname, alias, false)?;
            let active = crate::certificate::pair_serves_tls(&action.account, hostname, alias)?;
            if let Some(sha) = previous_chain {
                crate::certificate::check_live(&action.account, sha)?;
                if active {
                    served_pair = Some(sha);
                }
            }
            if active && served_pair.is_none()
                || action.step == AdminStep::CertificateRenew && !active
            {
                return Err(ExecutorError::PreconditionChanged);
            }
        }
        let (Some(ols), Some(acme)) = (loaded.policy.ols, loaded.policy.acme) else {
            return Err(ExecutorError::Unavailable);
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|elapsed| rustiron_contracts::Timestamp::try_from(elapsed.as_secs()).ok())
            .ok_or(ExecutorError::TimeDenied)?;
        let tls_address = ols.tls_address.clone().ok_or(ExecutorError::Unavailable)?;
        let (sha, not_after) = crate::certificate::issue(&crate::certificate::Issue {
            account: &action.account,
            hostname,
            alias,
            served_pair,
            listener: &ols.address,
            tls_listener: &tls_address,
            directory: &acme.directory,
            ca_bundle: acme.ca_bundle.as_deref(),
            now,
        })?;
        Ok(format!("{} {}", sha.as_str(), not_after.get()))
    }

    pub(super) fn enrolled_dns(&self) -> Result<crate::dns::DnsPolicy, ExecutorError> {
        let owner = self.anchor.owner_uid;
        let loaded = crate::policy::load(
            &crate::files::open_trusted_directory(&self.anchor.policy_dir, owner)?,
            owner,
        )?;
        loaded.policy.dns.ok_or(ExecutorError::Unavailable)
    }

    pub(super) fn enrolled_ols(&self) -> Result<crate::policy::OlsPolicy, ExecutorError> {
        let owner = self.anchor.owner_uid;
        let loaded = crate::policy::load(
            &crate::files::open_trusted_directory(&self.anchor.policy_dir, owner)?,
            owner,
        )?;
        loaded.policy.ols.ok_or(ExecutorError::Unavailable)
    }

    pub(super) fn enrolled_caddy(&self) -> Result<crate::policy::CaddyPolicy, ExecutorError> {
        let owner = self.anchor.owner_uid;
        let loaded = crate::policy::load(
            &crate::files::open_trusted_directory(&self.anchor.policy_dir, owner)?,
            owner,
        )?;
        loaded.policy.caddy.ok_or(ExecutorError::Unavailable)
    }

    /// Runs one OLS step; every value comes from the enrolled policy and the
    /// journal, never from the request.
    pub(super) fn ols_step(
        &self,
        step: AdminStep,
        operation: &Operation,
        records: &OperationRecords,
    ) -> Result<Option<String>, ExecutorError> {
        let policy = self.enrolled_ols()?;
        let intent = &operation.intent;
        if crate::ols::is_bootstrap_predecessor(
            &intent.predecessor_generation,
            &intent.predecessor_digest,
        ) {
            return bootstrap_step(step, operation, records, &policy);
        }
        match step {
            AdminStep::OlsPreflight => {
                // D-060: each served site's live link names its latest
                // installed chain, or the generation would serve another.
                let served: Vec<_> = records
                    .served
                    .iter()
                    .map(|provision| &provision.intent.site_id)
                    .collect();
                for (site, sha) in &records.certificates {
                    if served.contains(&site) && !records.ejected.contains(site) {
                        crate::certificate::check_live(&SiteLayout::derive(site).account, sha)?;
                    }
                }
                preflight_static_ejection(&policy, intent, records)?;
                server_checks(&policy).map(|c| Some(c.encode()))
            }
            AdminStep::OlsConfigTest => crate::ols::config_test().map(|()| None),
            AdminStep::OlsReload => {
                if operation.state == RecordedState::NeedsAttention {
                    let intent = &operation.intent;
                    let live = crate::ols::observe(&crate::ols::open_include()?)?;
                    if live
                        != (
                            intent.predecessor_generation.clone(),
                            intent.predecessor_digest.clone(),
                        )
                    {
                        return Err(ExecutorError::PreconditionChanged);
                    }
                }
                provision::run("/usr/bin/systemctl", &["reload", "lshttpd.service"]).map(|()| None)
            }
            AdminStep::OlsVerify => {
                let intent = &operation.intent;
                let expected = if matches!(
                    operation.state,
                    RecordedState::Compensating | RecordedState::NeedsAttention
                ) {
                    (&intent.predecessor_generation, &intent.predecessor_digest)
                } else {
                    (&intent.target_generation, &intent.target_digest)
                };
                let include = crate::ols::open_include()?;
                let (live, digest) = crate::ols::observe(&include)?;
                if (&live, &digest) != expected {
                    return Err(ExecutorError::PreconditionChanged);
                }
                let sites = journal_served_sites(&include, &live, records)?;
                durable::probe_with_retry(&policy, &sites)?;
                let restoring = matches!(
                    operation.state,
                    RecordedState::Compensating | RecordedState::NeedsAttention
                );
                verify_alias_tls(
                    &policy,
                    &include,
                    &live,
                    &sites,
                    &records.certificate_pairs,
                    restoring,
                    records.ejection.as_ref(),
                )?;
                verify_static_ejection(&policy, &include, &live, records, restoring)?;
                durable::parent_unchanged(&policy)?;
                Ok(None)
            }
            AdminStep::PageCacheInstall => {
                // W368: the journaled opt-in site, served by the target
                // generation the activation just verified. W395: with the
                // journaled recipe of that opt-in.
                let site = records
                    .page_cache
                    .as_ref()
                    .ok_or(ExecutorError::BindingDenied)?;
                let recipe = records
                    .page_cache_recipe
                    .and_then(crate::page_cache::recipe_from_name)
                    .ok_or(ExecutorError::BindingDenied)?;
                let (layout, hostname) = page_cache_target(
                    site,
                    &(
                        intent.target_generation.clone(),
                        intent.target_digest.clone(),
                    ),
                    records,
                )?;
                crate::page_cache::install(
                    &layout,
                    &self.anchor.recipes_dir,
                    &policy.address,
                    hostname,
                    recipe,
                )
                .map(|_| None)
            }
            AdminStep::PageCacheRemove => {
                // W370: during the activation, only the journaled opt-out on
                // its verified target; during the one compensation, the
                // site of either change on the restored predecessor.
                let (site, expected) = if operation.state == RecordedState::Compensating {
                    (
                        records
                            .page_cache
                            .as_ref()
                            .or(records.page_cache_opt_out.as_ref()),
                        (
                            intent.predecessor_generation.clone(),
                            intent.predecessor_digest.clone(),
                        ),
                    )
                } else {
                    (
                        records.page_cache_opt_out.as_ref(),
                        (
                            intent.target_generation.clone(),
                            intent.target_digest.clone(),
                        ),
                    )
                };
                let site = site.ok_or(ExecutorError::BindingDenied)?;
                let (layout, hostname) = page_cache_target(site, &expected, records)?;
                crate::page_cache::remove(&layout, &policy.address, hostname).map(|_| None)
            }
            AdminStep::EjectPhpStop | AdminStep::EjectPhpRestore => {
                // W387 (D-037): the journaled ejection's own site. The stop
                // runs on the verified switch to the target, whose include
                // no longer holds the site's managed vhost; the restore on
                // the predecessor, which holds it again.
                let site = records
                    .ejection
                    .as_ref()
                    .ok_or(ExecutorError::BindingDenied)?;
                let stop = step == AdminStep::EjectPhpStop;
                let expected = if stop {
                    (
                        intent.target_generation.clone(),
                        intent.target_digest.clone(),
                    )
                } else {
                    (
                        intent.predecessor_generation.clone(),
                        intent.predecessor_digest.clone(),
                    )
                };
                let include = crate::ols::open_include()?;
                let live = crate::ols::observe(&include)?;
                if live != expected {
                    return Err(ExecutorError::PreconditionChanged);
                }
                let layout = SiteLayout::derive(site);
                let managed =
                    crate::ols::managed_accounts(&include, &live.0)?.contains(&layout.account);
                if managed == stop {
                    return Err(ExecutorError::BindingDenied);
                }
                if !stop {
                    return crate::ejection::restore_site_php(&layout.account).map(|()| None);
                }
                let hostname = &records
                    .served
                    .iter()
                    .find(|provision| &provision.intent.site_id == site)
                    .ok_or(ExecutorError::BindingDenied)?
                    .intent
                    .hostname;
                let alias = records.served_aliases.get(site.as_str());
                let probe = match (&records.static_ejection, alias) {
                    (Some(recorded), None) if recorded == hostname => {
                        crate::ejection::EjectProbe::StaticSingle {
                            tls: installed_chain(records, site).is_some(),
                        }
                    }
                    (Some(_), _) => return Err(ExecutorError::BindingDenied),
                    (None, Some(alias)) => crate::ejection::EjectProbe::StaticAlias(alias),
                    (None, None) => crate::ejection::EjectProbe::WordPress,
                };
                crate::ejection::stop_site_php(
                    &layout.account,
                    &policy.address,
                    policy.tls_address.as_deref(),
                    hostname,
                    probe,
                )
                .map(|()| None)
            }
            _ => Err(ExecutorError::BindingDenied),
        }
    }
}

/// W355: one OLS step of a bootstrap activation. The helper re-derives the
/// bootstrap facts from the journal history it reread, the include
/// directory and the live host at the moment of the request; the
/// executor's choice of mode is never trusted.
/// - preflight: the facts before the switch (no `current`), or `DRIFT`;
/// - config test: as for any activation;
/// - start: the facts with `current` exactly the journaled target, then
///   `systemctl start`; otherwise `DRIFT` and nothing runs;
/// - verify: the target's sites answer, the parent is unchanged, WebAdmin
///   is closed and the listener listens;
/// - stop (compensation only): `current` is absent or the target, then
///   `systemctl stop` and a bounded wait for the stopped state;
/// - confirm (W382, D-033; any unresolved state): the facts of the
///   bootstrap predecessor ([`crate::ols::BootstrapFacts::predecessor_confirmed`]),
///   or `DRIFT` with the facts in the system journal. It reads only.
pub(super) fn bootstrap_step(
    step: AdminStep,
    operation: &Operation,
    records: &OperationRecords,
    policy: &crate::policy::OlsPolicy,
) -> Result<Option<String>, ExecutorError> {
    let intent = &operation.intent;
    let ports = policy.ports()?;
    let target = (
        intent.target_generation.clone(),
        intent.target_digest.clone(),
    );
    let facts = || -> Result<crate::ols::BootstrapFacts, ExecutorError> {
        // W372: an adoption establishes its generation over an empty history.
        let history = crate::ols::with_adoption(
            records
                .ols_history
                .clone()
                .ok_or(ExecutorError::BindingDenied)?,
            records.ols_adoption.clone(),
        );
        let adopted: Vec<&str> = policy.adopted.iter().map(|s| s.name.as_str()).collect();
        crate::ols::BootstrapFacts::observe(
            history,
            &crate::ols::open_include()?,
            &policy.parent_sha256,
            &ports,
            &adopted,
        )
    };
    let refuse = |facts: &crate::ols::BootstrapFacts| {
        eprintln!(
            "{{\"scope\":\"ols_bootstrap\",\"step\":\"{}\",\"facts\":\"{facts:?}\"}}",
            step.name()
        );
        Err(ExecutorError::Drift)
    };
    match step {
        AdminStep::OlsPreflight => {
            let facts = facts()?;
            if !facts.hold(crate::ols::BootstrapStage::BeforeSwitch) {
                return refuse(&facts);
            }
            Ok(None)
        }
        AdminStep::OlsConfigTest => crate::ols::config_test().map(|()| None),
        AdminStep::OlsStart => {
            let facts = facts()?;
            if !facts.hold(crate::ols::BootstrapStage::Start(&target)) {
                return refuse(&facts);
            }
            provision::run("/usr/bin/systemctl", &["start", crate::ols::OLS_UNIT]).map(|()| None)
        }
        AdminStep::OlsVerify => {
            let include = crate::ols::open_include()?;
            if crate::ols::observe(&include)? != target {
                return Err(ExecutorError::PreconditionChanged);
            }
            let sites = journal_served_sites(&include, &target.0, records)?;
            durable::probe_with_retry(policy, &sites)?;
            verify_alias_tls(
                policy,
                &include,
                &target.0,
                &sites,
                &records.certificate_pairs,
                false,
                None,
            )?;
            durable::parent_unchanged(policy)?;
            if !server_checks(policy)?.webadmin_closed {
                return Err(ExecutorError::Drift);
            }
            Ok(None)
        }
        AdminStep::OlsStop => {
            match crate::ols::observe_current(&crate::ols::open_include()?)? {
                None => {}
                Some(live) if live == target => {}
                Some(_) => return Err(ExecutorError::Drift),
            }
            crate::ols::stop_and_wait(&ports).map(|()| None)
        }
        AdminStep::OlsBootstrapConfirm => {
            let facts = facts()?;
            if !facts.predecessor_confirmed() {
                return refuse(&facts);
            }
            Ok(None)
        }
        _ => Err(ExecutorError::BindingDenied),
    }
}

/// W872 (item 114): the served sites of a generation from the journal's provisions,
/// with their aliases, against the managed accounts and the ejected sites.
fn journal_served_sites(
    include: &std::os::fd::OwnedFd,
    generation: &Id,
    records: &rustiron_journal::OperationRecords,
) -> Result<Vec<crate::ols::ServedSite>, ExecutorError> {
    let managed = crate::ols::managed_accounts(include, generation)?;
    let provisions: Vec<_> = records
        .served
        .iter()
        .map(|p| {
            let site = &p.intent.site_id;
            (
                site.clone(),
                p.intent.hostname.clone(),
                records.served_aliases.get(site.as_str()).cloned(),
            )
        })
        .collect();
    crate::ols::served_from(&managed, &provisions, &records.ejected)
}

/// W872 (item 114): a page-cache step's site: the live generation must be the
/// expected one, the site managed in it, and served under a journaled hostname.
fn page_cache_target<'r>(
    site: &rustiron_contracts::approval::SiteId,
    expected: &(Id, rustiron_contracts::approval::Sha256Digest),
    records: &'r rustiron_journal::OperationRecords,
) -> Result<(SiteLayout, &'r rustiron_contracts::approval::Hostname), ExecutorError> {
    let include = crate::ols::open_include()?;
    let live = crate::ols::observe(&include)?;
    if &live != expected {
        return Err(ExecutorError::PreconditionChanged);
    }
    let layout = SiteLayout::derive(site);
    if !crate::ols::managed_accounts(&include, &live.0)?.contains(&layout.account) {
        return Err(ExecutorError::BindingDenied);
    }
    let hostname = &records
        .served
        .iter()
        .find(|provision| &provision.intent.site_id == site)
        .ok_or(ExecutorError::BindingDenied)?
        .intent
        .hostname;
    Ok((layout, hostname))
}
