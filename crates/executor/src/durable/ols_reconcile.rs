//! W846 (item 79): reconciliation and compensation of OLS changes and bootstraps, and the OLS status and history reads.

use super::*;

impl Executor {
    /// OLS recovery observation. A symlink is not effective state, so the
    /// predecessor is recorded only after a bounded recycle (reload) and
    /// identity probes for adopted sites and every registered provision; an
    /// interrupted activation found on its target is never claimed verified
    /// by observation (it stays `needs_attention` for the single signed restore).
    ///
    /// W384: without the effect mark, the activation never switched
    /// `current` and never asked for a reload; it only staged under new
    /// names. The admin helper allows no serving step in that state (only
    /// the preflight), so `reconcile` asks for none and records the live
    /// predecessor that the history before the operation explains.
    pub(super) fn reconcile_ols(
        &mut self,
        operation_id: &Id,
        intent: &Intent,
        effect_attempted: bool,
    ) -> Result<Operation, ExecutorError> {
        if ols::is_bootstrap_predecessor(&intent.predecessor_generation, &intent.predecessor_digest)
        {
            return self.reconcile_bootstrap(operation_id);
        }
        let policy = self.ols_policy()?;
        let include = ols::open_include()?;
        let predecessor = (
            intent.predecessor_generation.clone(),
            intent.predecessor_digest.clone(),
        );
        let observed = match ols::observe(&include) {
            Ok(live) if live == predecessor => {
                // W362: reload only over a `current` that the history before
                // this operation explains; a refusal records nothing.
                let established = self.established_before(operation_id)?;
                if let Some(checks) = ols::generation_refusal(&live, established.as_ref()) {
                    eprintln!(
                        "{{\"scope\":\"ols_reconcile\",\"content_addressed\":{},\"explained\":\"{:?}\"}}",
                        checks.0, checks.1
                    );
                    return Err(ExecutorError::Drift);
                }
                if !effect_attempted {
                    return Ok(self.journal.record_observation(
                        operation_id,
                        Some(&live.0),
                        Some(&live.1),
                    )?);
                }
                let socket = self.anchor.admin_socket.clone();
                if let Some(path) = socket.as_deref() {
                    // W222: a missing helper is a visible error, not "nothing ran".
                    admin_helper::reach(
                        path,
                        admin_helper::REACH_ATTEMPTS,
                        admin_helper::REACH_PAUSE,
                    )?;
                }
                let ask = |step| AdminRequest {
                    operation_id: operation_id.clone(),
                    step,
                };
                let stepped =
                    admin_helper::route(socket.as_deref(), &ask(AdminStep::OlsReload), || {
                        provision::run("/usr/bin/systemctl", &["reload", "lshttpd.service"])
                    })
                    .and_then(|()| self.restore_ejected_php(operation_id, socket.as_deref()))
                    .and_then(|()| {
                        admin_helper::route(socket.as_deref(), &ask(AdminStep::OlsVerify), || {
                            self.probe_registered(&policy)
                        })
                    });
                reconcile_step(stepped)?
                    .then(|| self.observe_restored_ols(&include, intent).ok())
                    .flatten()
            }
            _ => None,
        };
        let (generation, digest) = match &observed {
            Some((id, digest)) => (Some(id), Some(digest)),
            None => (None, None),
        };
        Ok(self
            .journal
            .record_observation(operation_id, generation, digest)?)
    }

    /// W382 (D-033): the reconcile of an interrupted bootstrap activation.
    /// Its predecessor is "no generation": no `current`, OLS stopped, and
    /// both ports closed. Through the admin helper, the read-only
    /// `ols_bootstrap_confirm` step decides those facts from the journal and
    /// the live host; in this process (D-016 lab mode) the executor reads
    /// them itself. Only a confirmation records the bootstrap predecessor:
    /// the journal then records `untouched`, or `failed_compensated` after
    /// the restore mark. Anything else records no observation
    /// (`needs_attention`), and a binding refusal is an error that records
    /// nothing. Nothing is started, stopped, or removed.
    pub(super) fn reconcile_bootstrap(
        &mut self,
        operation_id: &Id,
    ) -> Result<Operation, ExecutorError> {
        let confirmed = match self.anchor.admin_socket.clone() {
            Some(path) => {
                // W222: a missing helper is a visible error, not "nothing ran".
                admin_helper::reach(
                    &path,
                    admin_helper::REACH_ATTEMPTS,
                    admin_helper::REACH_PAUSE,
                )?;
                let request = AdminRequest {
                    operation_id: operation_id.clone(),
                    step: AdminStep::OlsBootstrapConfirm,
                };
                reconcile_step(admin_helper::route(Some(&path), &request, || {
                    Err(ExecutorError::Unavailable)
                }))?
            }
            None => {
                let policy = self.ols_policy()?;
                let include = ols::open_include()?;
                let facts = self.bootstrap_facts(&policy, &include, Some(operation_id))?;
                if !facts.predecessor_confirmed() {
                    eprintln!("{{\"scope\":\"ols_bootstrap_reconcile\",\"facts\":\"{facts:?}\"}}");
                }
                facts.predecessor_confirmed()
            }
        };
        let observed = confirmed.then(ols::bootstrap_generation);
        Ok(self.journal.record_observation(
            operation_id,
            observed.as_ref().map(|(id, _)| id),
            observed.as_ref().map(|(_, digest)| digest),
        )?)
    }

    /// W362: refuses the OLS restore of a predecessor that the history before
    /// `operation_id` does not explain, before the compensation mark, so a
    /// refusal records nothing and spends no compensation. Other resources
    /// and operations that the journal would not let compensate pass to the
    /// journal's own refusal.
    pub(super) fn ols_restore_refusal(&self, operation_id: &Id) -> Result<(), ExecutorError> {
        let Some(operation) = self.journal.status(operation_id)? else {
            return Ok(());
        };
        let intent = &operation.intent;
        let compensable = operation.state == RecordedState::NeedsAttention
            && operation.effect_attempted
            && !operation.compensation_attempted;
        if intent.resource_id != ols_resource()? || !compensable {
            return Ok(());
        }
        let predecessor = (
            intent.predecessor_generation.clone(),
            intent.predecessor_digest.clone(),
        );
        let established = self.established_before(operation_id)?;
        match ols::restore_refusal(&predecessor, established.as_ref()) {
            None => Ok(()),
            Some(checks) => {
                eprintln!(
                    "{{\"scope\":\"ols_compensate\",\"content_addressed\":{},\"explained\":\"{:?}\"}}",
                    checks.0, checks.1
                );
                Err(ExecutorError::Drift)
            }
        }
    }

    /// The single signed OLS restore: switch back only to a predecessor whose
    /// stored bytes still match its recorded digest, reload, probe, record.
    pub(super) fn compensate_ols(
        &mut self,
        operation_id: &Id,
        intent: &Intent,
    ) -> Result<Operation, ExecutorError> {
        if ols::is_bootstrap_predecessor(&intent.predecessor_generation, &intent.predecessor_digest)
        {
            // W355: the bootstrap restore: stop OLS, remove `current`.
            let restored = self.ols_policy().and_then(|policy| {
                let include = ols::open_include()?;
                self.restore_bootstrap(operation_id, &policy, &include)
                    .ok_or(ExecutorError::StepFailed)
            });
            let observed = restored.as_ref().ok();
            let recorded = self.journal.record_observation(
                operation_id,
                observed.map(|(id, _)| id),
                observed.map(|(_, digest)| digest),
            )?;
            return restored.map(|_| recorded);
        }
        let restored = self.ols_policy().and_then(|policy| {
            let include = ols::open_include()?;
            if ols::generation_digest(&include, &intent.predecessor_generation)?
                != intent.predecessor_digest
            {
                return Err(ExecutorError::Drift);
            }
            ols::switch(&include, &intent.predecessor_generation)?;
            let socket = self.anchor.admin_socket.clone();
            let ask = |step| AdminRequest {
                operation_id: operation_id.clone(),
                step,
            };
            admin_helper::route(socket.as_deref(), &ask(AdminStep::OlsReload), || {
                provision::run("/usr/bin/systemctl", &["reload", "lshttpd.service"])
            })?;
            self.restore_ejected_php(operation_id, socket.as_deref())?;
            admin_helper::route(socket.as_deref(), &ask(AdminStep::OlsVerify), || {
                self.probe_registered(&policy)
            })?;
            // W370: the restore of a page-cache change also deactivates the
            // plugin as the site and empties the site's storage, so an
            // interrupted plugin step never leaves the plugin active.
            if let Some(site) = self.page_cache_change_site(operation_id)? {
                admin_helper::route(socket.as_deref(), &ask(AdminStep::PageCacheRemove), || {
                    let hostname = self
                        .journal
                        .provision_for_site(&site)?
                        .ok_or(ExecutorError::Unavailable)?
                        .intent
                        .hostname;
                    page_cache::remove(
                        &provision::SiteLayout::derive(&site),
                        &policy.address,
                        &hostname,
                    )
                    .map(drop)
                })?;
            }
            self.observe_restored_ols(&include, intent)
        });
        let observed = restored.as_ref().ok();
        let recorded = self.journal.record_observation(
            operation_id,
            observed.map(|(id, _)| id),
            observed.map(|(_, digest)| digest),
        )?;
        restored.map(|_| recorded)
    }

    /// W387 (D-037): for an ejection, on its restored predecessor, enable
    /// and start the site's Rustiron PHP socket and sandbox timer again,
    /// which its stop step may have disabled. Nothing for an activation.
    pub(super) fn restore_ejected_php(
        &self,
        operation_id: &Id,
        socket: Option<&std::path::Path>,
    ) -> Result<(), ExecutorError> {
        let Some(site) = self.journal.ejection_site(operation_id)? else {
            return Ok(());
        };
        let account = provision::SiteLayout::derive(&site).account;
        let request = AdminRequest {
            operation_id: operation_id.clone(),
            step: AdminStep::EjectPhpRestore,
        };
        admin_helper::route(socket, &request, || {
            crate::ejection::restore_site_php(&account)
        })
    }

    /// Accepts recovery only on the exact predecessor. For eject, the
    /// managed vhost must be present before the standalone copy can move.
    pub(super) fn observe_restored_ols(
        &self,
        include: &std::os::fd::OwnedFd,
        intent: &Intent,
    ) -> Result<(Id, Sha256Digest), ExecutorError> {
        let live = ols::observe(include)?;
        if live.0 != intent.predecessor_generation || live.1 != intent.predecessor_digest {
            return Err(ExecutorError::Drift);
        }
        if let Some(site) = self.journal.ejection_site(&intent.operation_id)? {
            let account = site.account_name();
            if !ols::managed_accounts(include, &live.0)?.contains(&account) {
                return Err(ExecutorError::Drift);
            }
            ols::archive_ejected(&account, &intent.operation_id, &intent.grant_digest)?;
        }
        Ok(live)
    }

    /// W370: the site of the page-cache opt-in or opt-out that an
    /// operation records, if any.
    pub(super) fn page_cache_change_site(
        &self,
        operation_id: &Id,
    ) -> Result<Option<rustiron_contracts::approval::SiteId>, ExecutorError> {
        Ok(match self.journal.page_cache_site(operation_id)? {
            Some(site) => Some(site),
            None => self.journal.page_cache_opt_out_site(operation_id)?,
        })
    }

    /// W355: the bootstrap facts in this process (D-016 lab mode). The
    /// history is the journal's before `operation`, or before any new one.
    pub(super) fn bootstrap_facts(
        &self,
        policy: &crate::policy::OlsPolicy,
        include: &std::os::fd::OwnedFd,
        operation: Option<&Id>,
    ) -> Result<ols::BootstrapFacts, ExecutorError> {
        let history = self.ols_history(operation)?;
        let adopted: Vec<&str> = policy.adopted.iter().map(|s| s.name.as_str()).collect();
        ols::BootstrapFacts::observe(
            history,
            include,
            &policy.parent_sha256,
            &policy.ports()?,
            &adopted,
        )
    }

    /// W355: the bootstrap compensation. Stops OLS (through the helper when
    /// enrolled) and waits for the stopped state, then removes `current`.
    /// Returns the bootstrap generation to record only when all of that
    /// holds; otherwise prints the facts and returns `None`, so the
    /// operation stays `needs_attention`.
    pub(super) fn restore_bootstrap(
        &self,
        operation: &Id,
        policy: &crate::policy::OlsPolicy,
        include: &std::os::fd::OwnedFd,
    ) -> Option<(Id, Sha256Digest)> {
        let request = AdminRequest {
            operation_id: operation.clone(),
            step: AdminStep::OlsStop,
        };
        let stopped = admin_helper::route(self.anchor.admin_socket.as_deref(), &request, || {
            ols::stop_and_wait(&policy.ports()?)
        })
        .and_then(|()| ols::clear_current(include));
        let current = ols::observe_current(include);
        let restored = ols::bootstrap_restored(&stopped, &current);
        if restored.is_none() {
            eprintln!(
                "{{\"scope\":\"ols_bootstrap_compensation\",\"stop_and_clear\":\"{stopped:?}\",\"current\":\"{current:?}\"}}"
            );
        }
        restored
    }

    pub(super) fn ols_policy(&self) -> Result<crate::policy::OlsPolicy, ExecutorError> {
        let owner = self.anchor.owner_uid;
        let loaded = crate::policy::load(
            &crate::files::open_trusted_directory(&self.anchor.policy_dir, owner)?,
            owner,
        )?;
        loaded.policy.ols.ok_or(ExecutorError::Unavailable)
    }

    /// Read-only lab OLS observation for review: `current`, its digest and
    /// every drift check, against the journal and enrolled policy.
    /// W355: with no `current`, the live generation reported is the
    /// bootstrap one and `current` is `None`.
    pub fn ols_status(&self) -> Result<OlsStatus, ExecutorError> {
        let policy = self.ols_policy()?;
        let include = ols::open_include()?;
        let current = ols::observe_current(&include)?;
        let live = current.clone().unwrap_or_else(ols::bootstrap_generation);
        // W362: judged on `current` as observed; in the product profile an
        // empty history establishes the bootstrap generation.
        let established = self.ols_established()?;
        let generation = ols::current_checks(current.as_ref(), established.as_ref());
        let Some(socket) = self.anchor.admin_socket.as_deref() else {
            let adopted: Vec<&str> = policy.adopted.iter().map(|s| s.name.as_str()).collect();
            let report = ols::observe_drift(
                generation,
                &policy.parent_sha256,
                policy.webadmin_port,
                &adopted,
            );
            return Ok((current, live, report));
        };
        // W202: the server checks need the helper's reads under confinement.
        let checks = admin_helper::ols_status(socket)?;
        Ok((current, live, checks.report(generation)))
    }

    /// W357: the OLS generation the journal established before
    /// `operation`; `None` when nothing was established or an earlier
    /// operation is unresolved. W362: see [`ols::established_generation`]
    /// for an empty history.
    pub(super) fn established_before(
        &self,
        operation: &Id,
    ) -> Result<Option<(Id, Sha256Digest)>, ExecutorError> {
        Ok(ols::established_generation(
            self.ols_history(Some(operation))?,
        ))
    }

    /// W360: the OLS history before `operation` (or before a new one), with
    /// the bootstrap generation as the baseline: only a verified activation
    /// establishes a generation; a failed bootstrap re-establishes the start.
    ///
    /// W372: after a generation adoption, the adopted generation is the
    /// baseline instead of the bootstrap one, and an empty history
    /// establishes it ([`ols::with_adoption`]).
    pub(super) fn ols_history(
        &self,
        operation: Option<&Id>,
    ) -> Result<rustiron_journal::ResourceHistory, ExecutorError> {
        journal_ols_history(&self.journal, &ols_resource()?, operation)
    }

    /// W372: what established the OLS generation the checks compare with:
    /// `operation` (a verified activation), `adoption` (the generation
    /// form of `site_readopt`), `bootstrap` (the product rule for an empty
    /// history), `none` (lab, empty history) or `unresolved`.
    pub fn ols_established_by(&self) -> Result<&'static str, ExecutorError> {
        let own = self
            .journal
            .resource_history(&ols_resource()?, None, None)?;
        Ok(match own {
            rustiron_journal::ResourceHistory::Established(..) => "operation",
            rustiron_journal::ResourceHistory::Unresolved => "unresolved",
            rustiron_journal::ResourceHistory::Empty => {
                if self.journal.ols_adoption()?.is_some() {
                    "adoption"
                } else if cfg!(rustiron_profile = "product") {
                    "bootstrap"
                } else {
                    "none"
                }
            }
        })
    }

    /// W360: the OLS generation the journal established, under the rule of
    /// [`Self::ols_history`]. W362: see [`ols::established_generation`] for
    /// an empty history.
    pub(super) fn ols_established(&self) -> Result<Option<(Id, Sha256Digest)>, ExecutorError> {
        Ok(ols::established_generation(self.ols_history(None)?))
    }

    /// The in-process drift report for `live`, the `current` the caller
    /// already matched to the plan predecessor.
    pub(super) fn ols_drift(
        &self,
        ols_policy: &crate::policy::OlsPolicy,
        live: &(Id, Sha256Digest),
    ) -> Result<ols::DriftReport, ExecutorError> {
        let established = self.ols_established()?;
        let adopted: Vec<&str> = ols_policy
            .adopted
            .iter()
            .map(|site| site.name.as_str())
            .collect();
        Ok(ols::observe_drift(
            ols::current_checks(Some(live), established.as_ref()),
            &ols_policy.parent_sha256,
            ols_policy.webadmin_port,
            &adopted,
        ))
    }
}

/// Checks the rollback fence and reads the pending OLS action while the
/// caller holds the journal lease.
pub(crate) fn pending_boot_activation(
    anchor: &TrustAnchor,
    host: &Id,
    epoch: &Id,
    journal: &FixtureJournal,
) -> Result<Option<ols::boot_guard::PendingActivation>, ExecutorError> {
    let mark = mark::read(anchor)?;
    mark::check(mark.as_ref(), host, epoch, journal.admission_count()?)?;
    let resource = ols_resource()?;
    let Some(operation) = journal.unresolved_operation(&resource)? else {
        return Ok(None);
    };
    let history = journal_ols_history(journal, &resource, Some(&operation.intent.operation_id))?;
    Ok(Some(ols::boot_guard::pending_activation(
        &operation, history,
    )))
}

pub(super) fn journal_ols_history(
    journal: &FixtureJournal,
    resource: &Id,
    operation: Option<&Id>,
) -> Result<rustiron_journal::ResourceHistory, ExecutorError> {
    let adoption = journal.ols_adoption()?;
    let baseline = adoption.clone().unwrap_or_else(ols::bootstrap_generation);
    let history = journal.resource_history(resource, operation, Some(&baseline))?;
    Ok(ols::with_adoption(history, adoption))
}

/// Succeeded provisions split into still-managed and ejected sites.
///
/// Last-known-good restore probes both. Adopted sites are probed separately.
pub(crate) fn split_registered<'a>(
    succeeded: &'a [rustiron_contracts::approval::SiteId],
    ejected: &'a [rustiron_contracts::approval::SiteId],
) -> (
    Vec<&'a rustiron_contracts::approval::SiteId>,
    Vec<&'a rustiron_contracts::approval::SiteId>,
) {
    let active = succeeded
        .iter()
        .filter(|site| !ejected.contains(site))
        .collect();
    let ejected = ejected
        .iter()
        .filter(|site| succeeded.contains(site))
        .collect();
    (active, ejected)
}

impl Executor {
    pub(super) fn registered_sites(&self) -> Result<Vec<ols::ServedSite>, ExecutorError> {
        let ejected = self.journal.ejected_sites()?;
        let succeeded = self.journal.succeeded_sites()?;
        let (active, ejected) = split_registered(&succeeded, &ejected);
        let active: Vec<_> = active.into_iter().cloned().collect();
        let ejected: Vec<_> = ejected.into_iter().cloned().collect();
        let mut sites = self.served(&active, false)?;
        sites.extend(self.served(&ejected, true)?);
        Ok(sites)
    }

    /// W519-F1 (D-085): probes the registered sites that the live
    /// generation names, and every ejected site, as the admin helper's
    /// verification does. A site that a signed activation took offline is
    /// not probed.
    pub(super) fn probe_registered(
        &self,
        policy: &crate::policy::OlsPolicy,
    ) -> Result<(), ExecutorError> {
        let include = ols::open_include()?;
        let (live, _) = ols::observe(&include)?;
        let named = ols::managed_accounts(&include, &live)?;
        let sites = generation_sites(self.registered_sites()?, &named);
        probe_with_retry(policy, &sites)
    }
}

/// W519-F1: the registered sites that a generation naming `named`
/// accounts serves, plus every ejected site.
pub(super) fn generation_sites(
    registered: Vec<ols::ServedSite>,
    named: &[String],
) -> Vec<ols::ServedSite> {
    registered
        .into_iter()
        .filter(|site| site.ejected || named.contains(&site.account))
        .collect()
}

/// OLS graceful reload takes a moment; probe for up to about 10 seconds.
pub(crate) fn probe_with_retry(
    policy: &crate::policy::OlsPolicy,
    sites: &[ols::ServedSite],
) -> Result<(), ExecutorError> {
    for _ in 0..20 {
        std::thread::sleep(std::time::Duration::from_millis(500));
        if ols::probe_all(
            &policy.address,
            policy.tls_address.as_deref(),
            &policy.adopted,
            sites,
        )
        .is_ok()
        {
            return Ok(());
        }
    }
    // W511 (P08): name the sites that did not answer with their identity,
    // so the operator need not repeat the activation to find them.
    let failed: Vec<&str> = sites
        .iter()
        .filter(|site| {
            ols::probe_all(
                &policy.address,
                policy.tls_address.as_deref(),
                &[],
                std::slice::from_ref(*site),
            )
            .is_err()
        })
        .map(|site| site.account.as_str())
        .collect();
    eprintln!(
        "{}",
        serde_json::json!({"scope": "ols_verify_probe", "unanswered_sites": failed})
    );
    Err(ExecutorError::ProbeFailed)
}

/// `ols-status`: `current` (`None` when absent), the generation that stands
/// for it (the bootstrap one when absent), and the drift checks.
/// W427 (D-052): an activation that serves a site with the cache-on recipe
/// needs a tested OLS version, because the post-password bypass depends on
/// it (W426-F1). An eject is the recovery path and is never held back.
pub(super) fn page_cache_ols_ok(eject: bool, sites: &[ols::ServedSite], tested: bool) -> bool {
    let needed = !eject && sites.iter().any(|site| site.lscache);
    if needed && !tested {
        eprintln!("{{\"scope\":\"ols_activate\",\"page_cache_ols_tested\":false}}");
    }
    !needed || tested
}

pub type OlsStatus = (
    Option<(Id, Sha256Digest)>,
    (Id, Sha256Digest),
    ols::DriftReport,
);

/// What one generation change does besides rendering (W368): an activation,
/// optionally with one page-cache change, or an ejection.
pub(super) enum Change<'a> {
    Activate(Option<&'a PageCacheChange>),
    Eject {
        site: &'a rustiron_contracts::approval::SiteId,
        account: &'a str,
        static_hostname: Option<&'a rustiron_contracts::approval::Hostname>,
    },
}

/// One site's page-cache change in an activation: the opt-in (W368) or the
/// opt-out (W370), with its approved recipe (W395).
pub(super) enum PageCacheChange {
    OptIn(
        rustiron_contracts::approval::SiteId,
        rustiron_contracts::approval::PageCacheRecipe,
    ),
    OptOut(
        rustiron_contracts::approval::SiteId,
        rustiron_contracts::approval::PageCacheRecipe,
    ),
}

impl PageCacheChange {
    pub(super) fn site(&self) -> &rustiron_contracts::approval::SiteId {
        match self {
            Self::OptIn(site, _) | Self::OptOut(site, _) => site,
        }
    }
}

/// The hostname of a served site of the generation being applied.
pub(super) fn served_hostname<'a>(
    sites: &'a [ols::ServedSite],
    site: &rustiron_contracts::approval::SiteId,
) -> Result<&'a rustiron_contracts::approval::Hostname, ExecutorError> {
    let account = provision::SiteLayout::derive(site).account;
    sites
        .iter()
        .find(|served| served.account == account)
        .map(|served| &served.hostname)
        .ok_or(ExecutorError::Unavailable)
}

/// W384: one JSON line (executor log) per staging: what happened to the
/// folder under the target id, the quarantine name it now has, and the
/// staging leftovers that `generations` holds. Names only, no paths.
pub(super) fn stage_line(
    include: &std::os::fd::OwnedFd,
    operation: &Id,
    target: &Id,
    staged: Result<&ols::Staged, &ExecutorError>,
) {
    let (outcome, quarantined) = match staged {
        Ok(ols::Staged::Reused) => ("reused", None),
        Ok(ols::Staged::Written) => ("written", None),
        Ok(ols::Staged::Quarantined(name)) => ("quarantined", Some(name.as_str())),
        Err(error) => (error.code(), None),
    };
    let leftovers = ols::leftovers(include).ok();
    eprintln!(
        "{}",
        serde_json::json!({
            "scope": "ols_stage",
            "operation_id": operation.as_str(),
            "target": target.as_str(),
            "staged": outcome,
            "quarantined": quarantined,
            "leftovers": leftovers,
        })
    );
}

#[cfg(test)]
mod page_cache_ols_tests {
    use super::page_cache_ols_ok;
    use crate::ols::ServedSite;

    fn site(account: &str, lscache: bool) -> ServedSite {
        ServedSite {
            account: account.to_owned(),
            alias_hostname: None,
            hostname: rustiron_contracts::approval::Hostname::try_from(format!(
                "{}.example.test",
                account.trim_start_matches("rs_")
            ))
            .unwrap(),
            ejected: false,
            static_ejected: false,
            lscache,
            tls_alias: None,
            tls: None,
            acme: false,
            proxy: None,
        }
    }

    #[test]
    fn a_cached_site_needs_a_tested_ols_except_for_an_eject() {
        let cached = [site("rs_a", true), site("rs_b", false)];
        let plain = [site("rs_a", false), site("rs_b", false)];
        assert!(!page_cache_ols_ok(false, &cached, false));
        assert!(page_cache_ols_ok(false, &cached, true));
        assert!(page_cache_ols_ok(false, &plain, false));
        assert!(page_cache_ols_ok(true, &cached, false));
    }
}
