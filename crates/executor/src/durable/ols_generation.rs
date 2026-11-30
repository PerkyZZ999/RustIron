//! W846 (item 79): OLS generations: activation, site ejection, the served set, and applying a generation.

use super::*;

impl Executor {
    /// Signed lab OLS `config_activate`: render the listener generation for
    /// the enrolled adopted sites, the named succeeded provisions and every
    /// ejected site, record intent, switch, test, reload and require every
    /// site's identity probe.
    pub fn activate_ols(
        &mut self,
        request: &AdmissionRequest<'_>,
    ) -> Result<Admitted<Operation>, ExecutorError> {
        let (plan, grant, enrolled) = verified_ols(&self.anchor, request)?;
        self.check_enrolled_identity(&enrolled)?;
        let digests = (plan.digest(), grant_digest(grant.as_bytes()));
        if let Some(existing) = self.replay_status(request, &digests)? {
            return Ok(Admitted::Existing(existing));
        }
        let ejected = self.journal.ejected_sites()?;
        if plan.site_ids().iter().any(|site| ejected.contains(site)) {
            return Err(ExecutorError::PreconditionChanged);
        }
        let mut sites = self.served(plan.site_ids(), false)?;
        sites.extend(self.served(&ejected, true)?);
        let (expected, expected_digest) = plan.expected();
        // W368: a v2 plan opts one served site in to the page cache. The
        // site must already be served by the predecessor generation (so a
        // bootstrap never opts in) and must not be opted in. W370: a v3 plan
        // opts one opted-in site out; a site that the lab policy lists for
        // storage cannot opt out. A later v2 plan re-enables the site.
        // W395: the opt-out names the recipe of the site's opt-in.
        let page_cache = match (plan.page_cache(), plan.page_cache_opt_out()) {
            (Some(opt_in), None) => Some(PageCacheChange::OptIn(
                opt_in.site_id().clone(),
                opt_in.recipe(),
            )),
            (None, Some(opt_out)) => Some(PageCacheChange::OptOut(
                opt_out.site_id().clone(),
                opt_out.recipe(),
            )),
            _ => None,
        };
        if let Some(change) = &page_cache {
            let site = change.site();
            self.refuse_proxy_site(site)?;
            let account = provision::SiteLayout::derive(site).account;
            let served = ols::open_include()
                .and_then(|include| ols::managed_accounts(&include, expected))?;
            let opted_in = self.journal.page_cache_sites()?.contains(site);
            let listed = enrolled
                .ols
                .as_ref()
                .is_some_and(|ols| ols.lscache.contains(site));
            let admitted = match change {
                PageCacheChange::OptIn(..) => !opted_in,
                PageCacheChange::OptOut(_, recipe) => {
                    opted_in
                        && !listed
                        && self.journal.page_cache_site_recipe(site)?
                            == Some(page_cache::recipe_name(*recipe))
                }
            };
            if !served.contains(&account) || !admitted {
                return Err(ExecutorError::PreconditionChanged);
            }
        }
        let base = IntentBase {
            grant_id: grant.grant_id().clone(),
            nonce: grant.nonce().clone(),
            digests,
            predecessor: (expected.clone(), expected_digest.clone()),
            expires_at: grant.expires_at(),
            compensation_valid_until: grant.compensation_valid_until(),
        };
        self.apply_generation(
            request,
            &enrolled,
            base,
            sites,
            Change::Activate(page_cache.as_ref()),
        )
    }

    /// Signed `site_eject`: render a standalone vhost outside the include
    /// and serve it through the new generation. On success the journal
    /// records the site as ejected, and activations can no longer name it.
    pub fn eject_site(
        &mut self,
        request: &AdmissionRequest<'_>,
    ) -> Result<Admitted<Operation>, ExecutorError> {
        let (plan, grant, enrolled) = verified_eject(&self.anchor, request)?;
        self.check_enrolled_identity(&enrolled)?;
        let digests = (plan.digest(), grant_digest(grant.as_bytes()));
        if let Some(existing) = self.replay_status(request, &digests)? {
            return Ok(Admitted::Existing(existing));
        }
        let site = plan.site_id().clone();
        let mut ejected = self.journal.ejected_sites()?;
        let (expected, expected_digest) = plan.expected();
        let include = ols::open_include()?;
        let account = provision::SiteLayout::derive(&site).account;
        let provision = self
            .journal
            .provision_for_site(&site)?
            .filter(|provision| provision.state.is_owned())
            .ok_or(ExecutorError::PreconditionChanged)?;
        self.refuse_proxy_site(&site)?;
        let reserved = self.journal.import_alias(&provision.intent.operation_id)?;
        let static_hostname = match (plan.names(), plan.static_hostname(), reserved.as_ref()) {
            // W511-F2 (P08): a static import has a standalone vhost only as
            // the certified alias pair (D-077) or the signed single-name
            // static handover (D-097). Its schema 1 eject would run the
            // WordPress check after the switch and fail, so it is refused
            // before intent.
            (None, None, None)
                if self
                    .journal
                    .import_status(&provision.intent.operation_id)?
                    .is_some_and(|import| import.facts.is_static()) =>
            {
                return Err(ExecutorError::PreconditionChanged);
            }
            (None, None, None) => None,
            (Some((primary, alias)), None, Some(reserved))
                if primary == &provision.intent.hostname && alias == reserved =>
            {
                if !enrolled.alias_certificate_enabled() || self.anchor.admin_socket.is_none() {
                    return Err(ExecutorError::Unavailable);
                }
                if self.journal.installed_certificate_alias(&site)?.as_ref() != Some(alias)
                    || ejected.contains(&site)
                {
                    return Err(ExecutorError::PreconditionChanged);
                }
                for secure in [false, true] {
                    let (id, digest) =
                        crate::certificate::require_pair_mapping(&account, primary, alias, secure)?;
                    if &id != expected || &digest != expected_digest {
                        return Err(ExecutorError::PreconditionChanged);
                    }
                }
                None
            }
            (None, Some(hostname), None) if hostname == &provision.intent.hostname => {
                if provision.state != rustiron_journal::ProvisionState::Succeeded
                    || !self
                        .journal
                        .import_status(&provision.intent.operation_id)?
                        .is_some_and(|import| {
                            import.facts.is_static()
                                && import.facts.source_hostname.is_none()
                                && import.facts.alias_hostname.is_none()
                                && import.is_complete()
                        })
                    || self.journal.installed_certificate_alias(&site)?.is_some()
                    || ejected.contains(&site)
                {
                    return Err(ExecutorError::PreconditionChanged);
                }
                let has_tls = self.journal.installed_certificate(&site)?.is_some();
                if !enrolled.static_eject_enabled(has_tls) || self.anchor.admin_socket.is_none() {
                    return Err(ExecutorError::Unavailable);
                }
                if enrolled.ols.as_ref().is_some_and(|ols| {
                    ols.adopted
                        .iter()
                        .any(|adopted| &adopted.hostname == hostname)
                }) {
                    return Err(ExecutorError::PreconditionChanged);
                }
                let (id, digest) =
                    crate::certificate::require_single_static_mapping(&account, hostname, has_tls)?;
                if &id != expected || &digest != expected_digest {
                    return Err(ExecutorError::PreconditionChanged);
                }
                Some(hostname)
            }
            _ => return Err(ExecutorError::PreconditionChanged),
        };
        let managed: Vec<rustiron_contracts::approval::SiteId> =
            ols::managed_accounts(&include, expected)?
                .iter()
                .filter_map(|name| name.strip_prefix("rs_"))
                .filter_map(|id| rustiron_contracts::approval::SiteId::try_from(id.to_owned()).ok())
                .collect();
        if ejected.contains(&site) || !managed.contains(&site) {
            return Err(ExecutorError::PreconditionChanged);
        }
        if ols::has_eject_marker(&account)? {
            return Err(ExecutorError::Collision);
        }
        let remaining: Vec<_> = managed.into_iter().filter(|other| other != &site).collect();
        ejected.push(site.clone());
        let mut sites = self.served(&remaining, false)?;
        sites.extend(self.served(&ejected, true)?);
        if static_hostname.is_some()
            && let Some(target) = sites.iter_mut().find(|served| served.account == account)
        {
            target.static_ejected = true;
        }
        let base = IntentBase {
            grant_id: grant.grant_id().clone(),
            nonce: grant.nonce().clone(),
            digests,
            predecessor: (expected.clone(), expected_digest.clone()),
            expires_at: grant.expires_at(),
            compensation_valid_until: grant.compensation_valid_until(),
        };
        self.apply_generation(
            request,
            &enrolled,
            base,
            sites,
            Change::Eject {
                site: &site,
                account: &account,
                static_hostname,
            },
        )
    }

    /// Served-site entries for owned provisions (succeeded, or adopted by a
    /// re-adoption, W372), from the journal only.
    pub(super) fn served(
        &self,
        site_ids: &[rustiron_contracts::approval::SiteId],
        ejected: bool,
    ) -> Result<Vec<ols::ServedSite>, ExecutorError> {
        let static_ejected = if ejected {
            self.journal.static_ejected_sites()?
        } else {
            Vec::new()
        };
        site_ids
            .iter()
            .map(|site| {
                let provision = self
                    .journal
                    .provision_for_site(site)?
                    .filter(|provision| provision.state.is_owned())
                    .ok_or(ExecutorError::PreconditionChanged)?;
                // W462: the site's latest installed certificate. D-064
                // (W471-F1): an ejected site keeps it, so its standalone vhost
                // and the TLS listener keep serving HTTPS.
                let tls = self
                    .journal
                    .installed_certificate(site)?
                    .map(|(sha, _)| sha);
                let alias_hostname = self.journal.import_alias(&provision.intent.operation_id)?;
                let tls_alias = self.journal.installed_certificate_alias(site)?;
                if tls_alias.is_some() && tls_alias != alias_hostname {
                    return Err(ExecutorError::PreconditionChanged);
                }
                // W574 (D-095): a proxy site's journaled routes.
                let proxy = self.journal.proxy_facts(&provision.intent.operation_id)?;
                Ok(ols::ServedSite {
                    account: provision::SiteLayout::derive(site).account,
                    alias_hostname,
                    hostname: provision.intent.hostname,
                    ejected,
                    static_ejected: ejected && static_ejected.contains(site),
                    lscache: false,
                    tls,
                    tls_alias,
                    acme: false,
                    proxy,
                })
            })
            .collect()
    }

    /// The shared activation path: render (sites in account order), bind the
    /// intent to the plan's expected predecessor, re-observe live state and
    /// drift, record intent (an ejection also binds its site), write an
    /// ejected copy, stage, switch, test, reload, probe every site, and on
    /// any unverified outcome run the single signed restore.
    pub(super) fn apply_generation(
        &mut self,
        request: &AdmissionRequest<'_>,
        enrolled: &crate::policy::Policy,
        base: IntentBase,
        mut sites: Vec<ols::ServedSite>,
        change: Change<'_>,
    ) -> Result<Admitted<Operation>, ExecutorError> {
        let ols_policy = enrolled.ols.clone().ok_or(ExecutorError::Unavailable)?;
        check_alias_sites(enrolled, &ols_policy, &sites)?;
        let (eject, page_cache) = match change {
            Change::Activate(page_cache) => (None, page_cache),
            Change::Eject {
                site,
                account,
                static_hostname,
            } => (Some((site, account, static_hostname)), None),
        };
        sites.sort_by(|a, b| a.account.cmp(&b.account));
        self.mark_cache_and_acme(&ols_policy, page_cache, &mut sites)?;
        let include = ols::open_include()?;
        let (current, current_digest) = base.predecessor.clone();
        let generation = ols::render_with_tls(
            &ols_policy.listener,
            &ols_policy.address,
            ols_policy.tls_address.as_deref(),
            &ols_policy.adopted,
            &sites,
        );
        let target_digest = ols::digest(&generation);
        let target = ols::generation_id(&target_digest);
        if target == current {
            return Err(ExecutorError::GenerationCurrent);
        }
        let intent = generation_intent(
            request,
            enrolled,
            base,
            (&current, &current_digest),
            (&target, &target_digest),
        )?;
        if let Some(existing) = self.journal.existing(&intent)? {
            return Ok(Admitted::Existing(existing));
        }
        // W355: no `current` is the bootstrap state only for a plan that
        // names the bootstrap predecessor; it then starts instead of reloads.
        let live = ols::observe_current(&include)?;
        let mode = ols::activation_mode(live.as_ref(), &(current.clone(), current_digest.clone()))?;
        let socket = self.anchor.admin_socket.clone();
        // In-process (D-016 lab mode) drift is refused before any journal
        // row. Through the helper (W200) the request needs a journaled
        // operation, so the intent is recorded first and a drifted
        // activation ends `untouched`, an audit record with no effect.
        // W359: the generation checks, which need no helper, refuse before
        // intent in both modes, so a refusal records nothing. W360: they
        // judge the `current` that `activation_mode` matched to the plan
        // predecessor (one read), so the predecessor the intent records is
        // the one checked; a second read could see another generation.
        let predecessor = (current.clone(), current_digest);
        self.refuse_drift_before_intent(
            &ols_policy,
            &include,
            socket.as_deref(),
            mode,
            &predecessor,
            eject.is_some(),
            &sites,
        )?;
        let now = request.now.ok_or(ExecutorError::TimeDenied)?;
        let operation = intent.operation_id.clone();
        let recorded = self.admit(signed_inputs(request)?, |journal| {
            match (eject, page_cache) {
                (Some((site, _, Some(hostname))), _) => {
                    journal.record_static_ejection_intent(&intent, site, hostname, now)
                }
                (Some((site, _, None)), _) => journal.record_ejection_intent(&intent, site, now),
                (None, Some(PageCacheChange::OptIn(site, recipe))) => journal
                    .record_page_cache_intent(&intent, site, page_cache::recipe_name(*recipe), now),
                (None, Some(PageCacheChange::OptOut(site, recipe))) => journal
                    .record_page_cache_opt_out_intent(
                        &intent,
                        site,
                        page_cache::recipe_name(*recipe),
                        now,
                    ),
                (None, None) => journal.record_intent(&intent, now),
            }
        })?;
        let Admitted::New(_) = recorded else {
            return Err(ExecutorError::ReplayDenied);
        };
        self.fault(Fault::AfterOlsIntent)?;
        let ask = |step| AdminRequest {
            operation_id: operation.clone(),
            step,
        };
        if let Some(socket) = socket.as_deref() {
            let clean = match mode {
                ols::ActivationMode::Running => {
                    // W357: the intent is already recorded, so the latest
                    // operation is this one; compare with the generation the
                    // journal established before it, as the in-process check
                    // does before intent. W359: generation drift is refused
                    // before intent, so this is a recheck for a change since.
                    // W360: a refusal records the plan predecessor, which
                    // the check before intent found established; an
                    // `untouched` operation establishes nothing of its own.
                    let established = self.established_before(&operation)?;
                    let live = ols::observe(&include)?;
                    let generation = ols::current_checks(Some(&live), established.as_ref());
                    let drift = ols::preflight_report(
                        admin_helper::request(socket, &ask(AdminStep::OlsPreflight)),
                        generation,
                    );
                    if !drift.is_some_and(|drift| drift.clean()) {
                        eprintln!("{{\"scope\":\"ols_activate\",\"drift\":\"{drift:?}\"}}");
                    }
                    let page_cache = page_cache_ols_ok(
                        eject.is_some(),
                        &sites,
                        drift.is_some_and(|drift| drift.page_cache_ols_tested),
                    );
                    drift.is_some_and(|drift| drift.clean()) && page_cache
                }
                // The helper decides the bootstrap facts itself from the
                // journaled predecessor; only a bare `ok` passes.
                ols::ActivationMode::Bootstrap => matches!(
                    admin_helper::request(socket, &ask(AdminStep::OlsPreflight)),
                    Ok(admin_helper::Reply::Done(None))
                ),
            };
            if !clean {
                self.journal.record_observation(
                    &operation,
                    Some(&current),
                    Some(&intent.predecessor_digest),
                )?;
                return Err(ExecutorError::Drift);
            }
        }
        // W384: the target is written in a temporary sibling folder and gets
        // its id only when complete and read back. A folder under the id is
        // reused only when identical; one with other files is moved aside,
        // never trusted and never deleted.
        let staged = ols::prepare(&include, &target, &generation, &operation);
        let staged = match staged {
            Ok(staging) => {
                self.fault(Fault::DuringOlsStaging)?;
                ols::publish(&include, &target, staging)
            }
            Err(error) => Err(error),
        };
        stage_line(&include, &operation, &target, staged.as_ref());
        if let Err(error) = staged {
            self.journal.record_observation(
                &operation,
                Some(&current),
                Some(&intent.predecessor_digest),
            )?;
            return Err(error);
        }
        self.journal.mark_effect_attempted(&operation)?;
        self.fault(Fault::AfterOlsEffectMark)?;
        let socket = socket.as_deref();
        let standalone = write_ejected_vhost(eject, &sites, &operation, &intent.grant_digest);
        let served = standalone
            .and_then(|()| ols::switch(&include, &target))
            .and_then(|()| {
                admin_helper::route(socket, &ask(AdminStep::OlsConfigTest), || {
                    crate::ols::config_test()
                })
            })
            .and_then(|()| {
                admin_helper::route(socket, &ask(mode.serving_step()), || {
                    if mode == ols::ActivationMode::Bootstrap {
                        let facts =
                            self.bootstrap_facts(&ols_policy, &include, Some(&operation))?;
                        let target = (target.clone(), target_digest.clone());
                        if !facts.hold(ols::BootstrapStage::Start(&target)) {
                            return Err(ExecutorError::Drift);
                        }
                    }
                    provision::run(
                        "/usr/bin/systemctl",
                        &[mode.systemctl_verb(), ols::OLS_UNIT],
                    )
                })
            });
        if served.is_ok() {
            self.fault(Fault::AfterOlsServing)?;
        }
        let activated = served
            .and_then(|()| match eject {
                // W387 (D-037): OLS now starts the site's PHP itself. Stop
                // and disable the site's Rustiron PHP units, and require a
                // PHP answer without them, before the verification.
                Some((site, account, static_hostname)) => {
                    admin_helper::route(socket, &ask(AdminStep::EjectPhpStop), || {
                        let probe = if static_hostname.is_some() {
                            let tls = sites
                                .iter()
                                .find(|served| served.account == account)
                                .is_some_and(|served| served.tls.is_some());
                            crate::ejection::EjectProbe::StaticSingle { tls }
                        } else {
                            crate::ejection::EjectProbe::WordPress
                        };
                        crate::ejection::stop_site_php(
                            account,
                            &ols_policy.address,
                            ols_policy.tls_address.as_deref(),
                            served_hostname(&sites, site)?,
                            probe,
                        )
                    })
                }
                None => Ok(()),
            })
            .and_then(|()| {
                admin_helper::route(socket, &ask(AdminStep::OlsVerify), || {
                    probe_with_retry(&ols_policy, &sites)
                        .and_then(|()| parent_unchanged(&ols_policy))
                        .and_then(|()| match mode {
                            ols::ActivationMode::Running => Ok(()),
                            ols::ActivationMode::Bootstrap => {
                                admin_helper::server_checks(&ols_policy)?
                                    .webadmin_closed
                                    .then_some(())
                                    .ok_or(ExecutorError::Drift)
                            }
                        })
                })
            })
            .and_then(|()| match page_cache {
                // W368: the site now has its own cache storage and every
                // site answered; install the plugin as the site. A failure
                // here takes the same single signed restore as a failed probe.
                Some(PageCacheChange::OptIn(site, recipe)) => {
                    admin_helper::route(socket, &ask(AdminStep::PageCacheInstall), || {
                        page_cache::install(
                            &provision::SiteLayout::derive(site),
                            &self.anchor.recipes_dir,
                            &ols_policy.address,
                            served_hostname(&sites, site)?,
                            *recipe,
                        )
                        .map(drop)
                    })
                }
                // W370: the site's vhost now has the cache module off and
                // every site answered; deactivate the plugin as the site and
                // empty the site's storage.
                Some(PageCacheChange::OptOut(site, _)) => {
                    admin_helper::route(socket, &ask(AdminStep::PageCacheRemove), || {
                        page_cache::remove(
                            &provision::SiteLayout::derive(site),
                            &ols_policy.address,
                            served_hostname(&sites, site)?,
                        )
                        .map(drop)
                    })
                }
                None => Ok(()),
            });
        let observed = ols::observe(&include).ok();
        if activated.is_ok() && observed.as_ref() == Some(&(target, target_digest)) {
            let (id, digest) = observed.unwrap_or_else(|| unreachable!());
            return Ok(Admitted::New(self.journal.record_observation(
                &operation,
                Some(&id),
                Some(&digest),
            )?));
        }
        // Not verified: block, then the single signed restore of the previous generation.
        self.journal.record_observation(&operation, None, None)?;
        if mode == ols::ActivationMode::Bootstrap {
            // W355: back to "no generation": stop OLS, remove `current`.
            let marked = self.journal.begin_compensation(&operation, now);
            if marked.is_ok() {
                self.fault(Fault::AfterOlsRestoreMark)?;
            }
            let restored = marked
                .map_err(ExecutorError::from)
                .map(|_| self.restore_bootstrap(&operation, &ols_policy, &include));
            let (id, digest) = match restored {
                Ok(Some((id, digest))) => (Some(id), Some(digest)),
                _ => (None, None),
            };
            self.journal
                .record_observation(&operation, id.as_ref(), digest.as_ref())?;
            return Err(activated.err().unwrap_or(ExecutorError::StepFailed));
        }
        let marked = self.journal.begin_compensation(&operation, now);
        if marked.is_ok() {
            self.fault(Fault::AfterOlsRestoreMark)?;
        }
        let restored = marked
            .map_err(ExecutorError::from)
            .and_then(|_| ols::switch(&include, &current))
            .and_then(|()| {
                admin_helper::route(socket, &ask(AdminStep::OlsReload), || {
                    provision::run("/usr/bin/systemctl", &["reload", "lshttpd.service"])
                })
            })
            .and_then(|()| self.restore_ejected_php(&operation, socket))
            .and_then(|()| {
                admin_helper::route(socket, &ask(AdminStep::OlsVerify), || {
                    self.probe_registered(&ols_policy)
                })
            })
            .and_then(|()| match page_cache {
                // W370: after the restore, a page-cache change never leaves
                // the plugin active or entries in the site's storage. A
                // failed removal leaves the operation unverified.
                Some(change) => {
                    admin_helper::route(socket, &ask(AdminStep::PageCacheRemove), || {
                        page_cache::remove(
                            &provision::SiteLayout::derive(change.site()),
                            &ols_policy.address,
                            served_hostname(&sites, change.site())?,
                        )
                        .map(drop)
                    })
                }
                None => Ok(()),
            })
            .and_then(|()| self.observe_restored_ols(&include, &intent));
        let (id, digest) = restored
            .as_ref()
            .map_or((None, None), |(id, digest)| (Some(id), Some(digest)));
        self.journal.record_observation(&operation, id, digest)?;
        Err(activated.err().unwrap_or(ExecutorError::StepFailed))
    }
}

/// W869 (item 111): an alias certificate or a static alias vhost only where the
/// enrolled policy allows it, and never over an adopted hostname.
fn check_alias_sites(
    enrolled: &crate::policy::Policy,
    ols_policy: &crate::policy::OlsPolicy,
    sites: &[ols::ServedSite],
) -> Result<(), ExecutorError> {
    for site in sites {
        if site.tls_alias.is_some() && !enrolled.alias_certificate_enabled() {
            return Err(ExecutorError::Unavailable);
        }
        if let Some(alias) = &site.alias_hostname {
            if !ols_policy.http_is_loopback()
                || !enrolled
                    .migration
                    .as_ref()
                    .is_some_and(|migration| migration.static_alias_http)
            {
                return Err(ExecutorError::Unavailable);
            }
            if ols_policy
                .adopted
                .iter()
                .any(|adopted| &adopted.hostname == alias || adopted.hostname == site.hostname)
            {
                return Err(ExecutorError::PreconditionChanged);
            }
        }
    }
    Ok(())
}

impl Executor {
    /// W869 (item 111): which sites render the cache module, and which serve the ACME challenge.
    fn mark_cache_and_acme(
        &self,
        ols_policy: &crate::policy::OlsPolicy,
        page_cache: Option<&PageCacheChange>,
        sites: &mut [ols::ServedSite],
    ) -> Result<(), ExecutorError> {
        // W368: cache storage for the policy list (lab), every opted-in
        // site, and this plan's opt-in site. W370: never for this plan's
        // opt-out site; every other vhost renders the cache module off.
        let mut cache_sites = ols_policy.lscache.clone();
        cache_sites.extend(self.journal.page_cache_sites()?);
        match page_cache {
            Some(PageCacheChange::OptIn(site, _)) => cache_sites.push(site.clone()),
            Some(PageCacheChange::OptOut(site, _)) => cache_sites.retain(|other| other != site),
            None => {}
        }
        let cached: Vec<String> = cache_sites
            .iter()
            .map(|site| provision::SiteLayout::derive(site).account)
            .collect();
        for site in sites.iter_mut() {
            site.lscache = cached.contains(&site.account);
            // W461 (D-059): until slice 3 journals issuance, an existing
            // webroot decides whether the vhost serves the challenge.
            site.acme = !site.ejected && ols::acme_webroot_present(&site.account);
        }
        Ok(())
    }
}

/// W869 (item 111): the intent of one OLS generation change, bound to the plan's
/// expected predecessor and the rendered target.
fn generation_intent(
    request: &AdmissionRequest<'_>,
    enrolled: &crate::policy::Policy,
    base: IntentBase,
    current: (&Id, &Sha256Digest),
    target: (&Id, &Sha256Digest),
) -> Result<Intent, ExecutorError> {
    Ok(Intent {
        operation_id: request.operation_id.clone(),
        idempotency_key: request.idempotency_key.clone(),
        grant_id: base.grant_id,
        nonce: base.nonce,
        plan_digest: base.digests.0,
        grant_digest: base.digests.1,
        host_id: enrolled.host_id.clone(),
        host_epoch: enrolled.host_epoch.clone(),
        resource_id: ols_resource()?,
        predecessor_generation: current.0.clone(),
        predecessor_digest: current.1.clone(),
        target_generation: target.0.clone(),
        target_digest: target.1.clone(),
        expires_at: base.expires_at,
        compensation_valid_until: base.compensation_valid_until,
    })
}

/// W869 (item 111): for an ejection, the standalone vhost of the ejected site, written
/// before the switch; nothing for an activation.
fn write_ejected_vhost(
    eject: Option<(
        &rustiron_contracts::approval::SiteId,
        &str,
        Option<&rustiron_contracts::approval::Hostname>,
    )>,
    sites: &[ols::ServedSite],
    operation: &Id,
    grant_digest: &Sha256Digest,
) -> Result<(), ExecutorError> {
    match eject {
        Some((_, account, static_hostname)) => sites
            .iter()
            .find(|site| site.account == account)
            .ok_or(ExecutorError::Unavailable)
            .and_then(|site| {
                let vhost = if site.alias_hostname.is_some() {
                    ols::ejected_static_vhost(account, site.hostname.as_str())
                } else if let Some(hostname) = static_hostname {
                    if hostname != &site.hostname {
                        return Err(ExecutorError::PreconditionChanged);
                    }
                    ols::ejected_single_static_vhost(account, hostname.as_str(), site.tls.is_some())
                } else {
                    ols::ejected_vhost(
                        account,
                        site.hostname.as_str(),
                        site.lscache,
                        site.tls.is_some(),
                    )
                };
                ols::write_ejected(account, vhost.as_bytes(), operation, grant_digest)
            }),
        None => Ok(()),
    }
}

impl Executor {
    /// W869 (item 111): the refusals that need no journal row: generation and bootstrap
    /// drift through the helper, and the in-process drift and bootstrap facts (D-016).
    #[allow(
        clippy::too_many_arguments,
        reason = "each argument is one fact the checks read; a struct would only rename them"
    )]
    fn refuse_drift_before_intent(
        &self,
        ols_policy: &crate::policy::OlsPolicy,
        include: &std::os::fd::OwnedFd,
        socket: Option<&std::path::Path>,
        mode: ols::ActivationMode,
        predecessor: &(Id, Sha256Digest),
        ejecting: bool,
        sites: &[ols::ServedSite],
    ) -> Result<(), ExecutorError> {
        if socket.is_some() && mode == ols::ActivationMode::Running {
            let established = self.ols_established()?;
            if let Some(checks) = ols::generation_refusal(predecessor, established.as_ref()) {
                eprintln!(
                    "{{\"scope\":\"ols_activate\",\"before_intent\":true,\"content_addressed\":{},\"explained\":\"{:?}\"}}",
                    checks.0, checks.1
                );
                return Err(ExecutorError::Drift);
            }
        }
        // W360: through the helper, a bootstrap whose history does not leave
        // the host at its start is refused before intent too; the helper
        // still decides every bootstrap fact after intent. An unresolved
        // operation is left to the admission, which refuses it as busy.
        if socket.is_some() && mode == ols::ActivationMode::Bootstrap {
            let history = self.ols_history(None)?;
            if history != rustiron_journal::ResourceHistory::Unresolved
                && !ols::bootstrap_history_admits(&history)
            {
                let established = match &history {
                    rustiron_journal::ResourceHistory::Established(id, _) => id.as_str(),
                    _ => "",
                };
                eprintln!(
                    "{{\"scope\":\"ols_bootstrap\",\"before_intent\":true,\"established\":\"{established}\"}}"
                );
                return Err(ExecutorError::Drift);
            }
        }
        if socket.is_none() {
            match mode {
                ols::ActivationMode::Running => {
                    let drift = self.ols_drift(ols_policy, predecessor)?;
                    if !drift.clean() {
                        eprintln!("{{\"scope\":\"ols_activate\",\"drift\":\"{drift:?}\"}}");
                        return Err(ExecutorError::Drift);
                    }
                    if !page_cache_ols_ok(ejecting, sites, drift.page_cache_ols_tested) {
                        return Err(ExecutorError::Drift);
                    }
                }
                ols::ActivationMode::Bootstrap => {
                    let facts = self.bootstrap_facts(ols_policy, include, None)?;
                    if !facts.hold(ols::BootstrapStage::BeforeSwitch) {
                        eprintln!("{{\"scope\":\"ols_bootstrap\",\"facts\":\"{facts:?}\"}}");
                        return Err(ExecutorError::Drift);
                    }
                }
            }
        }
        Ok(())
    }
}
