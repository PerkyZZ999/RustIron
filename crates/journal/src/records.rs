//! W885 (item 123): the records an operation id names, read as the process owner for the admin helper, and the OLS resource history they carry.

use crate::*;

impl FixtureJournal {
    /// Executor-only read-only lookup of one operation's provision, probe and
    /// capture records for the administration helper. Takes no writer lease and
    /// never changes state. Same preconditions as [`Self::open_as_process_owner`].
    /// `ols_baseline` is the baseline of the operation's resource history.
    pub fn records_as_process_owner(
        directory: &Path,
        host_id: &Id,
        host_epoch: &Id,
        operation_id: &Id,
        ols_baseline: Option<&(Id, Sha256Digest)>,
    ) -> Result<OperationRecords, JournalError> {
        storage::with_read_only(directory, process_owner()?, host_id, host_epoch, |c| {
            read_records(c, host_id, host_epoch, operation_id, ols_baseline)
        })
    }
}

fn read_records(
    c: &Connection,
    host_id: &Id,
    host_epoch: &Id,
    operation_id: &Id,
    ols_baseline: Option<&(Id, Sha256Digest)>,
) -> Result<OperationRecords, JournalError> {
    let probe = probe::find(c, "operation_id", operation_id.as_str())?;
    let probe_source = match &probe {
        Some(probe) => provision::by_site(c, &probe.intent.site_id)?,
        None => None,
    };
    let operation = storage::by_operation(c, operation_id)?;
    // W372: a generation adoption replaces the caller's OLS baseline.
    let ols_adoption = readopt::ols_adoption(c)?;
    let ols_baseline = ols_adoption.as_ref().or(ols_baseline);
    let ols_history = match &operation {
        Some(operation) => Some(resource_history(
            c,
            &operation.intent.resource_id,
            Some(operation_id),
            ols_baseline,
        )?),
        None => None,
    };
    let readoption = readopt::by_operation(c, operation_id)?;
    // W518-F3: an update's steps need its site's served provision.
    let site_update = site_update::load(c, operation_id)?;
    let site_restore = site_restore::load(c, operation_id)?;
    let credential_rotation = credential_rotate::by_operation(c, operation_id)?;
    let app_release = app::load_release(c, operation_id)?;
    let mut ejection = None;
    let mut static_ejection = None;
    let (served, ejected) = match &operation {
        Some(_) => {
            let mut ejected = provision::ejected(c)?;
            let own = c
                .query_row(
                    "SELECT site_id FROM ejections WHERE operation_id=?1",
                    [operation_id.as_str()],
                    |row| row.get::<_, String>(0),
                )
                .optional()
                .map_err(storage::unavailable)?;
            if let Some(own) = own {
                let own = SiteId::try_from(own).map_err(storage::unavailable)?;
                if !ejected.contains(&own) {
                    ejected.push(own.clone());
                }
                ejection = Some(own);
                static_ejection = provision::static_ejection_of(c, operation_id)?;
            }
            (provision::succeeded(c)?, ejected)
        }
        None if readoption.is_some()
            || site_update.is_some()
            || site_restore.is_some()
            || credential_rotation.is_some()
            || app_release.is_some() =>
        {
            (provision::succeeded(c)?, provision::ejected(c)?)
        }
        None => (Vec::new(), Vec::new()),
    };
    let (page_cache, page_cache_opt_out, page_cache_recipe) = match &operation {
        Some(_) => (
            provision::page_cache_site(c, operation_id)?,
            provision::page_cache_opt_out_site(c, operation_id)?,
            provision::page_cache_recipe(c, operation_id)?,
        ),
        None => (None, None, None),
    };
    let certificate = certificate::by_operation(c, (host_id, host_epoch), operation_id)?;
    let renewal = certificate::renewal(c, (host_id, host_epoch), operation_id)?;
    let (certificates, certificate_pairs) = if operation.is_some() {
        let installed = certificate::installed_by_site_and_pairs(c)?;
        (installed.by_site, installed.pairs)
    } else if certificate.is_some() || renewal.is_some() || app_release.is_some() {
        (certificate::installed_by_site(c)?, Vec::new())
    } else {
        (Vec::new(), Vec::new())
    };
    let mut served_aliases = std::collections::BTreeMap::new();
    let mut served_proxies = std::collections::BTreeMap::new();
    let mut served_apps = std::collections::BTreeMap::new();
    for provision in &served {
        if let Some(alias) = import::alias_of(c, &provision.intent.operation_id)? {
            served_aliases.insert(provision.intent.site_id.as_str().to_owned(), alias);
        }
        if let Some(routes) = proxy::facts(c, &provision.intent.operation_id)? {
            served_proxies.insert(provision.intent.site_id.as_str().to_owned(), routes);
        }
        if let Some(facts) = app::facts(c, &provision.intent.operation_id)? {
            let spec = app::fullstack_spec(c, &provision.intent.operation_id)?;
            served_apps.insert(provision.intent.site_id.as_str().to_owned(), (facts, spec));
        }
    }
    let capture = capture::find(c, "operation_id", operation_id.as_str())?;
    let app_lifecycle = app::load_lifecycle(c, operation_id)?;
    // W880 (item 119): the site an app operation belongs to when its own row
    // names no app: the release, lifecycle, capture, restore, or rotation, in
    // that order.
    let app_site = app_release
        .as_ref()
        .map(|rel| &rel.site_id)
        .or_else(|| app_lifecycle.as_ref().map(|lc| &lc.site_id))
        .or_else(|| capture.as_ref().map(|cap| &cap.intent.site_id))
        .or_else(|| site_restore.as_ref().map(|rest| &rest.site_id))
        .or_else(|| credential_rotation.as_ref().map(|rot| &rot.site_id));
    let app_for_op = match app::facts(c, operation_id)? {
        Some(found) => Some(found),
        None => match app_site {
            Some(site) => app::facts_by_site(c, site)?,
            None => None,
        },
    };
    let app_fullstack = match app::fullstack_spec(c, operation_id)? {
        Some(found) => Some(found),
        None => match app_site {
            Some(site) => app::fullstack_spec_by_site(c, site)?,
            None => None,
        },
    };
    let app_previous_release_id = match &app_release {
        Some(rel) => c
            .query_row(
                "SELECT release_id FROM app_releases WHERE site_id=?1 AND state='done' \
                 AND operation_id<>?2 ORDER BY rowid DESC LIMIT 1",
                params![rel.site_id.as_str(), operation_id.as_str()],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(storage::unavailable)?,
        None => None,
    };
    let provision = provision::by_operation(c, operation_id)?;
    let (import, site_clone, proxy, retirement, deletion, quota_change) = match &provision {
        Some(prov) => (
            import::load(c, operation_id)?,
            site_clone::load(c, operation_id)?,
            proxy::facts(c, operation_id)?,
            retire::of_provision(c, operation_id)?,
            delete::of_provision(c, operation_id)?,
            quota_change::open_for_site(c, prov.intent.site_id.as_str())?,
        ),
        None => (None, None, None, None, None, None),
    };
    Ok(OperationRecords {
        renewal,
        certificate,
        certificates,
        certificate_pairs,
        readoption,
        ols_adoption,
        page_cache,
        page_cache_opt_out,
        page_cache_recipe,
        provision,
        import,
        site_clone,
        proxy,
        app: app_for_op,
        app_fullstack,
        app_release,
        app_previous_release_id,
        app_lifecycle,
        credential_rotation,
        retirement,
        deletion,
        quota_change,
        site_update,
        site_restore,
        dns_import: dns::import_by_operation(c, operation_id)?,
        dns_change: dns::change_by_operation(c, operation_id)?,
        dns_change_plan: dns::change_plan(c, operation_id)?,
        probe,
        capture,
        probe_source,
        operation,
        served,
        served_aliases,
        served_proxies,
        served_apps,
        ejected,
        ejection,
        static_ejection,
        ols_history,
    })
}

/// The history of `resource_id` before `before` (that operation excluded),
/// or of the whole resource. An unknown `before` is a conflict, never an
/// empty history. `baseline` is the generation the resource holds before any
/// operation, when the caller knows one; see [`ResourceHistory`].
pub(super) fn resource_history(
    connection: &Connection,
    resource_id: &Id,
    before: Option<&Id>,
    baseline: Option<&(Id, Sha256Digest)>,
) -> Result<ResourceHistory, JournalError> {
    let limit = match before {
        Some(operation) => connection
            .query_row(
                "SELECT rowid FROM operations WHERE operation_id=?1 AND resource_id=?2",
                [operation.as_str(), resource_id.as_str()],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .map_err(storage::unavailable)?
            .ok_or(JournalError::Conflict)?,
        None => i64::MAX,
    };
    let mut statement = connection
        .prepare(
            "SELECT state, target_generation, target_digest, predecessor_generation, predecessor_digest \
             FROM operations WHERE resource_id=?1 AND rowid<?2 ORDER BY rowid DESC",
        )
        .map_err(storage::unavailable)?;
    let mut rows = statement
        .query(params![resource_id.as_str(), limit])
        .map_err(storage::unavailable)?;
    // Newest first: the first succeeded or unresolved operation decides.
    // Every later one ended without effect or was compensated, so it keeps
    // that result; it only records whether it found the baseline.
    let mut restores_baseline = false;
    while let Some(row) = rows.next().map_err(storage::unavailable)? {
        let state = row
            .get_ref(0)
            .map_err(storage::unavailable)?
            .as_str()
            .map_err(storage::unavailable)?;
        match state {
            "succeeded" => {
                let target_generation =
                    Id::try_from(row.get::<_, String>(1).map_err(storage::unavailable)?)
                        .map_err(storage::unavailable)?;
                let target_digest =
                    Sha256Digest::try_from(row.get::<_, String>(2).map_err(storage::unavailable)?)
                        .map_err(storage::unavailable)?;
                return Ok(ResourceHistory::Established(
                    target_generation,
                    target_digest,
                ));
            }
            "intent" | "needs_attention" | "compensating" => {
                return Ok(ResourceHistory::Unresolved);
            }
            "untouched" | "failed_compensated" => {
                if let Some((generation, digest)) = baseline {
                    let pred_gen = row
                        .get_ref(3)
                        .map_err(storage::unavailable)?
                        .as_str()
                        .map_err(storage::unavailable)?;
                    let pred_dig = row
                        .get_ref(4)
                        .map_err(storage::unavailable)?
                        .as_str()
                        .map_err(storage::unavailable)?;
                    restores_baseline |=
                        pred_gen == generation.as_str() && pred_dig == digest.as_str();
                }
            }
            _ => return Err(JournalError::Unavailable),
        }
    }
    Ok(match baseline {
        Some((generation, digest)) if restores_baseline => {
            ResourceHistory::Established(generation.clone(), digest.clone())
        }
        _ => ResourceHistory::Empty,
    })
}
