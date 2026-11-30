//! W885 (item 123): the page-cache rows of an OLS activation: opt-ins, opt-outs, their recipes, and their validation.

use super::*;

/// The page-cache recipe the v15 and v16 tables admit (W368). Every
/// opt-in and opt-out row names it.
pub(super) const PAGE_CACHE_RECIPE: &str = "litespeed_cache_793_v1";
/// W395 (v19, D-044): the cache-on recipe. It uses the same pinned plugin,
/// so its opt-in or opt-out row names [`PAGE_CACHE_RECIPE`]; one
/// `page_cache_recipes` row in the same transaction names this recipe.
pub(super) const CACHE_ON_RECIPE: &str = "litespeed_cache_793_cache_on_v1";

/// The journal name of a recorded recipe column (`None`: the W368 recipe).
pub(super) fn recipe_name(side: Option<String>) -> Result<&'static str, JournalError> {
    match side.as_deref() {
        None => Ok(PAGE_CACHE_RECIPE),
        Some(CACHE_ON_RECIPE) => Ok(CACHE_ON_RECIPE),
        Some(_) => Err(JournalError::Unavailable),
    }
}

/// Every page-cache change (opt-in and opt-out) with its recipe row, if any.
pub(super) const CHANGES_WITH_RECIPE: &str = "SELECT x.operation_id, x.site_id, x.opt_in, r.recipe FROM (SELECT operation_id, site_id, 1 AS opt_in FROM page_cache_optins UNION ALL SELECT operation_id, site_id, 0 FROM page_cache_optouts) x \
     LEFT JOIN page_cache_recipes r ON r.operation_id=x.operation_id";

/// Every succeeded page-cache change in journal order (W370): the site,
/// whether it opted in (`true`) or out, and its recipe (W395).
pub(super) fn page_cache_history(
    c: &rusqlite::Connection,
) -> Result<Vec<(SiteId, bool, &'static str)>, JournalError> {
    let mut query = c
        .prepare(&format!(
            "SELECT y.site_id, y.opt_in, y.recipe FROM ({CHANGES_WITH_RECIPE}) y \
             JOIN operations o ON o.operation_id=y.operation_id WHERE o.state='succeeded' ORDER BY o.rowid"
        ))
        .map_err(storage::unavailable)?;
    let rows = query
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, bool>(1)?,
                row.get::<_, Option<String>>(2)?,
            ))
        })
        .map_err(storage::unavailable)?;
    rows.map(|row| {
        let (site, opt_in, recipe) = row.map_err(storage::unavailable)?;
        Ok((
            SiteId::try_from(site).map_err(storage::unavailable)?,
            opt_in,
            recipe_name(recipe)?,
        ))
    })
    .collect()
}

/// W395: the recipe of `site`'s opt-in while the site is opted in.
pub(crate) fn page_cache_site_recipe(
    c: &rusqlite::Connection,
    site: &SiteId,
) -> Result<Option<&'static str>, JournalError> {
    Ok(page_cache_history(c)?
        .into_iter()
        .rfind(|(changed, _, _)| changed == site)
        .and_then(|(_, opt_in, recipe)| opt_in.then_some(recipe)))
}

/// W395: the recipe of a page-cache operation, if it is one.
pub(crate) fn page_cache_recipe(
    c: &rusqlite::Connection,
    operation_id: &Id,
) -> Result<Option<&'static str>, JournalError> {
    c.query_row(
        &format!("SELECT y.recipe FROM ({CHANGES_WITH_RECIPE}) y WHERE y.operation_id=?1"),
        [operation_id.as_str()],
        |row| row.get::<_, Option<String>>(0),
    )
    .optional()
    .map_err(storage::unavailable)?
    .map(recipe_name)
    .transpose()
}

/// W395: adds the recipe row of a change that does not use the W368 recipe.
pub(super) fn record_recipe(
    transaction: &rusqlite::Transaction<'_>,
    operation: &Id,
    recipe: &str,
) -> Result<(), JournalError> {
    if recipe == PAGE_CACHE_RECIPE {
        return Ok(());
    }
    transaction
        .execute(
            "INSERT INTO page_cache_recipes VALUES(?1,?2)",
            params![operation.as_str(), recipe],
        )
        .map(drop)
        .map_err(storage::unavailable)
}

/// Sites whose latest succeeded page-cache change is an opt-in, sorted by
/// site id (W368; W370 adds the opt-out and the re-enable).
pub(crate) fn page_cache(c: &rusqlite::Connection) -> Result<Vec<SiteId>, JournalError> {
    let mut latest = std::collections::BTreeMap::new();
    for (site, opt_in, _) in page_cache_history(c)? {
        latest.insert(site.as_str().to_owned(), (site, opt_in));
    }
    Ok(latest
        .into_values()
        .filter_map(|(site, opt_in)| opt_in.then_some(site))
        .collect())
}

/// The site a page-cache opt-out operation names, if it is one (W370).
pub(crate) fn page_cache_opt_out_site(
    c: &rusqlite::Connection,
    operation_id: &Id,
) -> Result<Option<SiteId>, JournalError> {
    c.query_row(
        "SELECT site_id FROM page_cache_optouts WHERE operation_id=?1",
        [operation_id.as_str()],
        |row| row.get::<_, String>(0),
    )
    .optional()
    .map_err(storage::unavailable)?
    .map(|text| SiteId::try_from(text).map_err(storage::unavailable))
    .transpose()
}

/// The site a page-cache opt-in operation names, if it is one.
pub(crate) fn page_cache_site(
    c: &rusqlite::Connection,
    operation_id: &Id,
) -> Result<Option<SiteId>, JournalError> {
    c.query_row(
        "SELECT site_id FROM page_cache_optins WHERE operation_id=?1",
        [operation_id.as_str()],
        |row| row.get::<_, String>(0),
    )
    .optional()
    .map_err(storage::unavailable)?
    .map(|text| SiteId::try_from(text).map_err(storage::unavailable))
    .transpose()
}

impl FixtureJournal {
    /// W368: records a `config_activate` v2 intent and binds it to its
    /// page-cache opt-in `site` and `recipe` in one transaction. The site
    /// needs a succeeded provision, must not be opted in, and must have no
    /// unresolved page-cache change. W370: a site whose opt-out succeeded
    /// may opt in again. W395: `recipe` is the W368 recipe or the cache-on
    /// recipe; the cache-on recipe adds its recipe row in the same
    /// transaction. An exact repeat returns status only.
    pub fn record_page_cache_intent(
        &mut self,
        intent: &crate::Intent,
        site: &SiteId,
        recipe: &str,
        now: Timestamp,
    ) -> Result<crate::Admitted<crate::Operation>, JournalError> {
        if let Some(existing) = self.existing(intent)? {
            return Ok(crate::Admitted::Existing(existing));
        }
        if ![PAGE_CACHE_RECIPE, CACHE_ON_RECIPE].contains(&recipe)
            || !self
                .provision_for_site(site)?
                .is_some_and(|p| p.state.is_owned())
            || self.page_cache_unresolved(site)?
            || self.page_cache_sites()?.contains(site)
        {
            return Err(JournalError::Conflict);
        }
        let operation = intent.operation_id.clone();
        self.record_intent_with(intent, now, |transaction| {
            transaction
                .execute(
                    "INSERT INTO page_cache_optins VALUES(?1,?2,?3)",
                    params![operation.as_str(), site.as_str(), PAGE_CACHE_RECIPE],
                )
                .map_err(storage::unavailable)?;
            record_recipe(transaction, &operation, recipe)
        })
    }

    /// W370: records a `config_activate` v3 intent and binds it to its
    /// page-cache opt-out `site` and `recipe` in one transaction. The site
    /// must be opted in with `recipe` (W395: the recipe of its opt-in) and
    /// have no unresolved page-cache change. An exact repeat returns status
    /// only.
    pub fn record_page_cache_opt_out_intent(
        &mut self,
        intent: &crate::Intent,
        site: &SiteId,
        recipe: &str,
        now: Timestamp,
    ) -> Result<crate::Admitted<crate::Operation>, JournalError> {
        if let Some(existing) = self.existing(intent)? {
            return Ok(crate::Admitted::Existing(existing));
        }
        if !self
            .provision_for_site(site)?
            .is_some_and(|p| p.state.is_owned())
            || self.page_cache_unresolved(site)?
            || self.page_cache_site_recipe(site)? != Some(recipe)
        {
            return Err(JournalError::Conflict);
        }
        let operation = intent.operation_id.clone();
        self.record_intent_with(intent, now, |transaction| {
            transaction
                .execute(
                    "INSERT INTO page_cache_optouts VALUES(?1,?2,?3)",
                    params![operation.as_str(), site.as_str(), PAGE_CACHE_RECIPE],
                )
                .map_err(storage::unavailable)?;
            record_recipe(transaction, &operation, recipe)
        })
    }

    /// Sites that are opted in to the page cache: their latest succeeded
    /// page-cache change is an opt-in. Sorted by site id.
    pub fn page_cache_sites(&self) -> Result<Vec<SiteId>, JournalError> {
        page_cache(&self.connection)
    }

    /// W395: the recipe of `site`'s opt-in while the site is opted in.
    pub fn page_cache_site_recipe(
        &self,
        site: &SiteId,
    ) -> Result<Option<&'static str>, JournalError> {
        page_cache_site_recipe(&self.connection, site)
    }

    /// The site an operation opts in to the page cache, if it is an opt-in.
    pub fn page_cache_site(&self, operation_id: &Id) -> Result<Option<SiteId>, JournalError> {
        page_cache_site(&self.connection, operation_id)
    }

    /// The site an operation opts out of the page cache, if it is an
    /// opt-out (W370).
    pub fn page_cache_opt_out_site(
        &self,
        operation_id: &Id,
    ) -> Result<Option<SiteId>, JournalError> {
        page_cache_opt_out_site(&self.connection, operation_id)
    }

    /// Whether `site` has a page-cache opt-in or opt-out that is not yet
    /// resolved.
    fn page_cache_unresolved(&self, site: &SiteId) -> Result<bool, JournalError> {
        self.connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM (SELECT operation_id, site_id FROM page_cache_optins UNION ALL SELECT operation_id, site_id FROM page_cache_optouts) p JOIN operations o ON o.operation_id=p.operation_id WHERE p.site_id=?1 AND o.state IN ('intent','needs_attention','compensating'))",
                [site.as_str()],
                |row| row.get(0),
            )
            .map_err(storage::unavailable)
    }
}

/// Every opt-in and opt-out names an existing operation and an owned
/// provision (W372: succeeded or adopted), no operation is both, and each site's succeeded changes
/// alternate, starting with an opt-in (W368, W370). W395: every recipe row
/// belongs to an opt-in or an opt-out, and an opt-out has the recipe of the
/// opt-in before it.
pub(crate) fn validate_page_cache(c: &rusqlite::Connection) -> Result<(), JournalError> {
    let broken: bool = c
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM (SELECT operation_id, site_id FROM page_cache_optins UNION ALL SELECT operation_id, site_id FROM page_cache_optouts) x LEFT JOIN operations o ON o.operation_id=x.operation_id LEFT JOIN provisions p ON p.site_id=x.site_id WHERE o.operation_id IS NULL OR p.state IS NULL OR p.state NOT IN ('succeeded','adopted','deleted')) \
             OR EXISTS(SELECT 1 FROM page_cache_optins i JOIN page_cache_optouts u ON u.operation_id=i.operation_id) \
             OR EXISTS(SELECT 1 FROM page_cache_recipes r WHERE r.operation_id NOT IN (SELECT operation_id FROM page_cache_optins UNION ALL SELECT operation_id FROM page_cache_optouts))",
            [],
            |row| row.get(0),
        )
        .map_err(storage::unavailable)?;
    let mut opted_in = std::collections::BTreeMap::new();
    for (site, opt_in, recipe) in page_cache_history(c)? {
        let before = opted_in.insert(site.as_str().to_owned(), (opt_in, recipe));
        let (was_in, was_recipe) = before.unwrap_or((false, recipe));
        // W395: an opt-out names the recipe of the opt-in before it.
        if was_in == opt_in || (!opt_in && was_recipe != recipe) {
            return Err(JournalError::Unavailable);
        }
    }
    if broken {
        return Err(JournalError::Unavailable);
    }
    Ok(())
}
