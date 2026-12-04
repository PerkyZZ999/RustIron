//! W882 (item 121): an update's rollback: the code, the database restore, and the fetched dumps.

use super::*;
use crate::site_fetch;

/// Moves each component's `name(...)` folder, when present, from `html`
/// into the site's `tmp` by descriptor, then removes them as the site in
/// the unpack domain with only `tmp` writable.
pub(super) fn move_out_and_remove(
    context: &UpdateContext<'_>,
    layout: &SiteLayout,
    uid: u32,
    name: &dyn Fn(&Id, &str) -> String,
) -> Result<(), ExecutorError> {
    let tmp = layout.root.join("tmp");
    let tmp_dir = files::open_traversable_directory(&tmp, uid)?;
    let mut moved = Vec::new();
    for component in &context.update.components {
        let parent =
            files::open_traversable_directory(&parent_folder(layout, component.kind), uid)?;
        let folder = name(&context.update.operation_id, component.slug.as_str());
        if !site_folder(&parent, &folder, uid) {
            continue;
        }
        let target = format!("{folder}-{}", component.kind.as_str());
        fs::renameat_with(
            &parent,
            &folder,
            &tmp_dir,
            &target,
            fs::RenameFlags::NOREPLACE,
        )
        .map_err(|_| failed("move to tmp"))?;
        moved.push(provision::path_str(&tmp.join(&target))?.to_owned());
    }
    if moved.is_empty() {
        return Ok(());
    }
    // W518-F4: a moved folder keeps the content label of `html`, where the
    // unpack domain may not remove names (W501-F1). Root relabels it to the
    // site's `tmp` context first; restorecon relabels links, never follows.
    let mut relabel = vec!["-R", "-F", "--"];
    relabel.extend(moved.iter().map(String::as_str));
    provision::run("/usr/sbin/restorecon", &relabel)?;
    let level = crate::capture::site_level(layout)?;
    let mut args =
        provision::unpack_properties(&layout.account, &level, provision::path_str(&tmp)?);
    args.extend(["--", "/usr/bin/rm", "-rf", "--one-file-system", "--"].map(String::from));
    args.extend(moved);
    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    provision::run("/usr/bin/systemd-run", &borrowed)
}

/// The code half of the rollback: for each component, a swapped folder
/// moves aside and the old folder takes its name again; every new or failed
/// folder then leaves `html` and is removed as the site. Returns whether
/// any component had been swapped, so new code may have run.
pub(crate) fn rollback_code(context: &UpdateContext<'_>) -> Result<bool, ExecutorError> {
    let layout = SiteLayout::derive(&context.update.site_id);
    let uid = provision::account_uid(&provision::read_etc("passwd")?, &layout.account)
        .ok_or(ExecutorError::StepFailed)?;
    let operation = &context.update.operation_id;
    if is_core(context.update) {
        let swapped = rollback_core(context, &layout, uid)?;
        remove_maintenance(&layout, uid)?;
        move_out_and_remove(context, &layout, uid, &new_name)?;
        move_out_and_remove(context, &layout, uid, &failed_name)?;
        move_out_and_remove(context, &layout, uid, &old_name)?;
        return Ok(swapped);
    }
    let mut swapped = false;
    for component in context.update.components.iter().rev() {
        let parent =
            files::open_traversable_directory(&parent_folder(&layout, component.kind), uid)?;
        let slug = component.slug.as_str();
        let old = old_name(operation, slug);
        if !site_folder(&parent, &old, uid) {
            continue;
        }
        swapped = true;
        if site_folder(&parent, slug, uid) {
            rename_new(&parent, slug, &failed_name(operation, slug))?;
        }
        rename_new(&parent, &old, slug)?;
    }
    move_out_and_remove(context, &layout, uid, &new_name)?;
    move_out_and_remove(context, &layout, uid, &failed_name)?;
    Ok(swapped)
}

/// The rollback after a failed step. The code always goes back first. When
/// a component had been swapped, new code may have run against the
/// database, so the database comes back from the update's capture, and the
/// site's health is checked again.
pub(crate) fn rollback(context: &UpdateContext<'_>) -> Result<(), ExecutorError> {
    let swapped_now = rollback_code(context)?;
    // W518: the journal, not the file system, says whether new code may have
    // run: a rollback run again after its code half finished finds nothing
    // swapped on disk, yet the database must still come back.
    let swap_began = context
        .update
        .steps
        .iter()
        .any(|record| record.step == UpdateStep::Swap);
    if !swapped_now && !swap_began {
        return Ok(());
    }
    restore_database(context)?;
    let layout = SiteLayout::derive(&context.update.site_id);
    site_answers(
        context.address,
        context.tls_address,
        context.hostname,
        &layout,
    )
}

/// W517 (D-084): the update's capture comes back into the site's own
/// database. The enrolled destination must still be the one the capture
/// wrote to. As for a clone (D-078), the store worker restores the
/// snapshot into the site's `tmp` as the site with the site's fetch key
/// pair, after the size check; the dump moves to `tmp/import` and the
/// worker imports it as the site's database user. The fetched tree is
/// removed before and after.
pub(super) fn restore_database(context: &UpdateContext<'_>) -> Result<(), ExecutorError> {
    let site = &context.update.site_id;
    let layout = SiteLayout::derive(site);
    let level = crate::capture::site_level(&layout)?;
    let capture = context.capture.ok_or_else(|| failed("capture record"))?;
    let snapshot = capture
        .snapshot_id
        .as_deref()
        .ok_or_else(|| failed("capture snapshot"))?;
    let owner = context.anchor.owner_uid;
    let loaded = crate::policy::load(
        &files::open_trusted_directory(&context.anchor.policy_dir, owner)?,
        owner,
    )?;
    let destination = loaded.product_backup.ok_or(ExecutorError::Unavailable)?;
    if capture.intent.site_id != *site
        || capture.backup_policy_digest.as_ref() != Some(&destination.digest())
        || destination.repository_id(site).is_none()
    {
        return Err(failed("capture destination"));
    }
    site_fetch::clear_fetch(&layout, &level)?;
    let restored = (|| {
        let (size, count) = crate::store_network::site_restore_size(
            context.anchor,
            &destination,
            site,
            &level,
            snapshot,
            site_fetch::unit_name("update", &layout, "size")?,
        )?;
        if !crate::restore::within_ceilings(size, count) {
            return Err(failed("restore size"));
        }
        crate::store_network::site_restore(
            context.anchor,
            &destination,
            site,
            &level,
            snapshot,
            site_fetch::unit_name("update", &layout, "fetch")?,
        )?;
        site_fetch::import_fetched_dump(&layout, &level, site_fetch::FetchedDump::WordPress)
    })();
    let cleared = site_fetch::clear_fetch(&layout, &level);
    eprintln!(
        "{}",
        serde_json::json!({"scope": "site_update", "database_restored": restored.is_ok(), "fetch_cleared": cleared.is_ok()})
    );
    restored
}
