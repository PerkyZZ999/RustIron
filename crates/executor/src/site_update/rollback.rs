//! W882 (item 121): an update's rollback: the code, the database restore, and the fetched dumps.

use super::*;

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

/// The fetched tree and the import folder in the site's `tmp`.
pub(super) const FETCH_FOLDERS: [&str; 2] = [crate::layout::CLONE_RESTORE_DIR, "import"];

/// Removes `FETCH_FOLDERS` from the site's `tmp` as the site.
pub(crate) fn clear_fetch(layout: &SiteLayout, level: &str) -> Result<(), ExecutorError> {
    let tmp = layout.root.join("tmp");
    let mut args = provision::unpack_properties(&layout.account, level, provision::path_str(&tmp)?);
    args.extend(["--", "/usr/bin/rm", "-rf", "--one-file-system", "--"].map(String::from));
    for folder in FETCH_FOLDERS {
        args.push(provision::path_str(&tmp.join(folder))?.to_owned());
    }
    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    provision::run("/usr/bin/systemd-run", &borrowed)
}

/// A store job's unit name: `rustiron-<kind>-<account>-<step>-<random>`.
pub(crate) fn store_unit(kind: &str, account: &str, step: &str) -> Result<String, ExecutorError> {
    let mut random = [0_u8; 4];
    rustix::rand::getrandom(&mut random, rustix::rand::GetRandomFlags::empty())
        .map_err(|_| ExecutorError::Unavailable)?;
    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok(format!("rustiron-{kind}-{account}-{step}-{suffix}"))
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
    clear_fetch(&layout, &level)?;
    let restored = (|| {
        let (size, count) = crate::store_network::site_restore_size(
            context.anchor,
            &destination,
            site,
            &level,
            snapshot,
            store_unit("update", &layout.account, "size")?,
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
            store_unit("update", &layout.account, "fetch")?,
        )?;
        import_fetched_dump(&layout, &level)
    })();
    let cleared = clear_fetch(&layout, &level);
    eprintln!(
        "{}",
        serde_json::json!({"scope": "site_update", "database_restored": restored.is_ok(), "fetch_cleared": cleared.is_ok()})
    );
    restored
}

/// The fetched dump of the site's own root moves to `tmp/import` as the
/// site, must be a single-link regular file of the site, and is imported.
pub(crate) fn import_fetched_dump(layout: &SiteLayout, level: &str) -> Result<(), ExecutorError> {
    let fetched_dump = layout
        .root
        .join("tmp")
        .join(crate::layout::CLONE_RESTORE_DIR)
        .join(provision::path_str(&layout.root)?.trim_start_matches('/'))
        .join("tmp")
        .join(crate::layout::CAPTURE_DUMP_FILE);
    import_dump_file(layout, level, &fetched_dump)
}

/// Moves `fetched_dump` (inside the site's `tmp/`) to `tmp/import/` as the site
/// account, checks it, and imports it as the site's own database user
/// (`site-import`). W663-E3: app MariaDB restores use this too, never the
/// MariaDB root socket, because a capture's dump is site-writable before upload.
pub(crate) fn import_dump_file(
    layout: &SiteLayout,
    level: &str,
    fetched_dump: &Path,
) -> Result<(), ExecutorError> {
    let uid = crate::import::site_uid(layout)?;
    let tmp = layout.root.join("tmp");
    let import = tmp.join("import");
    for command in [
        vec![
            "/usr/bin/mkdir".to_owned(),
            "--mode=0700".to_owned(),
            "--".to_owned(),
            provision::path_str(&import)?.to_owned(),
        ],
        vec![
            "/usr/bin/mv".to_owned(),
            "--no-clobber".to_owned(),
            "--no-target-directory".to_owned(),
            "--".to_owned(),
            provision::path_str(fetched_dump)?.to_owned(),
            provision::path_str(&import.join(crate::layout::CAPTURE_DUMP_FILE))?.to_owned(),
        ],
    ] {
        let mut args =
            provision::unpack_properties(&layout.account, level, provision::path_str(&tmp)?);
        args.push("--".to_owned());
        args.extend(command);
        let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
        provision::run("/usr/bin/systemd-run", &borrowed)?;
    }
    let folder = files::open_child_directory(
        &files::open_traversable_directory(&tmp, uid)?,
        "import",
        uid,
    )?;
    let stat = fs::statat(
        &folder,
        crate::layout::CAPTURE_DUMP_FILE,
        fs::AtFlags::SYMLINK_NOFOLLOW,
    )
    .map_err(|_| failed("fetched dump"))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || stat.st_nlink != 1
        || stat.st_uid != uid
        || stat.st_size <= 0
    {
        return Err(failed("fetched dump"));
    }
    crate::import::import_dump(layout, stat.st_size as u64)
}
