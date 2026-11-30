//! D-084 (W515): the recipe check of a signed WordPress plugin and theme
//! update, before its intent.
//!
//! The operator copies the recipe that `packaging/wordpress-update-recipe.py`
//! wrote to `<UPDATE_INTAKE_DIR>/<site_id>/recipe.tar`. The executor opens it
//! by descriptor from the admitted site ID, reads only its first member, the
//! manifest, and requires that the manifest's SHA-256 is the signed recipe
//! digest and that its lines name the signed components in plan order. The
//! manifest names a per-file list for each component, so the digest binds
//! every file that the later steps unpack and check. Root never unpacks or
//! interprets release content here.

use std::path::Path;

use std::os::fd::OwnedFd;
use std::path::PathBuf;

use rustiron_contracts::Id;
use rustiron_contracts::approval::{
    ComponentVersion, Hostname, Sha256Digest, SiteId, UpdateComponent, UpdateKind,
};
use rustiron_journal::UpdateStep;
use rustix::fs::{self, FileType, Mode, OFlags};
use rustix::io::Errno;
use sha2::{Digest, Sha256};

use crate::manifest::{format::Kind, tar::Archive};
use crate::provision::{self, SiteLayout};
use crate::{ExecutorError, files};

mod rollback;

// Items moved into the phase modules keep their old paths.
use rollback::move_out_and_remove;
pub(crate) use rollback::{
    clear_fetch, import_dump_file, import_fetched_dump, rollback, store_unit,
};

/// The recipe's file name in the site's intake folder.
pub(crate) const RECIPE: &str = "recipe.tar";
/// Largest recipe; the tool refuses a larger one.
pub(crate) const MAX_RECIPE_BYTES: u64 = 256 * 1024 * 1024;
/// Largest manifest: the schema line and eight component lines.
const MAX_MANIFEST_BYTES: u64 = 4096;
/// The manifest's first line.
pub(crate) const MANIFEST_SCHEMA: &str = "rustiron-wordpress-update/1";

const RECIPE_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NOCTTY)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);

/// Whether `manifest` is the signed recipe: its SHA-256 is `digest`, its
/// first line is the schema, and each further line is
/// `<kind> <slug> <to-version> <archive sha256> <files sha256>` for the
/// component at the same position, with nothing else.
pub(crate) fn manifest_matches(
    manifest: &[u8],
    digest: &Sha256Digest,
    components: &[UpdateComponent],
) -> bool {
    let hex = |text: &str| {
        text.len() == 64
            && text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    let Ok(text) = std::str::from_utf8(manifest) else {
        return false;
    };
    let Some(body) = text.strip_suffix('\n') else {
        return false;
    };
    let mut lines = body.split('\n');
    if Sha256Digest::from_bytes(Sha256::digest(manifest).into()) != *digest
        || lines.next() != Some(MANIFEST_SCHEMA)
    {
        return false;
    }
    let lines: Vec<&str> = lines.collect();
    lines.len() == components.len()
        && lines.iter().zip(components).all(|(line, component)| {
            let fields: Vec<&str> = line.split(' ').collect();
            matches!(fields.as_slice(), [kind, slug, version, archive, listing]
                if *kind == component.kind.as_str()
                    && *slug == component.slug.as_str()
                    && *version == component.to_version.as_str()
                    && hex(archive)
                    && hex(listing))
        })
}

/// Opens the site's intake recipe and returns its manifest bytes. The
/// intake folder, the site folder, and the recipe belong to `owner` with no
/// group or other access; the recipe is a single-link regular file of at
/// most [`MAX_RECIPE_BYTES`] whose first member is a regular `manifest`.
/// An absent recipe is `PreconditionChanged`; anything unsuitable about the
/// files is `AccessDenied`; a recipe that does not read as a tar archive
/// with that first member is `PreconditionChanged`.
pub(crate) fn intake_manifest(
    intake_dir: &Path,
    owner: u32,
    site: &SiteId,
) -> Result<Vec<u8>, ExecutorError> {
    first_manifest(open_recipe(intake_dir, owner, site)?)
}

/// W516: the whole intake recipe, read once by descriptor after the same
/// checks as [`intake_manifest`].
pub(crate) fn intake_recipe(
    intake_dir: &Path,
    owner: u32,
    site: &SiteId,
) -> Result<Vec<u8>, ExecutorError> {
    use std::io::Read;
    let mut bytes = Vec::new();
    open_recipe(intake_dir, owner, site)?
        .take(MAX_RECIPE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ExecutorError::PreconditionChanged)?;
    if bytes.len() as u64 > MAX_RECIPE_BYTES {
        return Err(ExecutorError::PreconditionChanged);
    }
    Ok(bytes)
}

fn open_recipe(
    intake_dir: &Path,
    owner: u32,
    site: &SiteId,
) -> Result<std::fs::File, ExecutorError> {
    let deny = ExecutorError::AccessDenied;
    let intake = files::open_trusted_directory(intake_dir, owner)?;
    let folder = files::open_child_directory(&intake, site.as_str(), owner)?;
    if fs::fstat(&folder).map_err(|_| deny)?.st_mode & 0o077 != 0 {
        return Err(deny);
    }
    let recipe = match fs::openat(&folder, RECIPE, RECIPE_FLAGS, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Err(ExecutorError::PreconditionChanged),
        Err(_) => return Err(deny),
    };
    let stat = fs::fstat(&recipe).map_err(|_| deny)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || stat.st_uid != owner
        || stat.st_nlink != 1
        || stat.st_mode & 0o077 != 0
    {
        return Err(deny);
    }
    let size = u64::try_from(stat.st_size).map_err(|_| deny)?;
    if size == 0 || size > MAX_RECIPE_BYTES {
        return Err(ExecutorError::PreconditionChanged);
    }
    Ok(std::fs::File::from(recipe))
}

/// The first member of a recipe archive, which must be a regular file
/// named `manifest` of at most [`MAX_MANIFEST_BYTES`].
fn first_manifest(reader: impl std::io::Read) -> Result<Vec<u8>, ExecutorError> {
    let refused = ExecutorError::PreconditionChanged;
    let mut archive = Archive::new(reader);
    let header = archive.next().map_err(|_| refused)?.ok_or(refused)?;
    if header.path != b"manifest" || header.kind != Kind::File || header.size > MAX_MANIFEST_BYTES {
        return Err(refused);
    }
    let mut manifest = Vec::new();
    archive
        .content(|chunk| manifest.extend_from_slice(chunk))
        .map_err(|_| refused)?;
    Ok(manifest)
}

/// Largest file of a component; the page-cache census reads at most this
/// much per file (`page_cache::verify_listed`), and the recipe tool refuses
/// a larger one. W528-F2: WordPress 7.1.4 core ships a 13.4 MB file.
const MAX_COMPONENT_FILE_BYTES: u64 = 32 * 1024 * 1024;
/// Most files of one component, as the recipe tool allows.
const MAX_COMPONENT_FILES: usize = 5000;
/// Largest per-file list member.
const MAX_LIST_BYTES: u64 = 1024 * 1024;

/// One component's verified files: `(path inside the folder, sha256)`.
pub(crate) type ComponentFiles = Vec<(String, String)>;

fn safe_relative(path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').collect();
    (1..=255).contains(&path.len())
        && parts.len() <= 16
        && parts.iter().all(|part| {
            !part.is_empty()
                && *part != "."
                && *part != ".."
                // W518-F1: release files use `@` and `,` (`logo@2x.png`,
                // variable-font names). No space: the list separator.
                && part.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@' | b',' | b'+' | b'~')
                })
        })
}

/// A component's per-file list: sorted, unique `<sha256>  <path>` lines.
fn parse_list(bytes: &[u8]) -> Option<ComponentFiles> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut files = Vec::new();
    for line in text.strip_suffix('\n')?.split('\n') {
        let (digest, path) = line.split_once("  ")?;
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || !safe_relative(path)
        {
            return None;
        }
        files.push((path.to_owned(), digest.to_owned()));
    }
    let sorted = files.windows(2).all(|pair| pair[0].0 < pair[1].0);
    (sorted && !files.is_empty() && files.len() <= MAX_COMPONENT_FILES).then_some(files)
}

/// Every member of the recipe, checked against the signed manifest: the
/// manifest first, then for each component in plan order its per-file list
/// (whose SHA-256 the manifest names) and exactly its listed files, each
/// with its listed SHA-256, and nothing else. Returns each component's
/// files. The content is only hashed, never interpreted.
pub(crate) fn recipe_files(
    recipe: &[u8],
    digest: &Sha256Digest,
    components: &[UpdateComponent],
) -> Result<Vec<ComponentFiles>, ExecutorError> {
    let refused = ExecutorError::PreconditionChanged;
    let hex = |bytes: &[u8]| Sha256Digest::from_bytes(Sha256::digest(bytes).into());
    let mut archive = Archive::new(recipe);
    let mut member = |name: &str, limit: u64| -> Result<Vec<u8>, ExecutorError> {
        let header = archive.next().map_err(|_| refused)?.ok_or(refused)?;
        if header.path != name.as_bytes() || header.kind != Kind::File || header.size > limit {
            return Err(refused);
        }
        let mut data = Vec::new();
        archive
            .content(|chunk| data.extend_from_slice(chunk))
            .map_err(|_| refused)?;
        Ok(data)
    };
    let manifest = member("manifest", MAX_MANIFEST_BYTES)?;
    if !manifest_matches(&manifest, digest, components) {
        return Err(refused);
    }
    let text = String::from_utf8(manifest).map_err(|_| refused)?;
    let mut result = Vec::new();
    for (line, component) in text.lines().skip(1).zip(components) {
        let listed_digest = line.rsplit(' ').next().ok_or(refused)?;
        let kind = component.kind.as_str();
        let slug = component.slug.as_str();
        let list = member(&format!("{kind}-{slug}.files"), MAX_LIST_BYTES)?;
        if hex(&list).as_str() != listed_digest {
            return Err(refused);
        }
        let files = parse_list(&list).ok_or(refused)?;
        for (path, want) in &files {
            let data = member(&format!("{kind}/{slug}/{path}"), MAX_COMPONENT_FILE_BYTES)?;
            if hex(&data).as_str() != want {
                return Err(refused);
            }
        }
        result.push(files);
    }
    if archive.next().map_err(|_| refused)?.is_some() {
        return Err(refused);
    }
    Ok(result)
}

/// The folder that holds a component: `html/wp-content/plugins`,
/// `html/wp-content/themes`, or, for core (D-086), the site root `html`.
pub(crate) fn parent_folder(layout: &SiteLayout, kind: UpdateKind) -> PathBuf {
    layout.root.join(match kind {
        UpdateKind::Plugin => "html/wp-content/plugins",
        UpdateKind::Theme => "html/wp-content/themes",
        UpdateKind::Core => "html",
    })
}

/// The hidden name of the unpacked new release beside the installed folder.
/// WordPress skips folders whose name starts with a dot.
pub(crate) fn new_name(operation: &Id, slug: &str) -> String {
    format!(".rustiron-new-{}-{slug}", operation.as_str())
}

/// The hidden name the installed folder moves to during the swap.
pub(crate) fn old_name(operation: &Id, slug: &str) -> String {
    format!(".rustiron-old-{}-{slug}", operation.as_str())
}

/// The hidden name a failed new folder moves to during a rollback.
fn failed_name(operation: &Id, slug: &str) -> String {
    format!(".rustiron-failed-{}-{slug}", operation.as_str())
}

/// The fixed version-report script and its input and report names.
const VERSIONS_SCRIPT: &str = include_str!("site_update_assets/versions.php");
const SCRIPT_NAME: &str = "rustiron-update";
const COMPONENTS_INPUT: &str = "rustiron-update.components";

/// W530 (D-087): the fixed read-only inventory script and its name.
const INVENTORY_SCRIPT: &str = include_str!("site_update_assets/inventory.php");
const INVENTORY_NAME: &str = "rustiron-update-inventory";

/// W530 (D-087): the site's installed core, plugins, and themes with their
/// versions, read by the site's own PHP from headers only. The report must
/// be the site's own.
pub(crate) fn inventory(layout: &SiteLayout) -> Result<serde_json::Value, ExecutorError> {
    let (report, _) = provision::run_site_php(layout, INVENTORY_NAME, INVENTORY_SCRIPT, &[])?;
    if report["user"] != layout.account.as_str()
        || !report["core"]["version"].is_string()
        || !report["plugins"].is_array()
        || !report["themes"].is_array()
    {
        return Err(failed("inventory report"));
    }
    Ok(report)
}

/// The `kind slug` lines the version script reads. W527 (D-086): with
/// `upgrade`, a core line ends in ` upgrade`, so the script runs
/// `wp_upgrade()` before it reports.
pub(crate) fn components_input(components: &[UpdateComponent], upgrade: bool) -> String {
    components
        .iter()
        .map(|component| {
            let mode = if upgrade && component.kind == UpdateKind::Core {
                " upgrade"
            } else {
                ""
            };
            format!(
                "{} {}{mode}\n",
                component.kind.as_str(),
                component.slug.as_str()
            )
        })
        .collect()
}

/// Whether the version report is the site's own and states, in order, each
/// component's expected version.
pub(crate) fn versions_match(
    report: &serde_json::Value,
    account: &str,
    components: &[UpdateComponent],
    expected: impl Fn(&UpdateComponent) -> &ComponentVersion,
) -> bool {
    let Some(rows) = report["components"].as_array() else {
        return false;
    };
    report["user"] == account
        && rows.len() == components.len()
        && rows.iter().zip(components).all(|(row, component)| {
            row["kind"] == component.kind.as_str()
                && row["slug"] == component.slug.as_str()
                && row["version"] == expected(component).as_str()
        })
}

/// Runs the version script as the site and checks the versions.
fn check_versions(
    layout: &SiteLayout,
    components: &[UpdateComponent],
    expected: impl Fn(&UpdateComponent) -> &ComponentVersion,
    upgrade: bool,
) -> Result<(), ExecutorError> {
    let input = components_input(components, upgrade);
    let (report, _) = provision::run_site_php(
        layout,
        SCRIPT_NAME,
        VERSIONS_SCRIPT,
        &[(COMPONENTS_INPUT, input.as_bytes())],
    )?;
    if versions_match(&report, &layout.account, components, expected) {
        Ok(())
    } else {
        eprintln!("{{\"scope\":\"site_update\",\"step_failure\":\"versions differ\"}}");
        Err(ExecutorError::StepFailed)
    }
}

/// Everything an update step needs, from the journal, the trust anchor, and
/// the enrolled OLS policy. Nothing comes from a request.
pub(crate) struct UpdateContext<'a> {
    /// The journal's update.
    pub(crate) update: &'a rustiron_journal::SiteUpdate,
    /// The site's served hostname, from its provision.
    pub(crate) hostname: &'a Hostname,
    /// The enrolled HTTP listener.
    pub(crate) address: &'a str,
    /// The enrolled TLS listener, if any.
    pub(crate) tls_address: Option<&'a str>,
    /// The update intake folder.
    pub(crate) intake_dir: &'a Path,
    /// The intake's owner (root).
    pub(crate) owner: u32,
    /// W517: the trust anchor, for the store jobs of the rollback.
    pub(crate) anchor: &'a crate::TrustAnchor,
    /// W517: the update's capture, from the journal.
    pub(crate) capture: Option<&'a rustiron_journal::Capture>,
}

fn failed(what: &'static str) -> ExecutorError {
    eprintln!(
        "{}",
        serde_json::json!({"scope": "site_update", "step_failure": what})
    );
    ExecutorError::StepFailed
}

/// Runs one recorded update step.
pub(crate) fn run_step(context: &UpdateContext<'_>, step: UpdateStep) -> Result<(), ExecutorError> {
    let layout = SiteLayout::derive(&context.update.site_id);
    let uid = provision::account_uid(&provision::read_etc("passwd")?, &layout.account)
        .ok_or(ExecutorError::StepFailed)?;
    match step {
        UpdateStep::Unpack => unpack_step(context, &layout, uid),
        UpdateStep::Swap => swap_step(context, &layout, uid),
        UpdateStep::Script => {
            let checked =
                check_versions(&layout, &context.update.components, |c| &c.to_version, true);
            // W527 (D-086): the maintenance page ends after the upgrade; a
            // failed script leaves it for the rollback, which removes it.
            if checked.is_ok() && is_core(context.update) {
                remove_maintenance(&layout, uid)?;
            }
            checked
        }
        UpdateStep::Health => health_step(context, &layout, uid),
    }
}

/// The site's installed versions are the from-versions; the recipe holds
/// exactly the signed files; each component unpacks as the site beside its
/// installed folder, with the site's content label, and its tree is exactly
/// the listed files with their digests.
fn unpack_step(
    context: &UpdateContext<'_>,
    layout: &SiteLayout,
    uid: u32,
) -> Result<(), ExecutorError> {
    let update = context.update;
    check_versions(layout, &update.components, |c| &c.from_version, false)?;
    let recipe = intake_recipe(context.intake_dir, context.owner, &update.site_id)?;
    let listed = recipe_files(&recipe, &update.recipe_digest, &update.components)?;
    // W528-F3: the recipe copy and the unpacked tree count against the
    // site's quota; a short quota fails here, before anything is written.
    quota_headroom(&recipe, uid)?;
    let level = crate::capture::site_level(layout)?;
    let label = format!("system_u:object_r:httpd_sys_content_t:{level}");
    for (component, files) in update.components.iter().zip(&listed) {
        let parent = parent_folder(layout, component.kind);
        let parent_text = provision::path_str(&parent)?.to_owned();
        let parent_dir = files::open_traversable_directory(&parent, uid)?;
        let slug = component.slug.as_str();
        let new = new_name(&update.operation_id, slug);
        for name in [new.as_str(), &old_name(&update.operation_id, slug)] {
            if fs::statat(&parent_dir, name, fs::AtFlags::SYMLINK_NOFOLLOW).is_ok() {
                return Err(failed("an update folder exists"));
            }
        }
        let member = format!("{}/{slug}/", component.kind.as_str());
        provision::run_unpack_job(
            layout,
            uid,
            &recipe,
            "rustiron-update-recipe.tar",
            |source| {
                let mut args = provision::unpack_properties(&layout.account, &level, &parent_text);
                args.extend(["--", "/usr/bin/tar", "--extract"].map(String::from));
                args.push(format!("--file={source}"));
                args.push(format!("--directory={parent_text}"));
                args.push(format!("--transform=s,^{member},{new}/,"));
                args.extend(
                    [
                        "--no-same-owner",
                        "--numeric-owner",
                        "--no-same-permissions",
                        "--keep-old-files",
                    ]
                    .map(String::from),
                );
                args.push(member.clone());
                args
            },
        )?;
        let folder = files::open_child_directory(&parent_dir, &new, uid)
            .map_err(|_| failed("unpacked folder"))?;
        let census = crate::census::census_labelled(
            &folder,
            uid,
            label.as_bytes(),
            &crate::census::label_of,
            crate::census::BOUNDS,
        )?;
        if !provision::tree_matches(&census, files.len()) {
            return Err(failed("unpacked tree census"));
        }
        crate::page_cache::verify_listed(&folder, uid, files)?;
    }
    Ok(())
}

/// KiB that `bytes` take in 4 KiB blocks.
fn block_kib(bytes: u64) -> u64 {
    bytes.div_ceil(4096) * 4
}

/// W528-F3: the space (KiB) and inodes that an unpack needs in the site's
/// quota: the recipe's copy in the site's `tmp`, and each component member
/// and its folders, in 4 KiB blocks. It errs high: one block per folder.
pub(crate) fn unpack_need(recipe: &[u8]) -> Result<(u64, u64), ExecutorError> {
    let refused = ExecutorError::PreconditionChanged;
    let mut archive = Archive::new(recipe);
    let (mut kib, mut inodes) = (block_kib(recipe.len() as u64), 1_u64);
    let mut folders = std::collections::BTreeSet::new();
    while let Some(header) = archive.next().map_err(|_| refused)? {
        archive.content(|_| ()).map_err(|_| refused)?;
        let path = String::from_utf8(header.path).map_err(|_| refused)?;
        if header.kind != Kind::File || path == "manifest" || path.ends_with(".files") {
            continue;
        }
        kib += block_kib(header.size);
        inodes += 1;
        let mut parent = path.as_str();
        while let Some((folder, _)) = parent.rsplit_once('/') {
            folders.insert(folder.to_owned());
            parent = folder;
        }
    }
    let count = folders.len() as u64;
    Ok((kib + 4 * count, inodes + count))
}

/// Whether a quota row has room for `kib` and `inodes`; a hard limit of 0
/// is no limit. Rustiron sets no soft limits.
pub(crate) fn quota_fits(row: &crate::quota::QuotaRow, kib: u64, inodes: u64) -> bool {
    (row.block_hard_kib == 0 || row.block_used_kib.saturating_add(kib) <= row.block_hard_kib)
        && (row.inode_hard == 0 || row.inode_used.saturating_add(inodes) <= row.inode_hard)
}

/// W528-F3: refuses the unpack when the site's quota has no room for it,
/// and logs the need and the room. A site without a quota entry has no
/// limit.
fn quota_headroom(recipe: &[u8], uid: u32) -> Result<(), ExecutorError> {
    use crate::quota::QuotaHost;
    let (kib, inodes) = unpack_need(recipe)?;
    let mut host = crate::quota::SystemQuota;
    let mount = crate::quota::locate(&mut host).map_err(|_| failed("quota mount"))?;
    let text = host.report(&mount.mount_point)?;
    let Some(row) = crate::quota::report_row(&text, uid).map_err(|_| failed("quota report"))?
    else {
        return Ok(());
    };
    if quota_fits(&row, kib, inodes) {
        return Ok(());
    }
    eprintln!(
        "{}",
        serde_json::json!({
            "scope": "site_update",
            "step_failure": "quota_headroom",
            "need_kib": kib,
            "need_inodes": inodes,
            "free_kib": row.block_hard_kib.saturating_sub(row.block_used_kib),
            "free_inodes": row.inode_hard.saturating_sub(row.inode_used),
        })
    );
    Err(ExecutorError::StepFailed)
}

/// Whether `name` in `parent` is a real directory of the site.
fn site_folder(parent: &OwnedFd, name: &str, uid: u32) -> bool {
    fs::statat(parent, name, fs::AtFlags::SYMLINK_NOFOLLOW).is_ok_and(|stat| {
        FileType::from_raw_mode(stat.st_mode) == FileType::Directory && stat.st_uid == uid
    })
}

fn rename_new(parent: &OwnedFd, from: &str, to: &str) -> Result<(), ExecutorError> {
    fs::renameat_with(parent, from, parent, to, fs::RenameFlags::NOREPLACE)
        .map_err(|_| failed("rename"))
}

/// For each component in plan order, the installed folder moves aside and
/// the unpacked one takes its name. Root renames by descriptor; nothing
/// is copied, followed, or overwritten.
fn swap_step(
    context: &UpdateContext<'_>,
    layout: &SiteLayout,
    uid: u32,
) -> Result<(), ExecutorError> {
    let update = context.update;
    if is_core(update) {
        return swap_core(update, layout, uid);
    }
    for component in &update.components {
        let parent =
            files::open_traversable_directory(&parent_folder(layout, component.kind), uid)?;
        let slug = component.slug.as_str();
        let new = new_name(&update.operation_id, slug);
        let old = old_name(&update.operation_id, slug);
        if !site_folder(&parent, slug, uid) || !site_folder(&parent, &new, uid) {
            return Err(failed("swap folders"));
        }
        rename_new(&parent, slug, &old)?;
        rename_new(&parent, &new, slug)?;
    }
    Ok(())
}

/// W527 (D-086): whether the update is a core update (core is alone).
fn is_core(update: &rustiron_journal::SiteUpdate) -> bool {
    update
        .components
        .iter()
        .any(|component| component.kind == UpdateKind::Core)
}

/// WordPress's maintenance file in the site root; while it exists, visitors
/// get WordPress's maintenance page.
const MAINTENANCE: &str = ".maintenance";

/// The site root, opened as the site's own directory.
fn site_root(layout: &SiteLayout, uid: u32) -> Result<OwnedFd, ExecutorError> {
    files::open_traversable_directory(&parent_folder(layout, UpdateKind::Core), uid)
}

/// Creates the hidden folder `name` in `parent`, owned by the site, with the
/// content label of the site root.
fn site_mkdir(
    layout: &SiteLayout,
    parent: &OwnedFd,
    name: &str,
    uid: u32,
) -> Result<(), ExecutorError> {
    fs::mkdirat(parent, name, Mode::from_raw_mode(0o755)).map_err(|_| failed("mkdir"))?;
    let folder = files::open_child_directory(parent, name, 0).map_err(|_| failed("mkdir"))?;
    fs::fchown(
        &folder,
        Some(fs::Uid::from_raw(uid)),
        Some(fs::Gid::from_raw(uid)),
    )
    .map_err(|_| failed("mkdir owner"))?;
    let path = parent_folder(layout, UpdateKind::Core).join(name);
    provision::run(
        "/usr/sbin/restorecon",
        &["-F", "--", provision::path_str(&path)?],
    )
}

/// Writes `.maintenance` in the site root, owned by the site, with the
/// root's label. An existing one is refused: the site is not ours to touch.
fn write_maintenance(layout: &SiteLayout, root: &OwnedFd, uid: u32) -> Result<(), ExecutorError> {
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let file = fs::openat(root, MAINTENANCE, flags, Mode::from_raw_mode(0o644))
        .map_err(|_| failed("maintenance file"))?;
    let started = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| failed("clock"))?
        .as_secs();
    let text = format!("<?php $upgrading = {started}; ?>\n");
    rustix::io::write(&file, text.as_bytes()).map_err(|_| failed("maintenance file"))?;
    fs::fchown(
        &file,
        Some(fs::Uid::from_raw(uid)),
        Some(fs::Gid::from_raw(uid)),
    )
    .map_err(|_| failed("maintenance owner"))?;
    let path = parent_folder(layout, UpdateKind::Core).join(MAINTENANCE);
    provision::run(
        "/usr/sbin/restorecon",
        &["-F", "--", provision::path_str(&path)?],
    )
}

/// W543 (D-089): a restore's maintenance page. A file left by an earlier
/// attempt of the same restore is replaced.
pub(crate) fn enter_maintenance(layout: &SiteLayout, uid: u32) -> Result<(), ExecutorError> {
    remove_maintenance(layout, uid)?;
    write_maintenance(layout, &site_root(layout, uid)?, uid)
}

/// Removes `.maintenance`; an absent file is not an error.
pub(crate) fn remove_maintenance(layout: &SiteLayout, uid: u32) -> Result<(), ExecutorError> {
    match fs::unlinkat(&site_root(layout, uid)?, MAINTENANCE, fs::AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(_) => Err(failed("maintenance removal")),
    }
}

/// The names in a directory, without `.` and `..`, sorted.
fn entries(directory: &OwnedFd) -> Result<Vec<String>, ExecutorError> {
    let mut names = Vec::new();
    for entry in fs::Dir::read_from(directory).map_err(|_| failed("read folder"))? {
        let entry = entry.map_err(|_| failed("read folder"))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name != "." && name != ".." {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

/// Whether `name` in `parent` is the site's own folder or regular file.
fn site_entry(parent: &OwnedFd, name: &str, uid: u32) -> Option<FileType> {
    let stat = fs::statat(parent, name, fs::AtFlags::SYMLINK_NOFOLLOW).ok()?;
    let kind = FileType::from_raw_mode(stat.st_mode);
    (stat.st_uid == uid && matches!(kind, FileType::Directory | FileType::RegularFile))
        .then_some(kind)
}

/// W527 (D-086): the core swap. `.maintenance` goes in first. Then each
/// top-level entry of the unpacked release (`wp-admin`, `wp-includes`, and
/// the core root files) replaces the installed one by rename; the installed
/// one moves into the hidden old folder first. No other root file moves.
fn swap_core(
    update: &rustiron_journal::SiteUpdate,
    layout: &SiteLayout,
    uid: u32,
) -> Result<(), ExecutorError> {
    let operation = &update.operation_id;
    let slug = rustiron_contracts::approval::CORE_SLUG;
    let root = site_root(layout, uid)?;
    let new = new_name(operation, slug);
    let old = old_name(operation, slug);
    if !site_folder(&root, &new, uid)
        || fs::statat(&root, &old, fs::AtFlags::SYMLINK_NOFOLLOW).is_ok()
    {
        return Err(failed("swap folders"));
    }
    write_maintenance(layout, &root, uid)?;
    site_mkdir(layout, &root, &old, uid)?;
    let new_dir = files::open_child_directory(&root, &new, uid)?;
    let old_dir = files::open_child_directory(&root, &old, uid)?;
    for name in entries(&new_dir)? {
        let incoming = site_entry(&new_dir, &name, uid).ok_or_else(|| failed("release entry"))?;
        if let Some(installed) = site_entry(&root, &name, uid) {
            if installed != incoming {
                return Err(failed("installed entry kind"));
            }
            fs::renameat_with(&root, &name, &old_dir, &name, fs::RenameFlags::NOREPLACE)
                .map_err(|_| failed("rename old"))?;
        } else if fs::statat(&root, &name, fs::AtFlags::SYMLINK_NOFOLLOW).is_ok() {
            return Err(failed("foreign root entry"));
        }
        fs::renameat_with(&new_dir, &name, &root, &name, fs::RenameFlags::NOREPLACE)
            .map_err(|_| failed("rename new"))?;
    }
    Ok(())
}

/// The release names whose root entry is the new release's: the name left
/// the new folder, and the root holds it.
fn new_root_entries(
    top: &[String],
    still_new: impl Fn(&str) -> bool,
    present: impl Fn(&str) -> bool,
) -> Vec<String> {
    top.iter()
        .filter(|name| !still_new(name) && present(name))
        .cloned()
        .collect()
}

/// W527 (D-086): the code half of a core rollback. For each top-level
/// name of the signed release: if it left the new folder, the root entry
/// is new and moves to the failed folder; then each entry of the old
/// folder goes back to the root. A name still in the new folder was never
/// swapped. Returns whether anything had been swapped.
fn rollback_core(
    context: &UpdateContext<'_>,
    layout: &SiteLayout,
    uid: u32,
) -> Result<bool, ExecutorError> {
    let update = context.update;
    let operation = &update.operation_id;
    let slug = rustiron_contracts::approval::CORE_SLUG;
    let root = site_root(layout, uid)?;
    let old = old_name(operation, slug);
    if !site_folder(&root, &old, uid) {
        return Ok(false);
    }
    let recipe = intake_recipe(context.intake_dir, context.owner, &update.site_id)?;
    let listed = recipe_files(&recipe, &update.recipe_digest, &update.components)?;
    let mut top: Vec<String> = listed
        .iter()
        .flatten()
        .filter_map(|(path, _)| path.split('/').next().map(str::to_owned))
        .collect();
    top.sort();
    top.dedup();
    let new = new_name(operation, slug);
    let failed_folder = failed_name(operation, slug);
    let new_dir = files::open_child_directory(&root, &new, uid).ok();
    if !site_folder(&root, &failed_folder, uid) {
        site_mkdir(layout, &root, &failed_folder, uid)?;
    }
    let failed_dir = files::open_child_directory(&root, &failed_folder, uid)?;
    let old_dir = files::open_child_directory(&root, &old, uid)?;
    let still_new = |name: &str| {
        new_dir
            .as_ref()
            .is_some_and(|dir| fs::statat(dir, name, fs::AtFlags::SYMLINK_NOFOLLOW).is_ok())
    };
    let present = |name: &str| site_entry(&root, name, uid).is_some();
    for name in new_root_entries(&top, still_new, present) {
        fs::renameat_with(
            &root,
            name.as_str(),
            &failed_dir,
            name.as_str(),
            fs::RenameFlags::NOREPLACE,
        )
        .map_err(|_| failed("rename failed"))?;
    }
    for name in entries(&old_dir)? {
        fs::renameat_with(
            &old_dir,
            name.as_str(),
            &root,
            name.as_str(),
            fs::RenameFlags::NOREPLACE,
        )
        .map_err(|_| failed("rename back"))?;
    }
    Ok(true)
}

/// The site answers its own marker (over HTTPS after the exact redirect of
/// a site that sends HTTP to HTTPS), its WordPress login through PHP, and
/// its home page with a status under 500. Then the old folders leave
/// `html` for the site's `tmp` and are removed as the site; a failed
/// removal is logged and leaves only hidden folders.
fn health_step(
    context: &UpdateContext<'_>,
    layout: &SiteLayout,
    uid: u32,
) -> Result<(), ExecutorError> {
    site_answers(
        context.address,
        context.tls_address,
        context.hostname,
        layout,
    )?;
    // W527: core leaves its emptied new folder beside the old one.
    let removed = move_out_and_remove(context, layout, uid, &old_name)
        .and_then(|()| move_out_and_remove(context, layout, uid, &new_name));
    eprintln!(
        "{}",
        serde_json::json!({"scope": "site_update", "old_folders_removed": removed.is_ok()})
    );
    Ok(())
}

/// The site's marker, WordPress login, and home page answer.
/// W543: also a restore's Health step.
pub(crate) fn site_answers(
    address: &str,
    tls_address: Option<&str>,
    hostname: &Hostname,
    layout: &SiteLayout,
) -> Result<(), ExecutorError> {
    let name = hostname.as_str();
    crate::ols::probe_identity_or_https(address, tls_address, &layout.account, hostname)
        .map_err(|_| failed("site marker"))?;
    let (login, note) = crate::ejection::wordpress_answers(address, tls_address, hostname);
    if !login {
        eprintln!(
            "{}",
            serde_json::json!({"scope": "site_update", "step_failure": "login", "last": note})
        );
        return Err(ExecutorError::StepFailed);
    }
    let (status, headers, _) = crate::ols::get_response(address, name, "/")?;
    let redirected = (300..400).contains(&status)
        && headers.lines().any(|line| {
            line.split_once(':').is_some_and(|(key, value)| {
                key.trim().eq_ignore_ascii_case("location")
                    && value.trim().starts_with(&format!("https://{name}/"))
            })
        });
    let home = match (redirected, tls_address) {
        (true, Some(tls)) => crate::ols::get_response_tls(tls, name, "/")?.0,
        _ => status,
    };
    if home >= 500 {
        return Err(failed("home page"));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
