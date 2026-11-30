//! W443 (D-053): the Intake step of a site import.
//!
//! The operator copies the export to a fixed root-owned intake folder,
//! `<intake>/<site_id>/export.tar.gz`. The path is derived from the admitted
//! site ID, never from a request. The archive holds secrets of the source
//! host (password hashes, a TLS key), so only its owner may read it.
//! Intake checks the file and its SHA-256 against the signed plan and
//! returns the open descriptor, rewound, for the Extract step. It reads the
//! archive bytes only to hash them; it never parses them.
//!
//! W446: [`run_import_step`] runs the open import step of a journaled import
//! provision. Intake, Extract, and Observe follow the W444 step mechanisms.
//! Files, Database, and Config are not implemented yet and fail closed, so
//! an import stops quarantined after Observe.

use std::os::fd::OwnedFd;
use std::path::Path;

use rustiron_contracts::approval::{Hostname, Sha256Digest, SiteId};
use rustiron_contracts::migration::{ExportObservation, ExportStatus};
use rustiron_journal::ImportFacts;
use rustix::fs::{self, AtFlags, Dir, FileType, Mode, OFlags, SeekFrom};
use rustix::io::Errno;
use sha2::{Digest, Sha256};

use crate::provision::{self, SiteLayout};
use crate::{ExecutorError, files};
use rustiron_journal::ImportStep;

mod verify;

// Items moved into the phase modules keep their old paths.
use verify::hash;
#[cfg(test)]
pub(crate) use verify::import_verify_matches;
#[cfg(test)]
use verify::static_verify_matches;
pub(crate) use verify::{COPY, copy_archive, observation_mismatch, verify_import};

/// The one archive name in a site's intake folder.
pub(crate) const ARCHIVE: &str = "export.tar.gz";

const ARCHIVE_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NOCTTY)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);

/// Opens and checks the site's intake archive.
///
/// The intake folder and the site folder belong to `owner` with no group or
/// other access. The archive is a single-link regular file of `owner` with
/// no group or other access, at most `max_bytes`, unchanged while it is
/// hashed, and its SHA-256 equals `expected`.
pub(crate) fn intake(
    intake_dir: &Path,
    owner: u32,
    site: &SiteId,
    expected: &Sha256Digest,
    max_bytes: u64,
) -> Result<OwnedFd, ExecutorError> {
    let deny = ExecutorError::AccessDenied;
    let intake = files::open_trusted_directory(intake_dir, owner)?;
    let folder = files::open_child_directory(&intake, site.as_str(), owner)?;
    if fs::fstat(&folder).map_err(|_| deny)?.st_mode & 0o077 != 0 {
        return Err(deny);
    }
    let archive = match fs::openat(&folder, ARCHIVE, ARCHIVE_FLAGS, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Err(ExecutorError::PreconditionChanged),
        Err(_) => return Err(deny),
    };
    let before = fs::fstat(&archive).map_err(|_| deny)?;
    if FileType::from_raw_mode(before.st_mode) != FileType::RegularFile
        || before.st_uid != owner
        || before.st_nlink != 1
        || before.st_mode & 0o077 != 0
    {
        return Err(deny);
    }
    let size = u64::try_from(before.st_size).map_err(|_| deny)?;
    if size == 0 || size > max_bytes {
        return Err(ExecutorError::PreconditionChanged);
    }
    let digest = hash(&archive)?;
    let after = fs::fstat(&archive).map_err(|_| deny)?;
    if (
        after.st_size,
        after.st_mtime,
        after.st_mtime_nsec,
        after.st_ino,
    ) != (
        before.st_size,
        before.st_mtime,
        before.st_mtime_nsec,
        before.st_ino,
    ) {
        return Err(ExecutorError::PreconditionChanged);
    }
    if &Sha256Digest::from_bytes(digest) != expected {
        return Err(ExecutorError::PreconditionChanged);
    }
    fs::seek(&archive, SeekFrom::Start(0)).map_err(|_| ExecutorError::Unavailable)?;
    Ok(archive)
}

/// Largest intake archive. The site quota bounds the copy and the
/// extracted tree as well, because both belong to the site.
pub(crate) const MAX_ARCHIVE_BYTES: u64 = 8 << 30;
/// The extraction folder in the site's `tmp`.
const IMPORT_DIR: &str = "import";
/// The observe job's worker runs in the capture domain, as the restore
/// inventory worker does, at the site's level.
pub(crate) const OBSERVE_DOMAIN: &str = "system_u:system_r:rustiron_capture_t";

/// Everything one import step needs, from the journal and fixed layout.
pub(crate) struct ImportStepContext<'a> {
    pub layout: &'a SiteLayout,
    pub site_id: &'a SiteId,
    pub hostname: &'a Hostname,
    pub facts: &'a ImportFacts,
    /// Owner of the intake folder: the executor's trust anchor owner.
    pub owner: u32,
}

/// Runs one import step. Nothing here comes from a request.
pub(crate) fn run_import_step(
    step: ImportStep,
    context: &ImportStepContext<'_>,
) -> Result<(), ExecutorError> {
    match step {
        ImportStep::Intake => intake_step(context),
        ImportStep::Extract => extract_step(context),
        ImportStep::Observe => observe_step(context),
        ImportStep::Files => files_step(context),
        ImportStep::Database => database_step(context),
        ImportStep::Config => config_step(context),
    }
}

pub(crate) fn site_uid(layout: &SiteLayout) -> Result<u32, ExecutorError> {
    let passwd = provision::read_etc("passwd")?;
    provision::account_uid(&passwd, &layout.account).ok_or(ExecutorError::StepFailed)
}

pub(crate) fn path_text(path: &Path) -> Result<&str, ExecutorError> {
    path.to_str().ok_or(ExecutorError::StepFailed)
}

fn intake_step(context: &ImportStepContext<'_>) -> Result<(), ExecutorError> {
    let archive = intake(
        Path::new(crate::layout::MIGRATION_INTAKE_DIR),
        context.owner,
        context.site_id,
        &context.facts.archive_sha256,
        MAX_ARCHIVE_BYTES,
    )?;
    let uid = site_uid(context.layout)?;
    let tmp_path = context.layout.root.join("tmp");
    let tmp = files::open_traversable_directory(&tmp_path, uid)?;
    copy_archive(
        &archive,
        &tmp,
        uid,
        &context.facts.archive_sha256,
        MAX_ARCHIVE_BYTES,
    )?;
    let copy = tmp_path.join(COPY);
    provision::run("/usr/sbin/restorecon", &["-F", "--", path_text(&copy)?])
}

/// Creates `tmp/import` for the site with the label of `tmp`, then extracts
/// the copy into it in the unpack job.
fn extract_step(context: &ImportStepContext<'_>) -> Result<(), ExecutorError> {
    let layout = context.layout;
    let uid = site_uid(layout)?;
    let level = crate::capture::site_level(layout)?;
    let tmp_path = layout.root.join("tmp");
    let tmp = files::open_traversable_directory(&tmp_path, uid)?;
    let mut label = vec![0; 256];
    let length = fs::fgetxattr(&tmp, "security.selinux", &mut label)
        .map_err(|_| ExecutorError::StepFailed)?;
    label.truncate(length);
    fs::mkdirat(&tmp, IMPORT_DIR, Mode::from_raw_mode(0o700))
        .map_err(|_| ExecutorError::StepFailed)?;
    let import = fs::openat(
        &tmp,
        IMPORT_DIR,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| ExecutorError::StepFailed)?;
    fs::fchown(
        &import,
        Some(rustix::fs::Uid::from_raw(uid)),
        Some(rustix::fs::Gid::from_raw(uid)),
    )
    .map_err(|_| ExecutorError::StepFailed)?;
    fs::fsetxattr(&import, "security.selinux", &label, fs::XattrFlags::empty())
        .map_err(|_| ExecutorError::StepFailed)?;
    let import_path = tmp_path.join(IMPORT_DIR);
    let import_text = path_text(&import_path)?;
    let mut args = provision::unpack_properties(&layout.account, &level, import_text);
    args.extend(["--", "/usr/bin/tar", "--extract", "--gzip"].map(String::from));
    args.push(format!("--file={}", path_text(&tmp_path.join(COPY))?));
    args.push(format!("--directory={import_text}"));
    args.extend(
        [
            "--no-same-owner",
            "--numeric-owner",
            "--no-same-permissions",
            "--keep-old-files",
        ]
        .map(String::from),
    );
    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    provision::run("/usr/bin/systemd-run", &borrowed)
}

/// Runs the export worker on `tmp/import` as the site, reads its report
/// from a root-owned output file, and compares it with the signed facts.
fn observe_step(context: &ImportStepContext<'_>) -> Result<(), ExecutorError> {
    let import_path = context.layout.root.join("tmp").join(IMPORT_DIR);
    let bytes = run_worker(context, "observe", &[path_text(&import_path)?])?;
    let observation = rustiron_contracts::migration::decode_export_observation(&bytes)
        .map_err(|_| ExecutorError::StepFailed)?;
    // D-070: the export names the source site's hostname.
    let source = context.facts.source_or(context.hostname);
    match observation_mismatch(&observation, context.facts, source) {
        None => Ok(()),
        Some(_) => Err(ExecutorError::StepFailed),
    }
}

/// Runs the export worker with `arguments` as the site, in the capture
/// domain at the site's level, with nothing writable but its own stdout,
/// which PID 1 writes to a root-owned output file. Returns that output.
fn run_worker(
    context: &ImportStepContext<'_>,
    step: &str,
    arguments: &[&str],
) -> Result<Vec<u8>, ExecutorError> {
    let layout = context.layout;
    let level = crate::capture::site_level(layout)?;
    let import_path = layout.root.join("tmp").join(IMPORT_DIR);
    let mut random = [0_u8; 4];
    rustix::rand::getrandom(&mut random, rustix::rand::GetRandomFlags::empty())
        .map_err(|_| ExecutorError::Unavailable)?;
    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let name = format!("rustiron-import-{}-{step}-{suffix}.out", layout.account);
    let output = format!("{}/{name}", crate::capture::OUTPUT_DIR);
    let limit = rustiron_contracts::migration::MAX_MIGRATION_INVENTORY_BYTES;
    let mut args = provision::job_properties(
        OBSERVE_DOMAIN,
        &layout.account,
        &level,
        path_text(&import_path)?,
    );
    for property in [
        format!("StandardOutput=truncate:{output}"),
        "StandardError=journal".to_owned(),
        format!("LimitFSIZE={limit}"),
    ] {
        args.push("--property".to_owned());
        args.push(property);
    }
    args.push("--".to_owned());
    args.push(crate::layout::JOB_MIGRATION_INVENTORY.to_owned());
    args.extend(arguments.iter().map(|argument| (*argument).to_owned()));
    crate::capture::ensure_output_dir()?;
    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    let ran = provision::run("/usr/bin/systemd-run", &borrowed);
    let directory = files::open_traversable_directory(Path::new(crate::capture::OUTPUT_DIR), 0)?;
    let bytes = files::read_child(&directory, &name, 0, files::Exposure::Readable, limit);
    let _ = fs::unlinkat(&directory, name.as_str(), AtFlags::empty());
    ran?;
    bytes
}

/// The document root member of a CyberPanel site export: the home tree's
/// `public_html`, below the archive root `./`.
const DOCUMENT_ROOT_MEMBER: &str = "./public_html/public_html";
/// The census bounds of the imported tree: the export worker's limits.
pub(crate) const TREE_BOUNDS: crate::census::Bounds = crate::census::Bounds {
    entries: 200_000,
    depth: 64,
};

/// W448: extracts the document root member of the copy into the site's
/// empty `html` in the unpack job, so new entries take the site's content
/// label. Root then checks the census of `html` and compares its tree
/// manifest with the extracted document root, both made by the worker.
///
/// W452-F1: the site quota bounds the copy, the extracted tree, and `html`
/// together. So the step first takes the document root's manifest, then
/// removes the extracted home tree (`tmp/import/public_html`; `meta.xml` and
/// the dump stay for the Database step), and only then fills `html`.
fn files_step(context: &ImportStepContext<'_>) -> Result<(), ExecutorError> {
    let layout = context.layout;
    let uid = site_uid(layout)?;
    let level = crate::capture::site_level(layout)?;
    let html = layout.root.join("html");
    let html_text = path_text(&html)?;
    let html_dir = files::open_traversable_directory(&html, uid)?;
    if Dir::read_from(&html_dir)
        .map_err(|_| ExecutorError::StepFailed)?
        .filter_map(Result::ok)
        .any(|entry| !matches!(entry.file_name().to_bytes(), b"." | b".."))
    {
        return Err(ExecutorError::Collision);
    }
    let tmp_path = layout.root.join("tmp");
    let home = tmp_path.join(IMPORT_DIR).join("public_html");
    let tree = |step: &str,
                folder: &Path|
     -> Result<rustiron_contracts::migration::FileSummary, ExecutorError> {
        let bytes = run_worker(context, step, &["--tree", path_text(folder)?])?;
        let report = rustiron_contracts::migration::decode_tree_report(&bytes)
            .map_err(|_| ExecutorError::StepFailed)?;
        report.files.ok_or(ExecutorError::StepFailed)
    };
    let extracted = tree("files-source", &home.join("public_html"))?;
    let mut args = provision::unpack_properties(&layout.account, &level, path_text(&tmp_path)?);
    args.extend(["--", "/usr/bin/rm", "-rf", "--one-file-system", "--"].map(String::from));
    args.push(path_text(&home)?.to_owned());
    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    provision::run("/usr/bin/systemd-run", &borrowed)?;
    let copy = tmp_path.join(COPY);
    let mut args = provision::unpack_properties(&layout.account, &level, html_text);
    args.extend(["--", "/usr/bin/tar", "--extract", "--gzip"].map(String::from));
    args.push(format!("--file={}", path_text(&copy)?));
    args.push(format!("--directory={html_text}"));
    args.extend(
        [
            "--strip-components=3",
            "--no-same-owner",
            "--numeric-owner",
            "--no-same-permissions",
            "--keep-old-files",
            DOCUMENT_ROOT_MEMBER,
        ]
        .map(String::from),
    );
    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    provision::run("/usr/bin/systemd-run", &borrowed)?;
    let want = format!("system_u:object_r:httpd_sys_content_t:{level}");
    let census = crate::census::census_labelled(
        &html_dir,
        uid,
        want.as_bytes(),
        &crate::census::label_of,
        TREE_BOUNDS,
    )?;
    if census.owned_files == 0 || census.foreign != 0 || census.mislabelled != 0 {
        return Err(ExecutorError::StepFailed);
    }
    let imported = tree("files-html", &html)?;
    if extracted != imported || imported.unsafe_entries != 0 {
        return Err(ExecutorError::StepFailed);
    }
    Ok(())
}

/// W449: imports the one extracted dump into the site's own database as the
/// site's own database user, under the D-034 size watch. The job runs the
/// capture worker's `site-import` action as the site in the capture domain
/// at the site's level; the worker accepts only the single `.sql` entry of
/// `tmp/import` with the signed size and becomes the fixed `mariadb` client
/// (`--sandbox --local-infile=0 --batch`) reading it on stdin. The user has
/// grants on its own database only, so a statement for another database
/// fails the import.
fn database_step(context: &ImportStepContext<'_>) -> Result<(), ExecutorError> {
    if context.facts.is_static() {
        return static_database_step(context.layout);
    }
    import_dump(context.layout, context.facts.dump_bytes)
}

/// W449: the dump import of [`database_step`]; W499 (D-078): also a clone's
/// Database step, after the clone moved its fetched dump into `tmp/import`.
pub(crate) fn import_dump(layout: &SiteLayout, dump_bytes: u64) -> Result<(), ExecutorError> {
    use crate::restore::database;
    let level = crate::capture::site_level(layout)?;
    let import_path = layout.root.join("tmp").join(IMPORT_DIR);
    let mut args = provision::job_properties(
        OBSERVE_DOMAIN,
        &layout.account,
        &level,
        path_text(&import_path)?,
    );
    args.push("--".to_owned());
    args.push(format!(
        "{}/{}",
        crate::layout::JOB_BIN_DIR,
        crate::manifest::WORKER
    ));
    args.push("site-import".to_owned());
    args.push(layout.account.clone());
    args.push(dump_bytes.to_string());
    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    let (passed, _watch) = database::watch_import(&layout.account, dump_bytes, || {
        provision::run("/usr/bin/systemd-run", &borrowed)
    });
    if passed {
        Ok(())
    } else {
        Err(ExecutorError::StepFailed)
    }
}

/// D-074: a static import has no dump. The step changes nothing; it checks
/// that the extracted export in `tmp/import` holds no dump entry, so a
/// dump cannot have been added after the Observe step.
fn static_database_step(layout: &SiteLayout) -> Result<(), ExecutorError> {
    let uid = site_uid(layout)?;
    let tmp = files::open_traversable_directory(&layout.root.join("tmp"), uid)?;
    let import = files::open_child_directory(&tmp, IMPORT_DIR, uid)?;
    let entries = Dir::read_from(&import).map_err(|_| ExecutorError::StepFailed)?;
    for (index, entry) in (0..).zip(entries) {
        let entry = entry.map_err(|_| ExecutorError::StepFailed)?;
        if index >= TREE_BOUNDS.entries || is_dump_name(entry.file_name().to_bytes()) {
            return Err(ExecutorError::StepFailed);
        }
    }
    Ok(())
}

/// A CyberPanel export can contain a raw or gzip-compressed dump.
fn is_dump_name(name: &[u8]) -> bool {
    [b".sql".as_slice(), b".sql.gz".as_slice()]
        .iter()
        .any(|suffix| {
            name.len() > suffix.len()
                && name[name.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
        })
}

/// D-074: a static import has no WordPress configuration to rewrite. The
/// step changes nothing; it checks that `html` has no `wp-config.php` entry
/// of any type.
fn static_config_step(layout: &SiteLayout) -> Result<(), ExecutorError> {
    let html = files::open_traversable_directory(&layout.root.join("html"), site_uid(layout)?)?;
    match fs::statat(&html, "wp-config.php", fs::AtFlags::SYMLINK_NOFOLLOW) {
        Err(rustix::io::Errno::NOENT) => Ok(()),
        _ => Err(ExecutorError::StepFailed),
    }
}

/// W450: the fixed Config asset, run by the site PHP CLI as the site.
const CONFIG_SCRIPT: &str = include_str!("import_assets/config.php");
/// The asset's output name in the site's `tmp`.
const CONFIG_NEW: &str = "rustiron-import-config.new";
/// The reader the asset puts in place of the four definitions.
const CONFIG_READER: &str = "$rustiron_db = parse_ini_file(dirname(__DIR__) . '/private/db.cnf', true, INI_SCANNER_RAW)['client'];";
/// Largest new configuration: the asset's input bound plus the reader.
const MAX_CONFIG_BYTES: usize = 1024 * 1024 + 4096;
/// D-069: the asset's input naming the source's document root.
const CONFIG_PATHS_INPUT: &str = "rustiron-import-config.paths";
/// D-069: the prefix of each other file the asset rewrote, in the site's `tmp`.
const CONFIG_PATH_PREFIX: &str = "rustiron-import-path.";
/// D-069: `.htaccess`, `.user.ini`, and at most 64 `wp-content/*.php`.
const MAX_PATH_FILES: usize = 66;
/// D-069: the asset's read bound for each file it rewrites, plus growth.
const MAX_PATH_BYTES: usize = 1024 * 1024 + 64 * 1024;

/// D-069 (W478): a document-root file that the Config asset rewrote.
#[derive(Debug, PartialEq, Eq)]
struct MovedFile {
    /// The parent folder under `html`, or None for `html` itself.
    folder: Option<&'static str>,
    name: String,
    sha256: Sha256Digest,
}

/// D-069: the CyberPanel document root of the signed hostname.
fn source_docroot(hostname: &Hostname) -> String {
    format!("/home/{}/public_html", hostname.as_str())
}

/// D-069: the report's `paths` list, only in the shapes the asset writes:
/// `.htaccess`, `.user.ini`, or `wp-content/<plain name>.php`, each once.
fn moved_files(report: &serde_json::Value) -> Option<Vec<MovedFile>> {
    let list = report.get("paths")?.as_array()?;
    if list.len() > MAX_PATH_FILES {
        return None;
    }
    let mut moved: Vec<MovedFile> = Vec::new();
    for entry in list {
        let name = entry.get("name")?.as_str()?;
        let sha256 = Sha256Digest::try_from(entry.get("sha256")?.as_str()?.to_owned()).ok()?;
        let (folder, file) = match name.strip_prefix("wp-content/") {
            Some(file) => (Some("wp-content"), file),
            None if name == ".htaccess" || name == ".user.ini" => (None, name),
            None => return None,
        };
        let plain = folder.is_none()
            || (file.len() <= 132
                && file.ends_with(".php")
                && !file.starts_with('.')
                && file
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte)));
        if !plain || moved.iter().any(|m| m.folder == folder && m.name == file) {
            return None;
        }
        moved.push(MovedFile {
            folder,
            name: file.to_owned(),
            sha256,
        });
    }
    Some(moved)
}

/// W450: replaces the imported `wp-config.php` database definitions with
/// Rustiron's read of `private/db.cnf`, then removes the extracted tree and
/// the archive copy. The site PHP job may write only `tmp`, so it writes the
/// new text there; an unpack job, which may write the site's content type,
/// copies it over `html/wp-config.php`. No site PHP unit runs during the
/// Recipe step. Root checks the report and the text, then that the installed
/// file has exactly that digest, the `html` census, and that the extraction
/// is gone.
fn config_step(context: &ImportStepContext<'_>) -> Result<(), ExecutorError> {
    let layout = context.layout;
    if context.facts.is_static() {
        static_config_step(layout)?;
    } else {
        wordpress_config_step(context)?;
    }
    // Every imported site needs the identity marker and ACME webroot.
    provision::write_site_marker(layout)?;
    crate::certificate::prepare_webroot(&layout.account)?;

    let uid = site_uid(layout)?;
    let level = crate::capture::site_level(layout)?;
    let html = files::open_traversable_directory(&layout.root.join("html"), uid)?;
    let want = format!("system_u:object_r:httpd_sys_content_t:{level}");
    let census = crate::census::census_labelled(
        &html,
        uid,
        want.as_bytes(),
        &crate::census::label_of,
        TREE_BOUNDS,
    )?;
    if census.owned_files == 0 || census.foreign != 0 || census.mislabelled != 0 {
        return Err(ExecutorError::StepFailed);
    }
    let tmp_path = layout.root.join("tmp");
    let tmp = files::open_traversable_directory(&tmp_path, uid)?;
    remove_leftovers(layout, &level, &tmp_path, &tmp)
}

fn wordpress_config_step(context: &ImportStepContext<'_>) -> Result<(), ExecutorError> {
    use sha2::{Digest, Sha256};
    let layout = context.layout;
    let uid = site_uid(layout)?;
    let level = crate::capture::site_level(layout)?;
    let tmp_path = layout.root.join("tmp");
    let html = layout.root.join("html");
    // D-069, D-070: the source site's document root.
    let source = source_docroot(context.facts.source_or(context.hostname));
    let (report, _) = provision::run_site_php(
        layout,
        "rustiron-import-config",
        CONFIG_SCRIPT,
        &[(CONFIG_PATHS_INPUT, source.as_bytes())],
    )?;
    let tmp = files::open_traversable_directory(&tmp_path, uid)?;
    let moved = moved_files(&report);
    let installed = (|| {
        // W450-F1: a refusal leaves no new text; that is a failed step, not
        // an access error.
        if report["ok"] != true || report["replaced"] != 4 {
            return Err(ExecutorError::StepFailed);
        }
        let text = files::read_child(
            &tmp,
            CONFIG_NEW,
            uid,
            files::Exposure::Readable,
            MAX_CONFIG_BYTES,
        )
        .map_err(|_| ExecutorError::StepFailed)?;
        let digest = Sha256Digest::from_bytes(Sha256::digest(&text).into());
        let reader_once =
            std::str::from_utf8(&text).is_ok_and(|text| text.matches(CONFIG_READER).count() == 1);
        if report["sha256"].as_str() != Some(digest.as_str()) || !reader_once {
            return Err(ExecutorError::StepFailed);
        }
        let mut args = provision::unpack_properties(&layout.account, &level, path_text(&html)?);
        args.extend(
            [
                "--",
                "/usr/bin/cp",
                // W475: no reflink ioctl on the site's content.
                "--reflink=never",
                "--no-preserve=all",
                "--no-dereference",
                "--",
            ]
            .map(String::from),
        );
        let copy = |from: &str, to: &Path| -> Result<(), ExecutorError> {
            let mut job = args.clone();
            job.push(path_text(&tmp_path.join(from))?.to_owned());
            job.push(path_text(to)?.to_owned());
            let borrowed: Vec<&str> = job.iter().map(String::as_str).collect();
            provision::run("/usr/bin/systemd-run", &borrowed)
        };
        let moved = moved.as_ref().ok_or(ExecutorError::StepFailed)?;
        for (index, file) in moved.iter().enumerate() {
            let staged = format!("{CONFIG_PATH_PREFIX}{index}");
            let text = files::read_child(
                &tmp,
                &staged,
                uid,
                files::Exposure::Readable,
                MAX_PATH_BYTES,
            )
            .map_err(|_| ExecutorError::StepFailed)?;
            if Sha256Digest::from_bytes(Sha256::digest(&text).into()) != file.sha256 {
                return Err(ExecutorError::StepFailed);
            }
        }
        copy(CONFIG_NEW, &html.join("wp-config.php"))?;
        for (index, file) in moved.iter().enumerate() {
            let folder = file.folder.map_or_else(|| html.clone(), |f| html.join(f));
            copy(
                &format!("{CONFIG_PATH_PREFIX}{index}"),
                &folder.join(&file.name),
            )?;
        }
        Ok(digest)
    })();
    let _ = fs::unlinkat(&tmp, CONFIG_NEW, AtFlags::empty());
    for index in 0..MAX_PATH_FILES {
        let _ = fs::unlinkat(
            &tmp,
            format!("{CONFIG_PATH_PREFIX}{index}"),
            AtFlags::empty(),
        );
    }
    let digest = installed?;
    let html_dir = files::open_traversable_directory(&html, uid)?;
    let now = files::read_child(
        &html_dir,
        "wp-config.php",
        uid,
        files::Exposure::Readable,
        MAX_CONFIG_BYTES,
    )?;
    if Sha256Digest::from_bytes(Sha256::digest(&now).into()) != digest {
        return Err(ExecutorError::StepFailed);
    }
    for file in moved.iter().flatten() {
        let folder = match file.folder {
            Some(folder) => files::open_traversable_directory(&html.join(folder), uid)?,
            None => files::open_traversable_directory(&html, uid)?,
        };
        let now = files::read_child(
            &folder,
            &file.name,
            uid,
            files::Exposure::Readable,
            MAX_PATH_BYTES,
        )?;
        if Sha256Digest::from_bytes(Sha256::digest(&now).into()) != file.sha256 {
            return Err(ExecutorError::StepFailed);
        }
    }
    // D-070: a renamed import moves the site's links to its new hostname.
    if let Some(source) = &context.facts.source_hostname {
        rewrite_hostname(layout, source, context.hostname)?;
    }
    Ok(())
}

/// D-070: the fixed hostname-change asset, run by the site PHP CLI as the site.
const URLS_SCRIPT: &str = include_str!("import_assets/urls.php");
/// D-070: the asset's input: the source and the target hostname.
const URLS_INPUT: &str = "rustiron-import-urls.input";
/// D-070: the counts the asset reports on success.
/// W479-F1: `caches` counts the deleted disposable cache rows.
const URLS_COUNTS: [&str; 7] = [
    "tables",
    "columns",
    "rows",
    "values",
    "serialized",
    "unparsed",
    "caches",
];

/// D-070: the asset's input bytes, both hostnames from the signed plan.
fn urls_input(source: &Hostname, target: &Hostname) -> String {
    format!("{}\n{}\n", source.as_str(), target.as_str())
}

/// D-070: whether the asset's report is a success of the fixed shape.
fn urls_report_ok(report: &serde_json::Value) -> bool {
    report["ok"] == true
        && report["reason"].is_null()
        && report
            .as_object()
            .is_some_and(|fields| fields.len() == 2 + URLS_COUNTS.len())
        && URLS_COUNTS.iter().all(|name| report[*name].is_u64())
}

/// D-070: replaces //`source` with //`target` in the site's own database,
/// as the site in its PHP sandbox, with its own database login. Root sends
/// only the two signed hostnames and accepts only the fixed success report;
/// the import Verify then checks the site URL at `target`.
pub(crate) fn rewrite_hostname(
    layout: &SiteLayout,
    source: &Hostname,
    target: &Hostname,
) -> Result<(), ExecutorError> {
    let input = urls_input(source, target);
    let (report, _) = provision::run_site_php(
        layout,
        "rustiron-import-urls",
        URLS_SCRIPT,
        &[(URLS_INPUT, input.as_bytes())],
    )?;
    if urls_report_ok(&report) {
        Ok(())
    } else {
        Err(ExecutorError::StepFailed)
    }
}

/// W457 (D-057): removes the extracted export and the archive copy from the
/// site's `tmp` by an unpack job as the site at its level, so root never
/// walks the tenant tree. Root then checks that both names are gone. Absent
/// names are fine, so a repeat removes nothing more.
fn remove_leftovers(
    layout: &SiteLayout,
    level: &str,
    tmp_path: &Path,
    tmp: &OwnedFd,
) -> Result<(), ExecutorError> {
    let mut args = provision::unpack_properties(&layout.account, level, path_text(tmp_path)?);
    args.extend(["--", "/usr/bin/rm", "-rf", "--one-file-system", "--"].map(String::from));
    args.push(path_text(&tmp_path.join(IMPORT_DIR))?.to_owned());
    args.push(path_text(&tmp_path.join(COPY))?.to_owned());
    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    provision::run("/usr/bin/systemd-run", &borrowed)?;
    for name in [IMPORT_DIR, COPY] {
        match fs::statat(tmp, name, AtFlags::SYMLINK_NOFOLLOW) {
            Err(rustix::io::Errno::NOENT) => {}
            _ => return Err(ExecutorError::StepFailed),
        }
    }
    Ok(())
}

/// W459 (D-057): removes the site's intake archive and then its empty
/// folder. An absent folder or archive is fine. A present archive must be a
/// single-link regular file of the intake owner whose SHA-256 is the signed
/// value; anything else in the folder stops the removal.
pub(crate) fn remove_intake(
    intake_dir: &Path,
    owner: u32,
    site: &SiteId,
    expected: &Sha256Digest,
) -> Result<(), ExecutorError> {
    let deny = ExecutorError::AccessDenied;
    let intake = files::open_trusted_directory(intake_dir, owner)?;
    match fs::statat(&intake, site.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
        Err(Errno::NOENT) => return Ok(()),
        Err(_) => return Err(deny),
        Ok(_) => {}
    }
    let folder = files::open_child_directory(&intake, site.as_str(), owner)?;
    match fs::openat(&folder, ARCHIVE, ARCHIVE_FLAGS, Mode::empty()) {
        Err(Errno::NOENT) => {}
        Err(_) => return Err(deny),
        Ok(archive) => {
            let stat = fs::fstat(&archive).map_err(|_| deny)?;
            if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
                || stat.st_uid != owner
                || stat.st_nlink != 1
            {
                return Err(deny);
            }
            if &Sha256Digest::from_bytes(hash(&archive)?) != expected {
                return Err(ExecutorError::PreconditionChanged);
            }
            let named =
                fs::statat(&folder, ARCHIVE, AtFlags::SYMLINK_NOFOLLOW).map_err(|_| deny)?;
            if (named.st_dev, named.st_ino) != (stat.st_dev, stat.st_ino) {
                return Err(ExecutorError::PreconditionChanged);
            }
            fs::unlinkat(&folder, ARCHIVE, AtFlags::empty()).map_err(|_| deny)?;
        }
    }
    fs::fsync(&folder).map_err(|_| ExecutorError::Unavailable)?;
    // A folder that still holds anything is not removed.
    fs::unlinkat(&intake, site.as_str(), AtFlags::REMOVEDIR)
        .map_err(|_| ExecutorError::PreconditionChanged)?;
    fs::fsync(&intake).map_err(|_| ExecutorError::Unavailable)
}

/// W457 (D-057): the scrub of a site's import leftovers in `tmp`.
pub(crate) fn scrub_site(layout: &SiteLayout) -> Result<(), ExecutorError> {
    let uid = site_uid(layout)?;
    let level = crate::capture::site_level(layout)?;
    let tmp_path = layout.root.join("tmp");
    let tmp = files::open_traversable_directory(&tmp_path, uid)?;
    remove_leftovers(layout, &level, &tmp_path, &tmp)
}

#[cfg(test)]
mod tests;
