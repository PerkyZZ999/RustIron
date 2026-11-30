//! Root provisioning steps for one site (S04 W016c): account, directories,
//! SELinux level and PHP units. Every value is derived here from the site id
//! and enrolled ranges; nothing comes from the requester except the site id.
//!
//! Each step refuses to touch anything that already exists. Nothing is ever
//! removed: a failed step leaves what it created for the quarantine review.

use std::{
    io::Write,
    os::fd::OwnedFd,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use rustiron_contracts::approval::{Hostname, SiteId};
use rustix::fs::{self, AtFlags, Mode, OFlags};

use crate::{ExecutorError, files};

mod commands;
mod wordpress;

// Items moved into the phase modules keep their old paths.
#[cfg(test)]
use commands::command_label;
pub use commands::ensure_error_page;
pub(crate) use commands::{
    account_uid, check_program, mariadb_admin, mariadb_query, output, output_allowing, path_str,
    read_etc, run, run_streaming, spawn, write_new, write_owned,
};
use commands::{exists, failed, make_directory, write_error_page};
#[cfg(test)]
pub(crate) use wordpress::handover_text;
use wordpress::require_present;
#[cfg(test)]
use wordpress::verify_report_matches;
pub(crate) use wordpress::{
    SALT_NAMES, WP_CONFIG_TEMPLATE, credentials_text, random_secret, run_site_php,
    serving_survives_boot,
};
pub use wordpress::{
    WORDPRESS_ADMIN, install_wordpress, ownership_facts, read_pinned, verify_site,
    write_site_marker, write_wp_config,
};

pub(crate) mod skeleton;

const SITES_ROOT: &str = crate::layout::SITES_ROOT;
pub(crate) const OLS_GROUP: &str = "nobody";
pub(crate) const COMMAND_TIMEOUT: Duration = Duration::from_secs(120);
/// W675: how long one database dump or restore may run.
pub(crate) const DUMP_TIMEOUT: Duration = Duration::from_mins(30);
/// W280: CPU weight of capture and restore-probe job units. They sit in
/// `system.slice` beside the site-PHP slice (default weight 100), so at the
/// default they took an equal share from all pools together (W279). Under
/// contention they now yield; when the host is idle they still run at full
/// speed. No `IOWeight`: it has no effect without an I/O-weighting scheduler.
pub(crate) const JOB_CPU_WEIGHT: &str = "CPUWeight=20";
pub(crate) const MARIADB: &str = "/usr/bin/mariadb";
pub(crate) const DB_SOCKET: &str = "/var/lib/mysql/mysql.sock";
const MAX_RECIPE_BYTES: usize = 64 * 1024 * 1024;

/// Enrolled allocation ranges (root-admin policy, never request data).
#[derive(Clone, Copy, Debug)]
pub struct Ranges {
    /// Inclusive UID/GID range for site accounts.
    pub uid: (u32, u32),
    /// Inclusive SELinux category range for site levels.
    pub category: (u32, u32),
}

/// Names and paths derived from a site id.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SiteLayout {
    /// Account, group and PHP unit instance name: `rs_<site_id>`.
    pub account: String,
    /// `/srv/sites/<account>`.
    pub root: PathBuf,
}

impl SiteLayout {
    /// Derives the layout; the site id grammar makes every name safe.
    pub fn derive(site: &SiteId) -> Self {
        let account = site.account_name();
        Self {
            root: Path::new(SITES_ROOT).join(&account),
            account,
        }
    }
}

/// Next id in range above every UID in `passwd`, GID in `group` and id in
/// `retired` (see `next_above`).
pub fn allocate_id(
    passwd: &str,
    group: &str,
    range: (u32, u32),
    retired: &[u32],
) -> Result<u32, ExecutorError> {
    let used: Vec<u32> = passwd
        .lines()
        .chain(group.lines())
        .filter_map(|line| line.split(':').nth(2)?.parse().ok())
        .collect();
    next_above(range, &used, retired)
}

/// Whether `name` already exists as an account or group.
pub fn name_taken(passwd: &str, group: &str, name: &str) -> bool {
    passwd
        .lines()
        .chain(group.lines())
        .any(|line| line.split(':').next() == Some(name))
}

/// Next category in range above every one used by a local file-context rule
/// or recorded for an earlier provision (see `next_above`).
pub fn allocate_category(
    fcontext_rules: &str,
    range: (u32, u32),
    retired: &[u32],
) -> Result<u32, ExecutorError> {
    let used: Vec<u32> = fcontext_rules
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == ':'))
        .filter_map(|word| word.rsplit_once(":c")?.1.parse().ok())
        .collect();
    next_above(range, &used, retired)
}

/// Allocation is monotonic: the next id above every id in use or recorded
/// earlier inside the range, so an id freed by a removal (even one recorded
/// before ids were journaled) is never handed to a later site.
fn next_above(range: (u32, u32), used: &[u32], retired: &[u32]) -> Result<u32, ExecutorError> {
    let highest = used
        .iter()
        .chain(retired)
        .filter(|id| (range.0..=range.1).contains(id))
        .max();
    match highest {
        None => Ok(range.0),
        Some(&id) if id < range.1 => Ok(id + 1),
        Some(_) => Err(ExecutorError::Capacity),
    }
}

/// Numbers recorded after `key` (e.g. `uid=`) in earlier step resources.
pub fn recorded_numbers(resources: &[String], key: &str) -> Vec<u32> {
    resources
        .iter()
        .filter_map(|text| {
            let rest = text.split_once(key)?.1;
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            digits.parse().ok()
        })
        .collect()
}

/// GID of the OLS worker group from `group`.
pub fn group_id(group: &str, name: &str) -> Option<u32> {
    group.lines().find_map(|line| {
        let mut parts = line.split(':');
        (parts.next() == Some(name)).then(|| parts.nth(1)?.parse().ok())?
    })
}

/// The UID/GID for a new account: free in passwd and group and never
/// recorded by an earlier provision (`retired`), so a removed site's id and
/// anything it left behind never pass to another site.
pub fn choose_uid(ranges: Ranges, retired: &[u32]) -> Result<u32, ExecutorError> {
    allocate_id(
        &read_etc("passwd")?,
        &read_etc("group")?,
        ranges.uid,
        retired,
    )
}

/// Generated copy of the local file-context rules (`semanage fcontext -l -C`).
pub const LOCAL_FCONTEXTS: &str = "/etc/selinux/targeted/contexts/files/file_contexts.local";

/// The category for a new site: unused by local rules and never recorded.
///
/// Reads the generated local rules file rather than running `semanage`, so
/// the steady executor needs only read access to file contexts (W173). An
/// absent file means no local rules; any other read error is refused.
pub fn choose_category(ranges: Ranges, retired: &[u32]) -> Result<u32, ExecutorError> {
    let rules = match std::fs::read_to_string(LOCAL_FCONTEXTS) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(_) => return Err(ExecutorError::Unavailable),
    };
    allocate_category(&rules, ranges.category, retired)
}

/// Step 1: create the site group and account with the id chosen (and
/// journaled) before the effect. Refuses if the name, the id or the site
/// directory already exists.
pub fn create_account(layout: &SiteLayout, uid: u32) -> Result<String, ExecutorError> {
    let (passwd, group) = (read_etc("passwd")?, read_etc("group")?);
    if name_taken(&passwd, &group, &layout.account) || exists(&layout.root) {
        return Err(ExecutorError::Collision);
    }
    if allocate_id(&passwd, &group, (uid, uid), &[]).is_err() {
        return Err(ExecutorError::Collision);
    }
    let id = uid.to_string();
    run("/usr/sbin/groupadd", &["--gid", &id, "--", &layout.account])?;
    run(
        "/usr/sbin/useradd",
        &[
            "--uid",
            &id,
            "--gid",
            &id,
            "--no-create-home",
            "--home-dir",
            path_str(&layout.root)?,
            "--shell",
            "/sbin/nologin",
            "--comment",
            "Rustiron lab site",
            "--",
            &layout.account,
        ],
    )?;
    let (passwd, group) = (read_etc("passwd")?, read_etc("group")?);
    let expected = format!("{}:x:{id}:{id}:", layout.account);
    if !passwd.lines().any(|line| line.starts_with(&expected))
        || group_id(&group, &layout.account).map(|gid| gid.to_string()) != Some(id.clone())
    {
        return Err(ExecutorError::StepFailed);
    }
    Ok(format!("account {} uid={id} gid={id}", layout.account))
}

/// Step 2: create the site tree below the trusted sites root, descriptor-relative.
pub fn create_directories(layout: &SiteLayout) -> Result<String, ExecutorError> {
    let (passwd, group) = (read_etc("passwd")?, read_etc("group")?);
    let uid = account_uid(&passwd, &layout.account).ok_or(ExecutorError::StepFailed)?;
    let ols = group_id(&group, OLS_GROUP).ok_or(ExecutorError::StepFailed)?;
    let sites = files::open_traversable_directory(Path::new(SITES_ROOT), 0)?;
    let name = layout.account.as_str();
    make_directory(&sites, name, 0, 0, 0o751)?;
    let root = fs::openat(
        &sites,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| ExecutorError::StepFailed)?;
    make_directory(&root, "errors", 0, 0, 0o755)?;
    write_error_page(&root)?;
    make_directory(&root, "html", uid, ols, 0o750)?;
    for private in ["tmp", "logs", "private"] {
        make_directory(&root, private, uid, uid, 0o750)?;
    }
    Ok(format!(
        "directories {} (errors, html, tmp, logs, private)",
        path_str(&layout.root)?
    ))
}

/// Step 3: give the whole site tree the category chosen (and journaled)
/// before the effect; refuses if any local rule already uses it.
/// W274: the tree must still be step 2's exact skeleton, checked and labelled
/// through descriptors; there is no recursive root relabel over the site.
pub fn apply_labels(layout: &SiteLayout, category: u32) -> Result<String, ExecutorError> {
    let sites = files::open_traversable_directory(Path::new(SITES_ROOT), 0)?;
    let site = files::open_child_directory(&sites, &layout.account, 0)?;
    let entries = skeleton::open_skeleton(&site, skeleton::SITE)?;
    let rules = output("/usr/sbin/semanage", &["fcontext", "--list", "-C"])?;
    let root = path_str(&layout.root)?;
    if rules.contains(&format!("{root}(")) || rules.contains(&format!("{root}/")) {
        return Err(ExecutorError::Collision);
    }
    if allocate_category(&rules, (category, category), &[]).is_err() {
        return Err(ExecutorError::Collision);
    }
    let level = format!("s0:c{category}");
    for (kind, pattern) in [
        (skeleton::CONTENT, format!("{root}(/.*)?")),
        (skeleton::READ_WRITE, format!("{root}/(tmp|logs)(/.*)?")),
    ] {
        run(
            "/usr/sbin/semanage",
            &[
                "fcontext", "--add", "--type", kind, "--range", &level, "--", &pattern,
            ],
        )?;
    }
    skeleton::label_skeleton(
        &site,
        &entries,
        &level,
        &skeleton::set_label,
        &skeleton::get_label,
    )?;
    skeleton::unchanged(&site, skeleton::SITE, &entries)?;
    Ok(format!("labels {root} level={level}"))
}

/// Step 4: per-site PHP drop-in and enabled socket (S03 template units).
pub fn install_php_units(layout: &SiteLayout) -> Result<String, ExecutorError> {
    let root = path_str(&layout.root)?;
    let context = output("/usr/bin/stat", &["-c", "%C", "--", root])?;
    let level = context
        .trim()
        .strip_prefix("system_u:object_r:httpd_sys_content_t:")
        .filter(|level| level.starts_with("s0:c"))
        .ok_or(ExecutorError::StepFailed)?
        .to_owned();
    let units = files::open_traversable_directory(Path::new("/etc/systemd/system"), 0)?;
    for template in ["rustiron-site-php@.service", "rustiron-site-php@.socket"] {
        fs::statat(&units, template, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|_| ExecutorError::StepFailed)?;
    }
    let dropin = format!("rustiron-site-php@{}.service.d", layout.account);
    make_directory(&units, &dropin, 0, 0, 0o755)?;
    let directory = fs::openat(
        &units,
        dropin.as_str(),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| ExecutorError::StepFailed)?;
    let text = format!(
        "[Service]\nSELinuxContext=system_u:system_r:rustiron_php_t:{level}\nEnvironment=RUSTIRON_SITE_LEVEL={level}\n"
    );
    write_new(&directory, "50-selinux.conf", text.as_bytes())?;
    run("/usr/bin/systemctl", &["daemon-reload"])?;
    let socket = format!("rustiron-site-php@{}.socket", layout.account);
    let timer = format!("rustiron-site-sandbox-check@{}.timer", layout.account);
    run(
        "/usr/bin/systemctl",
        &["enable", "--now", "--", &socket, &timer],
    )?;
    let active = output("/usr/bin/systemctl", &["is-active", "--", &socket])?;
    if active.trim() != "active" {
        return Err(ExecutorError::StepFailed);
    }
    Ok(format!("php units {socket} {timer} level={level}"))
}

/// Step 4 of the journal order (Database): a database and a local user that
/// may use only it, named after the account. The password is random, sent on
/// stdin and kept in memory for the Credentials step only.
pub fn create_database(layout: &SiteLayout) -> Result<(String, String), ExecutorError> {
    let name = layout.account.as_str();
    let existing = mariadb_query(&format!(
        "SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='{name}';\n\
                 SELECT COUNT(*) FROM mysql.user WHERE User='{name}';\n"
    ))?;
    if existing.split_whitespace().collect::<Vec<_>>() != ["0", "0"] {
        return Err(ExecutorError::Collision);
    }
    let password = random_secret()?;
    let sql = format!(
        "CREATE DATABASE `{name}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;\n\
         CREATE USER '{name}'@'localhost' IDENTIFIED BY '{password}';\n\
         GRANT ALL PRIVILEGES ON `{name}`.* TO '{name}'@'localhost';\n"
    );
    spawn(
        MARIADB,
        &["--batch", "--socket", DB_SOCKET],
        false,
        Some(sql.as_bytes()),
    )?;
    Ok((format!("database {name} user {name}@localhost"), password))
}

/// Step 5 (Credentials): `private/db.cnf`, site-owned 0600, created exclusively,
/// then a login with exactly those credentials must reach only its database.
pub fn write_credentials(layout: &SiteLayout, password: &str) -> Result<String, ExecutorError> {
    let passwd = read_etc("passwd")?;
    let uid = account_uid(&passwd, &layout.account).ok_or(ExecutorError::StepFailed)?;
    let private = layout.root.join("private");
    let directory = files::open_traversable_directory(&private, uid)?;
    let name = layout.account.as_str();
    let text = credentials_text(name, password);
    let fd = fs::openat(
        &directory,
        "db.cnf",
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|error| match error {
        rustix::io::Errno::EXIST => ExecutorError::Collision,
        _ => ExecutorError::StepFailed,
    })?;
    fs::fchown(
        &fd,
        Some(rustix::fs::Uid::from_raw(uid)),
        Some(rustix::fs::Gid::from_raw(uid)),
    )
    .map_err(|_| ExecutorError::StepFailed)?;
    let mut file = std::fs::File::from(fd);
    file.write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|_| ExecutorError::StepFailed)?;
    let cnf = private.join("db.cnf");
    let defaults = format!("--defaults-file={}", path_str(&cnf)?);
    let seen = spawn(
        MARIADB,
        &[&defaults, "--batch", "--skip-column-names"],
        true,
        Some(b"SELECT DATABASE(), CURRENT_USER();\nSHOW DATABASES;\n"),
    )?;
    let words: Vec<_> = seen.split_whitespace().collect();
    let user = format!("{name}@localhost");
    if words.first() != Some(&name)
        || words.get(1) != Some(&user.as_str())
        || words[2..]
            .iter()
            .any(|db| *db != name && *db != "information_schema")
    {
        return Err(ExecutorError::StepFailed);
    }
    Ok(format!("credentials {} (0600 {name})", path_str(&cnf)?))
}

/// Step 6 (Recipe): unpack one enrolled tarball into the empty `html` dir as
/// the site account, inside a transient unit that can write only `html` and
/// has no network or capabilities. Root only reads and verifies the artifact.
pub fn unpack_recipe(
    layout: &SiteLayout,
    recipes: &Path,
    file: &str,
    expected_sha256: &rustiron_contracts::approval::Sha256Digest,
    version_marker: &str,
) -> Result<String, ExecutorError> {
    use sha2::{Digest, Sha256};
    let store = files::open_traversable_directory(recipes, 0)?;
    require_present(&store, file)?;
    let artifact = files::read_child(&store, file, 0, files::Exposure::Readable, MAX_RECIPE_BYTES)?;
    let digest =
        rustiron_contracts::approval::Sha256Digest::from_bytes(Sha256::digest(&artifact).into());
    if &digest != expected_sha256 {
        return Err(failed("recipe digest mismatch"));
    }
    let html = layout.root.join("html");
    let html_str = path_str(&html)?;
    if std::fs::read_dir(&html)
        .map_err(|_| ExecutorError::StepFailed)?
        .next()
        .is_some()
    {
        return Err(ExecutorError::Collision);
    }
    let listing = spawn(
        "/usr/bin/tar",
        &["--list", "--verbose", "--gzip", "--file=-"],
        true,
        Some(&artifact),
    )?;
    let members: Vec<_> = listing.lines().collect();
    if members
        .iter()
        .any(|line| !(line.starts_with('-') || line.starts_with('d')))
    {
        return Err(failed("recipe has a non-file member"));
    }
    let regular = members.iter().filter(|line| line.starts_with('-')).count();
    let account = &layout.account;
    let level = crate::capture::site_level(layout)?;
    let passwd = read_etc("passwd")?;
    let uid = account_uid(&passwd, account).ok_or(ExecutorError::StepFailed)?;
    run_unpack_job(layout, uid, &artifact, UNPACK_INPUT, |source| {
        unpack_args(account, &level, html_str, source)
    })?;
    // Labelled at creation (W213): the job runs in rustiron_unpack_t at the
    // site's level, may create only httpd_sys_content_t entries and has no
    // relabel permission, so new entries inherit the html type and take the
    // job's level. No root `restorecon -R` over the tenant-written tree; the
    // descriptor-relative, no-follow, bounded census (W210) verifies labels.
    let html_dir = files::open_traversable_directory(&html, uid)?;
    let want = format!("system_u:object_r:httpd_sys_content_t:{level}");
    let census = crate::census::census_labelled(
        &html_dir,
        uid,
        want.as_bytes(),
        &crate::census::label_of,
        crate::census::BOUNDS,
    )?;
    let version = std::fs::read_to_string(html.join("wp-includes/version.php"))
        .map_err(|_| ExecutorError::StepFailed)?;
    if !tree_matches(&census, regular) || !version.contains(version_marker) {
        return Err(failed("unpacked tree does not match the recipe"));
    }
    Ok(format!(
        "recipe {file} sha256={} files={regular}",
        digest.as_str()
    ))
}

/// Runs one unpack job on verified bytes. The job runs as the site in its
/// own MCS level and the narrow unpack domain, so MAC (not only DAC) keeps it
/// to this site's tree. It reads the bytes from a site-owned copy named
/// `input` in the site's tmp (the domain may not read the root recipe
/// store); the copy is removed. `args` builds the `systemd-run` arguments
/// from the copy's path.
pub(crate) fn run_unpack_job(
    layout: &SiteLayout,
    uid: u32,
    artifact: &[u8],
    input: &str,
    args: impl FnOnce(&str) -> Vec<String>,
) -> Result<(), ExecutorError> {
    let tmp = layout.root.join("tmp");
    let tmp_dir = files::open_traversable_directory(&tmp, uid)?;
    write_owned(&tmp_dir, input, artifact, uid, 0o600)?;
    let copy = tmp.join(input);
    let ran = (|| {
        let copy_str = path_str(&copy)?;
        run("/usr/sbin/restorecon", &["-F", "--", copy_str])?;
        let args = args(copy_str);
        let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
        run("/usr/bin/systemd-run", &borrowed)
    })();
    let removed = match fs::unlinkat(&tmp_dir, input, AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => true,
        Err(_) => false,
    };
    ran?;
    if !removed {
        return Err(failed("recipe copy not removed"));
    }
    Ok(())
}

/// The unpacked tree is exactly the recipe's regular files, all owned by
/// the site, nothing foreign, and every entry already in the site label.
pub(crate) fn tree_matches(census: &crate::census::Census, regular: usize) -> bool {
    census.owned_files == regular as u64 && census.foreign == 0 && census.mislabelled == 0
}

/// Name of the verified recipe copy placed in the site's tmp for the unpack job.
const UNPACK_INPUT: &str = "recipe-unpack.tar.gz";

/// The domain the recipe unpack job runs in (with the site's level).
pub(crate) const UNPACK_DOMAIN: &str = "system_u:system_r:rustiron_unpack_t";

/// `systemd-run` arguments for the unpack job: the site account, its MCS
/// level in the unpack domain, write access to `html` only, no network,
/// capabilities or privilege gain. No `--pipe`: PID 1 refuses fds passed from
/// inside the caller's sandbox, so the unit reads the copy by path.
pub(crate) fn unpack_args(account: &str, level: &str, html: &str, source: &str) -> Vec<String> {
    let mut args = unpack_properties(account, level, html);
    args.extend(["--", "/usr/bin/tar", "--extract", "--gzip"].map(String::from));
    args.push(format!("--file={source}"));
    args.push("--strip-components=1".into());
    args.push(format!("--directory={html}"));
    args.extend(
        [
            "--no-same-owner",
            "--numeric-owner",
            "--no-same-permissions",
            "--keep-old-files",
        ]
        .map(String::from),
    );
    args
}

/// The `systemd-run` options every unpack job shares (W174, W368): the site
/// account at its level in the unpack domain, `writable` the one writable
/// path, and no network, capabilities or privilege gain.
pub(crate) fn unpack_properties(account: &str, level: &str, writable: &str) -> Vec<String> {
    job_properties(UNPACK_DOMAIN, account, level, writable)
}

/// [`unpack_properties`] with another job domain (W446: the site import's
/// observe job runs the export worker in the capture domain).
pub(crate) fn job_properties(
    domain: &str,
    account: &str,
    level: &str,
    writable: &str,
) -> Vec<String> {
    let mut args: Vec<String> = ["--wait", "--quiet", "--collect"]
        .map(String::from)
        .to_vec();
    let properties = [
        format!("User={account}"),
        format!("Group={account}"),
        format!("SELinuxContext={domain}:{level}"),
        format!("ReadWritePaths={writable}"),
        "NoNewPrivileges=yes".into(),
        "CapabilityBoundingSet=".into(),
        "ProtectSystem=strict".into(),
        "ProtectHome=yes".into(),
        "PrivateTmp=yes".into(),
        "PrivateNetwork=yes".into(),
        "PrivateDevices=yes".into(),
        "RestrictSUIDSGID=yes".into(),
        "UMask=0022".into(),
        "MemoryMax=256M".into(),
        "MemorySwapMax=0".into(),
        "TasksMax=8".into(),
        "RuntimeMaxSec=120".into(),
    ];
    for property in properties {
        args.push("--property".into());
        args.push(property);
    }
    args
}

#[cfg(test)]
mod streaming_tests;

#[cfg(test)]
mod verify_report_tests;

#[cfg(test)]
mod unpack_tests;

#[cfg(test)]
mod error_page_tests;
