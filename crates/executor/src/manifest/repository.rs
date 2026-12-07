//! Repository actions of the unprivileged product store worker: the
//! identity check, the tagged snapshot listing, the structure check, the
//! retention-lock check, the gated snapshot write and the manifest stream.

use std::{
    collections::BTreeSet,
    fs::File,
    io::{ErrorKind, Read, Write},
    net::SocketAddrV4,
    os::fd::{AsRawFd, OwnedFd},
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};

use rustiron_contracts::{
    Id,
    approval::{
        MAX_PRODUCT_BACKUP_CA_BYTES, MAX_PRODUCT_BACKUP_POLICY_BYTES,
        MAX_PRODUCT_BACKUP_SECRET_BYTES, ProductBackupPolicy, Sha256Digest, SiteId,
    },
};
use rustiron_executor::retention_evidence::WrittenIndexes;
use rustix::{
    fs::{self, FileType, MemfdFlags, Mode, OFlags, SealFlags},
    io::FdFlags,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::s3::{self, Element};

const MAX_CONFIG_BYTES: usize = 4 * 1024;
const MAX_LISTING_BYTES: usize = 64 * 1024;
/// `restic check --json` prints one summary line on stdout (restic v0.19.1).
const MAX_CHECK_BYTES: usize = 4 * 1024;
/// W378: `restic check` reads every index and tree, so its time grows with
/// the repository (7 to 16 s at 36 snapshots on the lab VM). It gets
/// the long deadline of the snapshot write, inside the long unit runtime
/// (`store_network::WRITE_RUNTIME_SECS`).
const CHECK_TIMEOUT: Duration = Duration::from_secs(90);
/// One decrypted restic index file (`restic cat index`).
const MAX_INDEX_BYTES: usize = 8 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(15);
/// `restic backup --json --quiet` prints one summary line on stdout (restic
/// v0.19.1, observed on the lab guest in W356). Errors go to stderr.
const MAX_BACKUP_BYTES: usize = 4 * 1024;
/// The snapshot write's own deadline, inside the unit's longer write
/// runtime (`store_network::WRITE_RUNTIME_SECS`).
const BACKUP_TIMEOUT: Duration = Duration::from_secs(90);
/// The fixed snapshot host name (W356). Restic stores the system host name
/// when `--host` is empty (W323). A fixed name keeps the guest's name out of
/// the snapshot, and restic's parent choice stays with this site's own
/// earlier snapshots of the same two paths.
const BACKUP_HOST: &str = "rustiron-product";
/// Upload connections of the snapshot write, within the relay's limit of
/// eight connections (W316).
const BACKUP_CONNECTIONS: &str = "s3.connections=2";
/// Restic's exit code for a snapshot written while some source file could
/// not be read (restic v0.19.1, observed in W356).
const RESTIC_PARTIAL: i32 = 3;

use super::write_gate::PRODUCT_WRITES_ENABLED;

mod restore;

// Items moved into the phase modules keep their old paths.
// Only the default (lab) build reaches these.
#[cfg(not(rustiron_profile = "product"))]
use restore::{MAX_RESTORE_OUTPUT_BYTES, MAX_STATS_BYTES, RESTORE_TIMEOUT, RestoreStats};
// The capture-manifest binary of the product profile restores through these.
#[cfg(rustiron_profile = "product")]
pub(super) use restore::{RestoreInto, restore, restore_size};
// The default (lab) build and the tests reach these; the product build does not.
#[cfg(any(test, not(rustiron_profile = "product")))]
use restore::{
    clone_sandbox, probe_sandbox, restore_arguments, restore_stats, sandbox_ready, stats_arguments,
};

/// The validated inputs of one store job: the resolved site settings and
/// sealed, nonexecutable snapshots of the CA and the two secrets.
struct Session {
    url: String,
    region: String,
    endpoint: SocketAddrV4,
    bucket: String,
    prefix: String,
    retention_days: u16,
    repository_id: Sha256Digest,
    ca: File,
    aws: File,
    password: File,
}

impl Session {
    /// Checks the projection and CA digests and the credential shapes before
    /// any network use. `None` refuses.
    fn open(site: &str, digest: &str) -> Option<Self> {
        let site = SiteId::try_from(site.to_owned()).ok()?;
        let expected = Sha256Digest::try_from(digest.to_owned()).ok()?;
        let directory = std::env::var_os("CREDENTIALS_DIRECTORY")?;
        let path = Path::new(&directory);
        if !path.is_absolute() {
            return None;
        }
        let directory = fs::open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .ok()?;
        let projection = read_input(&directory, "destination", MAX_PRODUCT_BACKUP_POLICY_BYTES)?;
        let policy = ProductBackupPolicy::decode(&projection).ok()?;
        if policy.digest() != expected {
            return None;
        }
        let site = policy.resolve_site(&site)?;
        let ca = read_input(&directory, "ca", MAX_PRODUCT_BACKUP_CA_BYTES)?;
        if Sha256Digest::from_bytes(Sha256::digest(&ca).into()) != *site.ca_sha256() {
            return None;
        }
        let aws = read_input(&directory, "aws", MAX_PRODUCT_BACKUP_SECRET_BYTES)?;
        let password = read_input(&directory, "password", MAX_PRODUCT_BACKUP_SECRET_BYTES)?;
        if !static_credentials(&aws) || password.iter().all(u8::is_ascii_whitespace) {
            return None;
        }
        Some(Self {
            url: site.repository_url(),
            region: site.region().to_owned(),
            endpoint: site.endpoint(),
            bucket: site.bucket().to_owned(),
            prefix: site.repository_prefix(),
            retention_days: site.retention_days(),
            repository_id: site.repository_id().clone(),
            ca: snapshot(&ca)?,
            aws: snapshot(&aws)?,
            password: snapshot(&password)?,
        })
    }

    /// One fixed restic command: the [`global_arguments`] of `mode`, then
    /// `command`, in an empty environment but for the credential and
    /// password snapshot paths. Stderr is discarded.
    fn restic(&self, mode: Access, command: &[String]) -> Command {
        let mut restic = Command::new(super::RESTIC);
        restic
            .args(global_arguments(
                &self.url,
                &fd_path(&self.ca),
                &self.region,
                mode,
            ))
            .args(command)
            .env_clear()
            .env("HOME", "/dev/null")
            .env("AWS_SHARED_CREDENTIALS_FILE", fd_path(&self.aws))
            .env("RESTIC_PASSWORD_FILE", fd_path(&self.password))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        restic
    }

    /// Starts `restic` with exactly this job's three snapshots inheritable.
    fn spawn(&self, restic: &mut Command) -> Option<Child> {
        spawn_with(restic, &[&self.ca, &self.aws, &self.password])
    }

    /// Runs one fixed read-only restic command with a bounded stdout.
    fn run(&self, command: &[&str], limit: usize) -> Option<Vec<u8>> {
        let command: Vec<String> = command.iter().map(|part| (*part).to_owned()).collect();
        let mut child = self.spawn(&mut self.restic(Access::Read, &command))?;
        collect(&mut child, limit)
    }

    /// Runs one fixed `curl` batch of S3 GET requests with this job's
    /// credential and CA. Each response must be HTTP 200 with one document.
    fn curl(&self, urls: &[String]) -> Option<Vec<Element>> {
        let output = curl_with(s3::CURL, &self.ca, &self.aws, &self.region, urls, false)?;
        s3::batch(&output, urls.len())
    }

    /// W391: one fixed `curl` HEAD batch; the raw write-out lines.
    fn curl_head(&self, urls: &[String]) -> Option<Vec<u8>> {
        curl_with(s3::CURL, &self.ca, &self.aws, &self.region, urls, true)
    }

    fn bucket(&self) -> s3::Bucket<'_> {
        s3::Bucket {
            endpoint: self.endpoint,
            name: &self.bucket,
        }
    }

    fn repository_matches(&self) -> bool {
        self.run(&["cat", "config"], MAX_CONFIG_BYTES)
            .is_some_and(|output| matches_config(&output, &self.repository_id))
    }
}

/// `repo-id SITE DIGEST`: the enrolled repository ID matches.
pub(super) fn verify(site: &str, digest: &str) -> Option<()> {
    Session::open(site, digest)?
        .repository_matches()
        .then_some(())
}

/// `snapshot-tag SITE DIGEST OPERATION` (W321): after the repository ID
/// matches, the IDs of the snapshots tagged `rustiron-op-OPERATION`.
pub(super) fn tagged_snapshots(site: &str, digest: &str, operation: &str) -> Option<Vec<String>> {
    let operation = rustiron_contracts::Id::try_from(operation.to_owned()).ok()?;
    let session = Session::open(site, digest)?;
    if !session.repository_matches() {
        return None;
    }
    let tag = format!("rustiron-op-{}", operation.as_str());
    let listing = session.run(&["snapshots", "--json", "--tag", &tag], MAX_LISTING_BYTES)?;
    snapshot_ids(&listing)
}

/// `check SITE DIGEST` (W323): after the repository ID matches, `restic
/// check` (structure only, no data read, no lock) reports no error. The
/// launcher chooses the credential copy; the worker reads one `aws` slot
/// and cannot tell a fetch identity from a capture identity.
pub(super) fn check(site: &str, digest: &str) -> Option<()> {
    let session = Session::open(site, digest)?;
    if !session.repository_matches() {
        return None;
    }
    let mut child = session
        .spawn(&mut session.restic(Access::Read, &["check".to_owned(), "--json".to_owned()]))?;
    match collect_status(&mut child, MAX_CHECK_BYTES, CHECK_TIMEOUT)? {
        (status, summary) if status.success() => check_passed(&summary).then_some(()),
        _ => None,
    }
}

/// `lock SITE DIGEST [OPERATION INDEXES]` (W334, D-025 items 1 and 2). Passes only
/// when the enrolled bucket has versioning enabled and a default COMPLIANCE
/// retention of at least the enrolled days. With the write's operation and
/// index list, each new object must also carry COMPLIANCE retention that
/// covers the enrolled days from the snapshot start.
///
/// W391: a pass returns the closed lines for the runner: the bucket line,
/// then with an operation one line per object version read back.
pub(super) fn lock(site: &str, digest: &str, written: Option<(&str, &str)>) -> Option<String> {
    let written = match written {
        Some((operation, indexes)) => Some((
            Id::try_from(operation.to_owned()).ok()?,
            WrittenIndexes::parse(indexes)?,
        )),
        None => None,
    };
    let session = Session::open(site, digest)?;
    let bucket = session.bucket();
    let [versioning, lock] =
        <[Element; 2]>::try_from(session.curl(&[bucket.versioning(), bucket.object_lock()])?)
            .ok()?;
    if !s3::bucket_passes(&versioning, &lock, session.retention_days) {
        return None;
    }
    let mut lines = s3::bucket_line(s3::default_retention_days(&lock)?);
    if let Some((operation, indexes)) = written {
        for line in written_retention(&session, &operation, &indexes)? {
            lines.push_str(&line);
        }
    }
    Some(lines)
}

/// The per-object half of `lock`. The written objects are the snapshot
/// file, the index files reported by the write, and the packs in those
/// indexes. Every count is bounded; a larger repository refuses.
///
/// W391: a HEAD read names each object's current version, its lock mode
/// and its retain-until time. The version-pinned `GetObjectRetention` must
/// then return COMPLIANCE with the same time, and that time must cover the
/// enrolled days. The result is one [`s3::object_line`] per object.
fn written_retention(
    session: &Session,
    operation: &Id,
    written: &WrittenIndexes,
) -> Option<Vec<String>> {
    if !session.repository_matches() {
        return None;
    }
    let tag = format!("rustiron-op-{}", operation.as_str());
    let listing = session.run(&["snapshots", "--json", "--tag", &tag], MAX_LISTING_BYTES)?;
    let (snapshot, started) = s3::tagged_snapshot(&listing)?;
    let bucket = session.bucket();
    let indexes: Vec<_> = written.ids().map(str::to_owned).collect();
    let mut packs = BTreeSet::new();
    for id in &indexes {
        let json = session.run(&["cat", "index", id], MAX_INDEX_BYTES)?;
        s3::index_packs(&json, &mut packs)?;
        if packs.len() >= s3::MAX_OBJECTS {
            return None;
        }
    }
    if !indexes.is_empty() && packs.is_empty() {
        return None;
    }
    let objects = s3::written_objects(&session.prefix, &snapshot, &indexes, &packs)?;
    let mut lines = Vec::with_capacity(objects.len());
    for chunk in objects.chunks(s3::BATCH) {
        let heads: Vec<String> = chunk.iter().map(|o| bucket.object(&o.key)).collect();
        let reads = s3::head_batch(&session.curl_head(&heads)?, chunk.len())?;
        let urls: Vec<String> = chunk
            .iter()
            .zip(&reads)
            .map(|(object, read)| bucket.retention_version(&object.key, &read.version))
            .collect();
        let roots = session.curl(&urls)?;
        for ((object, read), root) in chunk.iter().zip(&reads).zip(&roots) {
            let until = s3::compliance_until(root)?;
            if until != read.until || !s3::retention_covers(until, started, session.retention_days)
            {
                return None;
            }
            lines.push(s3::object_line(
                object.kind,
                &object.id,
                &read.version,
                until,
            ));
        }
    }
    Some(lines)
}

/// Complete, bounded listing of the enrolled repository's index keys.
fn index_catalog(session: &Session) -> Option<BTreeSet<String>> {
    let bucket = session.bucket();
    let prefix = format!("{}/index/", session.prefix);
    let mut indexes = BTreeSet::new();
    let mut after: Option<String> = None;
    for _ in 0..s3::MAX_LIST_PAGES {
        let [root] =
            <[Element; 1]>::try_from(session.curl(&[bucket.list(&prefix, after.as_deref())])?)
                .ok()?;
        let page = s3::list_page(&root, &session.bucket, &prefix, after.as_deref())?;
        after = page.entries.last().map(|(id, _)| format!("{prefix}{id}"));
        indexes.extend(page.entries.into_iter().map(|(id, _)| id));
        if !page.truncated {
            return Some(indexes);
        }
    }
    None
}

/// One `curl` batch with `program`: GET, or with `head` the W391 HEAD
/// batch. The key pair goes into a sealed config snapshot that only `curl`
/// inherits, with the CA snapshot. The repository password and the
/// credential file stay close-on-exec. Returns the bounded stdout.
fn curl_with(
    program: &str,
    ca: &File,
    aws: &File,
    region: &str,
    urls: &[String],
    head: bool,
) -> Option<Vec<u8>> {
    let mut text = Vec::new();
    File::open(fd_path(aws))
        .ok()?
        .take(MAX_PRODUCT_BACKUP_SECRET_BYTES as u64)
        .read_to_end(&mut text)
        .ok()?;
    let (access, secret) = super::lock::credentials(std::str::from_utf8(&text).ok()?)?;
    let text = if head {
        s3::curl_head_config(&access, &secret, urls)?
    } else {
        s3::curl_config(&access, &secret, urls)?
    };
    let config = snapshot(text.as_bytes())?;
    let (config_path, ca_path) = (fd_path(&config), fd_path(ca));
    let arguments = if head {
        s3::curl_head_arguments(&config_path, &ca_path, region)?
    } else {
        s3::curl_arguments(&config_path, &ca_path, region)?
    };
    let mut curl = Command::new(program);
    curl.args(arguments)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = spawn_with(&mut curl, &[ca, &config])?;
    collect(&mut child, s3::MAX_CURL_OUTPUT)
}

/// Spawns `command` with exactly `files` inheritable among the sealed
/// snapshots, which are otherwise close-on-exec. The worker runs no other
/// thread that could spawn while the flag is clear.
fn spawn_with(command: &mut Command, files: &[&File]) -> Option<Child> {
    for file in files {
        rustix::io::fcntl_setfd(file, FdFlags::empty()).ok()?;
    }
    let child = command.spawn();
    let restored = files
        .iter()
        .all(|file| rustix::io::fcntl_setfd(file, FdFlags::CLOEXEC).is_ok());
    let mut child = child.ok()?;
    if !restored {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    }
    Some(child)
}

/// Bounded stdout of a fixed child that must exit 0 in time.
fn collect(child: &mut Child, limit: usize) -> Option<Vec<u8>> {
    match collect_status(child, limit, TIMEOUT)? {
        (status, output) if status.success() => Some(output),
        _ => None,
    }
}

/// Bounded stdout and exit status of a fixed child that ends in time.
fn collect_status(
    child: &mut Child,
    limit: usize,
    timeout: Duration,
) -> Option<(ExitStatus, Vec<u8>)> {
    let output = read_output(child, Instant::now() + timeout, limit);
    if output.is_none() {
        // Always reap the fixed subprocess. It may already have exited.
        let _ = child.kill();
        let _ = child.wait();
    }
    output
}

/// Whether restic's global arguments allow a repository lock. Every read
/// passes `--no-lock`. The snapshot write takes restic's own append lock,
/// which restic writes whatever `--no-lock` says (W323).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Access {
    /// `--no-lock` and restic's default connection count.
    Read,
    /// No `--no-lock`, and [`BACKUP_CONNECTIONS`] upload connections.
    Write,
}

/// The fixed global restic arguments of one store job. `ca` is the sealed
/// snapshot path; `url` and `region` come from the enrolled projection.
fn global_arguments(url: &str, ca: &str, region: &str, mode: Access) -> Vec<String> {
    let mut args: Vec<String> = vec![
        "--repo".to_owned(),
        url.to_owned(),
        "--cacert".to_owned(),
        ca.to_owned(),
        "--no-cache".to_owned(),
    ];
    if mode == Access::Read {
        args.push("--no-lock".to_owned());
    }
    args.extend([
        "-o".to_owned(),
        "s3.bucket-lookup=path".to_owned(),
        "-o".to_owned(),
        format!("s3.region={region}"),
        "-o".to_owned(),
        "s3.retries=1".to_owned(),
    ]);
    if mode == Access::Write {
        args.extend(["-o".to_owned(), BACKUP_CONNECTIONS.to_owned()]);
    }
    args
}

/// The two snapshot sources of a site (W323): its web root and the dump that
/// the capture's dump unit wrote. Never the whole site root, which holds
/// `private/db.cnf`. Both derive from the layout and the validated site ID.
fn backup_sources(site: &SiteId) -> (String, String) {
    let root = format!("{}/{}", super::layout::SITES_ROOT, site.account_name());
    (
        format!("{root}/html"),
        format!("{root}/tmp/{}", super::layout::CAPTURE_DUMP_FILE),
    )
}

/// W601 (D-096/P30): the two sources of a P27/EmDash app capture: persistent
/// uploads/data and the consistent SQLite online-backup bundle in `tmp`.
fn app_backup_sources(site: &SiteId) -> (String, String) {
    let root = format!("{}/{}", super::layout::SITES_ROOT, site.account_name());
    (
        format!("{root}/data"),
        format!("{root}/tmp/{}", super::layout::APP_SQLITE_BUNDLE_FILE),
    )
}

/// W658 (D-102 C2): the two sources of a PostgreSQL 18 modern app capture:
/// persistent `data/` and the custom-format `pg_dump` file in `tmp/`.
fn app_pg_backup_sources(site: &SiteId) -> (String, String) {
    let root = format!("{}/{}", super::layout::SITES_ROOT, site.account_name());
    (
        format!("{root}/data"),
        format!("{root}/tmp/{}", super::layout::APP_PG_DUMP_FILE),
    )
}

/// W658 (D-102 C2): the two sources of a MariaDB modern app capture:
/// persistent `data/` and the single-transaction SQL dump in `tmp/`.
fn app_mariadb_backup_sources(site: &SiteId) -> (String, String) {
    let root = format!("{}/{}", super::layout::SITES_ROOT, site.account_name());
    (
        format!("{root}/data"),
        format!("{root}/tmp/{}", super::layout::APP_MARIADB_DUMP_FILE),
    )
}

/// The fixed `restic backup` command after the global arguments (W356):
/// JSON output without status lines, the fixed host name, the operation
/// tag, and the two sources. No exclude, no `--skip-if-unchanged` (an
/// unchanged site still gets its tagged snapshot), and no dry run.
fn backup_arguments(operation: &Id, html: &str, dump: &str) -> Vec<String> {
    vec![
        "backup".to_owned(),
        "--json".to_owned(),
        "--quiet".to_owned(),
        "--host".to_owned(),
        BACKUP_HOST.to_owned(),
        "--tag".to_owned(),
        format!("rustiron-op-{}", operation.as_str()),
        html.to_owned(),
        dump.to_owned(),
    ]
}

/// What one snapshot write reports on its one stdout line.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum Written {
    /// Restic exited 0 and the index delta agrees with its summary.
    Complete {
        /// The new snapshot.
        id: String,
        /// `total_files_processed`.
        files: u64,
        /// `total_bytes_processed`.
        bytes: u64,
        /// The new index keys.
        indexes: WrittenIndexes,
    },
    /// Restic exited 3 (some source file was not read) after it wrote this
    /// snapshot: `partial <id>`. The action fails.
    Partial(String),
    /// The snapshot exists but the index delta could not be verified.
    IndexUnverified(String),
}

impl Written {
    /// The one closed line the worker prints.
    pub(super) fn line(&self) -> String {
        match self {
            Self::Complete {
                id,
                files,
                bytes,
                indexes,
            } => {
                format!("snapshot {id} {files} {bytes} {}", indexes.as_str())
            }
            Self::Partial(id) => format!("partial {id}"),
            Self::IndexUnverified(id) => format!("index-unverified {id}"),
        }
    }
}

/// `backup SITE DIGEST OPERATION` (W323, W356): refused while
/// [`PRODUCT_WRITES_ENABLED`] is `false`. D-029 opens it in product builds.
pub(super) fn backup(site: &str, digest: &str, operation: &str) -> Option<Written> {
    backup_with(PRODUCT_WRITES_ENABLED, operation, backup_sources, || {
        let session = Session::open(site, digest)?;
        let site = SiteId::try_from(site.to_owned()).ok()?;
        Some((session, site))
    })
}

/// `backup-app SITE DIGEST OPERATION` (W601, D-096/P30): backs up a P27/EmDash
/// app site's `data/` directory and consistent SQLite bundle in `tmp/`.
pub(super) fn backup_app(site: &str, digest: &str, operation: &str) -> Option<Written> {
    backup_with(
        PRODUCT_WRITES_ENABLED,
        operation,
        app_backup_sources,
        || {
            let session = Session::open(site, digest)?;
            let site = SiteId::try_from(site.to_owned()).ok()?;
            Some((session, site))
        },
    )
}

/// `backup-app-pg SITE DIGEST OPERATION` (W658, D-102 C2): backs up a
/// PostgreSQL 18 modern app site's `data/` and `pg_dump` file in `tmp/`.
pub(super) fn backup_app_pg(site: &str, digest: &str, operation: &str) -> Option<Written> {
    backup_with(
        PRODUCT_WRITES_ENABLED,
        operation,
        app_pg_backup_sources,
        || {
            let session = Session::open(site, digest)?;
            let site = SiteId::try_from(site.to_owned()).ok()?;
            Some((session, site))
        },
    )
}

/// `backup-app-mariadb SITE DIGEST OPERATION` (W658, D-102 C2): backs up a
/// MariaDB modern app site's `data/` and SQL dump in `tmp/`.
pub(super) fn backup_app_mariadb(site: &str, digest: &str, operation: &str) -> Option<Written> {
    backup_with(
        PRODUCT_WRITES_ENABLED,
        operation,
        app_mariadb_backup_sources,
        || {
            let session = Session::open(site, digest)?;
            let site = SiteId::try_from(site.to_owned()).ok()?;
            Some((session, site))
        },
    )
}

/// The `backup` decision. The gate comes before `open`, so a closed build
/// reads no secret and starts no restic. With the gate open, the action
/// requires the repository ID and both sources. It then runs the one fixed
/// `restic backup` with the key pair the launcher put in the `aws` slot.
fn backup_with(
    enabled: bool,
    operation: &str,
    sources_for: fn(&SiteId) -> (String, String),
    open: impl FnOnce() -> Option<(Session, SiteId)>,
) -> Option<Written> {
    let operation = Id::try_from(operation.to_owned()).ok()?;
    if !enabled {
        return None;
    }
    let (session, site) = open()?;
    if !session.repository_matches() {
        return None;
    }
    let (content, dump) = sources_for(&site);
    if !sources_present(&content, &dump) {
        return None;
    }
    let before = index_catalog(&session)?;
    let tmp = Path::new(&dump).parent()?.to_owned();
    let mut restic = session.restic(
        Access::Write,
        &backup_arguments(&operation, &content, &dump),
    );
    // Restic assembles packs in temporary files. The unit allows writes only
    // in the site's tmp directory.
    restic.env("TMPDIR", tmp);
    let mut child = session.spawn(&mut restic)?;
    let (status, output) = collect_status(&mut child, MAX_BACKUP_BYTES, BACKUP_TIMEOUT)?;
    backup_result(status.code(), &output, |wrote_packs| {
        let after = index_catalog(&session)?;
        let indexes = s3::written_index_ids(&before, &after, wrote_packs)?;
        if indexes.is_empty() {
            WrittenIndexes::parse("-")
        } else {
            WrittenIndexes::parse(&indexes.join(","))
        }
    })
}

/// Both sources are as the capture left them: the web root a directory, the
/// dump one regular file with one link. A symbolic link refuses.
fn sources_present(html: &str, dump: &str) -> bool {
    let html = fs::lstat(html).ok();
    let dump = fs::lstat(dump).ok();
    html.is_some_and(|stat| FileType::from_raw_mode(stat.st_mode) == FileType::Directory)
        && dump.is_some_and(|stat| {
            FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile && stat.st_nlink == 1
        })
}

/// Checks the index delta only after a complete restic write. Retains the
/// snapshot ID if restic wrote it but the delta could not be established.
fn backup_result(
    code: Option<i32>,
    output: &[u8],
    catalog: impl FnOnce(bool) -> Option<WrittenIndexes>,
) -> Option<Written> {
    let summary = backup_summary(output)?;
    match code {
        Some(0) => Some(match catalog(summary.data_added_packed > 0) {
            Some(indexes) => Written::Complete {
                id: summary.snapshot_id,
                files: summary.total_files_processed,
                bytes: summary.total_bytes_processed,
                indexes,
            },
            None => Written::IndexUnverified(summary.snapshot_id),
        }),
        Some(RESTIC_PARTIAL) => Some(Written::Partial(summary.snapshot_id)),
        _ => None,
    }
}

/// The summary line of `restic backup --json --quiet` (restic v0.19.1,
/// observed on the lab guest in W356). Every field must be present, and no
/// other field may be.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupSummary {
    message_type: String,
    #[serde(rename = "files_new")]
    _files_new: u64,
    #[serde(rename = "files_changed")]
    _files_changed: u64,
    #[serde(rename = "files_unmodified")]
    _files_unmodified: u64,
    #[serde(rename = "dirs_new")]
    _dirs_new: u64,
    #[serde(rename = "dirs_changed")]
    _dirs_changed: u64,
    #[serde(rename = "dirs_unmodified")]
    _dirs_unmodified: u64,
    #[serde(rename = "data_blobs")]
    _data_blobs: u64,
    #[serde(rename = "tree_blobs")]
    _tree_blobs: u64,
    #[serde(rename = "data_added")]
    _data_added: u64,
    data_added_packed: u64,
    total_files_processed: u64,
    total_bytes_processed: u64,
    #[serde(rename = "total_duration")]
    _total_duration: f64,
    #[serde(rename = "backup_start")]
    _backup_start: String,
    #[serde(rename = "backup_end")]
    _backup_end: String,
    snapshot_id: String,
}

/// Exactly one summary line with a full lowercase snapshot ID.
fn backup_summary(output: &[u8]) -> Option<BackupSummary> {
    let text = std::str::from_utf8(output).ok()?;
    let line = text.strip_suffix('\n').unwrap_or(text);
    if line.contains('\n') {
        return None;
    }
    let summary: BackupSummary = serde_json::from_str(line).ok()?;
    (summary.message_type == "summary"
        && Sha256Digest::try_from(summary.snapshot_id.clone()).is_ok())
    .then_some(summary)
}

/// The fixed `restic dump` of one snapshot as a tar stream, after the read
/// global arguments (W356; the lab worker's W203 `dump` uses the same).
fn dump_arguments(snapshot: &str) -> Option<Vec<String>> {
    Sha256Digest::try_from(snapshot.to_owned()).ok()?;
    Some(vec![
        "dump".to_owned(),
        "--archive".to_owned(),
        "tar".to_owned(),
        snapshot.to_owned(),
        "/".to_owned(),
    ])
}

/// `manifest SITE DIGEST SNAPSHOT` (W356, design step 10): after the
/// repository ID matches, the `restic dump` stream of one snapshot for the
/// W203 walk. The caller reads the stream; the unit bounds the run time.
pub(super) fn manifest_dump(site: &str, digest: &str, snapshot: &str) -> Option<Child> {
    let arguments = dump_arguments(snapshot)?;
    let session = Session::open(site, digest)?;
    if !session.repository_matches() {
        return None;
    }
    session.spawn(&mut session.restic(Access::Read, &arguments))
}

/// The summary line of `restic check --json` (restic v0.19.1). Errors go to
/// stderr, which the worker discards. Restic leaves `broken_packs` as a nil
/// Go slice when no pack is broken, so a clean check prints `null`. The
/// field must still be present.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckSummary {
    message_type: String,
    num_errors: u64,
    #[serde(deserialize_with = "Option::deserialize")]
    broken_packs: Option<Vec<String>>,
    suggest_repair_index: bool,
    #[serde(rename = "suggest_prune")]
    _suggest_prune: bool,
}

/// A passing check: one summary with no error, no broken pack and no index
/// repair hint. A prune hint alone passes: an interrupted upload can leave
/// unreferenced packs, and no store job may prune.
fn check_passed(output: &[u8]) -> bool {
    serde_json::from_slice::<CheckSummary>(output).is_ok_and(|summary| {
        summary.message_type == "summary"
            && summary.num_errors == 0
            && summary.broken_packs.is_none_or(|packs| packs.is_empty())
            && !summary.suggest_repair_index
    })
}

/// Full snapshot IDs from `restic snapshots --json`; anything else refuses.
fn snapshot_ids(listing: &[u8]) -> Option<Vec<String>> {
    let items: Vec<serde_json::Value> = serde_json::from_slice(listing).ok()?;
    items
        .iter()
        .map(|item| {
            let id = item.get("id")?.as_str()?;
            Sha256Digest::try_from(id.to_owned())
                .ok()
                .map(|_| id.to_owned())
        })
        .collect()
}

fn read_input(directory: &OwnedFd, name: &str, limit: usize) -> Option<Vec<u8>> {
    let fd = fs::openat(
        directory,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let stat = fs::fstat(&fd).ok()?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile || stat.st_nlink != 1 {
        return None;
    }
    let mut bytes = Vec::new();
    File::from(fd)
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .ok()?;
    (!bytes.is_empty() && bytes.len() <= limit).then_some(bytes)
}

fn static_credentials(bytes: &[u8]) -> bool {
    if !bytes.is_ascii() {
        return false;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let mut lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
    if lines.next() != Some("[default]") {
        return false;
    }
    let key = |line: &str| {
        let (name, value) = line.split_once('=')?;
        let value = value.trim();
        if value.is_empty()
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_+-/=".contains(&byte))
        {
            return None;
        }
        match name.trim() {
            "aws_access_key_id" => Some(false),
            "aws_secret_access_key" => Some(true),
            _ => None,
        }
    };
    matches!(
        (
            lines.next().and_then(key),
            lines.next().and_then(key),
            lines.next()
        ),
        (Some(false), Some(true), None) | (Some(true), Some(false), None)
    )
}

fn snapshot(bytes: &[u8]) -> Option<File> {
    // Close-on-exec: `spawn_with` lets each fixed child inherit only the
    // snapshots it reads. Seals prevent any replacement of bytes between
    // validation and the child's read.
    let fd = fs::memfd_create(
        "rustiron-repo-input",
        MemfdFlags::NOEXEC_SEAL | MemfdFlags::ALLOW_SEALING | MemfdFlags::CLOEXEC,
    )
    .ok()?;
    fs::fchmod(&fd, Mode::RUSR | Mode::WUSR).ok()?;
    let mut file = File::from(fd);
    file.write_all(bytes).ok()?;
    fs::fcntl_add_seals(
        &file,
        SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL,
    )
    .ok()?;
    Some(file)
}

fn fd_path(file: &File) -> String {
    format!("/proc/self/fd/{}", file.as_raw_fd())
}

fn read_output(
    child: &mut Child,
    deadline: Instant,
    limit: usize,
) -> Option<(ExitStatus, Vec<u8>)> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};

    let mut stdout = child.stdout.take()?;
    fs::fcntl_setfl(&stdout, OFlags::NONBLOCK).ok()?;
    let mut output = Vec::new();
    let mut eof = false;
    let mut exit_poll_ms = 2_u64;
    while let Some(left) = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
    {
        if !eof {
            let remaining = limit + 1 - output.len();
            match (&mut stdout)
                .take(remaining as u64)
                .read_to_end(&mut output)
            {
                Ok(_) => eof = true,
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    let wait = Timespec::try_from(left).ok()?;
                    let mut fds = [PollFd::new(&stdout, PollFlags::IN)];
                    match poll(&mut fds, Some(&wait)) {
                        Ok(0) => return None,
                        Ok(_) | Err(rustix::io::Errno::INTR) => continue,
                        Err(_) => return None,
                    }
                }
                Err(_) => return None,
            }
            if output.len() > limit {
                return None;
            }
        }
        if eof {
            if let Some(status) = child.try_wait().ok()? {
                return Some((status, output));
            }
            std::thread::sleep(Duration::from_millis(exit_poll_ms).min(left));
            exit_poll_ms = (exit_poll_ms * 2).min(20);
        }
    }
    None
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResticConfig {
    version: u16,
    id: Sha256Digest,
    #[serde(rename = "chunker_polynomial")]
    _chunker_polynomial: String,
}

fn matches_config(output: &[u8], expected: &Sha256Digest) -> bool {
    serde_json::from_slice::<ResticConfig>(output)
        .is_ok_and(|config| matches!(config.version, 1 | 2) && config.id == *expected)
}

#[cfg(test)]
mod tests;
