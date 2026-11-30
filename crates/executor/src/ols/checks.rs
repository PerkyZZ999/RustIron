//! W881 (item 120): drift and server checks, the parent and its limits, the served set, pinned files, and listeners.

use super::*;

/// The OLS parent configuration. Left to OLS it is re-owned to `lsadm` on
/// every reload, so the lab parent is root-owned and immutable, and only its
/// exact reviewed bytes are accepted.
pub const PARENT: &str = "/usr/local/lsws/conf/httpd_config.conf";
pub(super) const INCLUDE_LINE: &str = crate::layout::OLS_INCLUDE_LINE;

/// What an OLS drift observation found; every field must hold to proceed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DriftReport {
    /// A content-addressed `current` whose bytes still hash to its id.
    pub content_addressed: bool,
    /// `current` equals the generation the journal last established
    /// (`None`: the journal has established none yet).
    pub explained: Option<bool>,
    /// The parent is byte-identical to the enrolled review, holds one
    /// `disableWebAdmin 1` and exactly one Rustiron include.
    pub parent_reviewed: bool,
    /// No socket listens on the WebAdmin port (IPv4 or IPv6).
    pub webadmin_closed: bool,
    /// Each adopted `vhconf.conf` is a root-owned, single-link, immutable file
    /// that group and other cannot write.
    pub adopted_vhosts_pinned: bool,
    /// Each site's PHP children cover every OLS worker's LSAPI pool (W212).
    pub php_capacity: bool,
    /// W427 (D-052): the installed OLS is a version on which the cache-on
    /// recipe's post-password bypass was proved. Not part of [`Self::clean`]:
    /// only an activation that serves a cached site requires it.
    pub page_cache_ols_tested: bool,
}

impl DriftReport {
    /// Whether nothing unexplained was observed.
    pub fn clean(&self) -> bool {
        self.content_addressed
            && self.explained != Some(false)
            && self.parent_reviewed
            && self.webadmin_closed
            && self.adopted_vhosts_pinned
            && self.php_capacity
    }
}

/// Observes drift without changing anything. `generation` is the result of
/// [`current_checks`] on `current`.
pub fn observe_drift(
    generation: (bool, Option<bool>),
    parent_sha256: &Sha256Digest,
    webadmin_port: u16,
    adopted: &[&str],
) -> DriftReport {
    let (content_addressed, explained) = generation;
    DriftReport {
        content_addressed,
        explained,
        parent_reviewed: parent_reviewed(parent_sha256),
        webadmin_closed: webadmin_closed(webadmin_port),
        adopted_vhosts_pinned: adopted_vhosts_pinned(adopted),
        php_capacity: php_capacity_live(),
        page_cache_ols_tested: page_cache_ols_tested(read_ols_version().as_deref()),
    }
}

/// The two drift checks on `current` itself, which the executor makes in its
/// own domain: content addressing and agreement with the journal.
pub fn generation_checks(
    current: &(Id, Sha256Digest),
    journal_expected: Option<&(Id, Sha256Digest)>,
) -> (bool, Option<bool>) {
    let (id, digest) = current;
    // Ids that are not content-addressed (the adopted bootstrap generation)
    // are accepted only as the generation the journal established.
    let content_addressed = if id.as_str().starts_with('r') {
        &generation_id(digest) == id
    } else {
        journal_expected == Some(current)
    };
    (
        content_addressed,
        journal_expected.map(|expected| expected == current),
    )
}

/// W362: the generation checks on `current` as observed. `None` is an
/// absent `current`, which is the bootstrap generation (W355). That
/// generation stands for "no `current`", and no stored directory holds it,
/// so a present `current` that names it is never content-addressed (an
/// empty planted directory hashes to it) and never explained.
pub fn current_checks(
    current: Option<&(Id, Sha256Digest)>,
    established: Option<&(Id, Sha256Digest)>,
) -> (bool, Option<bool>) {
    match current {
        None => generation_checks(&bootstrap_generation(), established),
        Some((id, digest)) if is_bootstrap_predecessor(id, digest) => {
            (false, established.map(|_| false))
        }
        Some(live) => generation_checks(live, established),
    }
}

/// W362: the generation checks that refuse a signed restore of
/// `predecessor` (`compensate`), or `None` when they pass. The restore
/// makes `predecessor` the live `current`, or removes `current` for the
/// bootstrap predecessor, so the checks judge that result against the
/// generation the history before the operation established.
pub fn restore_refusal(
    predecessor: &(Id, Sha256Digest),
    established: Option<&(Id, Sha256Digest)>,
) -> Option<(bool, Option<bool>)> {
    let restored =
        (!is_bootstrap_predecessor(&predecessor.0, &predecessor.1)).then_some(predecessor);
    refused(current_checks(restored, established))
}

/// The generation checks as a refusal: `None` when `current` is
/// content-addressed and not contrary to the established generation.
pub(super) fn refused(checks: (bool, Option<bool>)) -> Option<(bool, Option<bool>)> {
    (!checks.0 || checks.1 == Some(false)).then_some(checks)
}

/// W359: the generation checks that refuse an activation before intent, or
/// `None` when they pass. `established` is the journal as it stands before
/// any new intent. W360: `live` is the `current` that
/// [`activation_mode`] matched to the plan predecessor, never a second
/// read, so the predecessor the intent records is the one checked here.
/// A refusal after intent records the operation `untouched`, which no
/// longer establishes anything, but refusing before intent records nothing.
/// W362: `live` is a present `current`, judged by [`current_checks`];
/// `reconcile_ols` uses the same checks before it reloads.
pub fn generation_refusal(
    live: &(Id, Sha256Digest),
    established: Option<&(Id, Sha256Digest)>,
) -> Option<(bool, Option<bool>)> {
    refused(current_checks(Some(live), established))
}

/// The drift checks that read the OLS server root and `/proc/net`, made by
/// the admin helper in `rustiron_admin_t` (W200); the executor's domain
/// cannot read either.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerChecks {
    /// See [`DriftReport::parent_reviewed`].
    pub parent_reviewed: bool,
    /// See [`DriftReport::webadmin_closed`].
    pub webadmin_closed: bool,
    /// See [`DriftReport::adopted_vhosts_pinned`].
    pub adopted_vhosts_pinned: bool,
    /// See [`DriftReport::php_capacity`].
    pub php_capacity: bool,
    /// See [`DriftReport::page_cache_ols_tested`].
    pub page_cache_ols_tested: bool,
}

impl ServerChecks {
    /// Observes the live server root and listener table.
    /// `ports` is (webadmin, listener).
    pub fn observe(parent_sha256: &Sha256Digest, ports: (u16, u16), adopted: &[&str]) -> Self {
        let checks = Self::from_reads(
            read_parent().ok().as_deref(),
            parent_sha256,
            [
                std::fs::read_to_string("/proc/net/tcp").ok(),
                std::fs::read_to_string("/proc/net/tcp6").ok(),
            ],
            ports,
            adopted_vhosts_pinned(adopted),
            php_capacity_live(),
        );
        Self {
            page_cache_ols_tested: page_cache_ols_tested(read_ols_version().as_deref()),
            ..checks
        }
    }

    /// Pure decision from what was read; anything unreadable fails its check.
    /// `ports` is (webadmin, listener). The listener must be seen listening,
    /// so a private network namespace (an empty table) is not "closed".
    pub fn from_reads(
        parent: Option<&[u8]>,
        parent_sha256: &Sha256Digest,
        tables: [Option<String>; 2],
        (webadmin_port, listener_port): (u16, u16),
        adopted_vhosts_pinned: bool,
        php_capacity: bool,
    ) -> Self {
        Self {
            parent_reviewed: parent.is_some_and(|bytes| parent_is_reviewed(bytes, parent_sha256)),
            webadmin_closed: tables.iter().all(|table| {
                table
                    .as_deref()
                    .is_some_and(|text| !listening(text, webadmin_port))
            }) && tables
                .iter()
                .flatten()
                .any(|text| listening(text, listener_port)),
            adopted_vhosts_pinned,
            php_capacity,
            // Set by [`Self::observe`] from the live version file.
            page_cache_ols_tested: false,
        }
    }

    /// The full report, with the executor's own generation checks.
    pub fn report(self, generation: (bool, Option<bool>)) -> DriftReport {
        DriftReport {
            content_addressed: generation.0,
            explained: generation.1,
            parent_reviewed: self.parent_reviewed,
            webadmin_closed: self.webadmin_closed,
            adopted_vhosts_pinned: self.adopted_vhosts_pinned,
            php_capacity: self.php_capacity,
            page_cache_ols_tested: self.page_cache_ols_tested,
        }
    }

    /// One JSON line for the helper reply.
    pub fn encode(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    /// Exactly the four fields, or `None` (treated as drift by the caller).
    pub fn decode(payload: &str) -> Option<Self> {
        if payload.len() > 256 {
            return None;
        }
        serde_json::from_str(payload).ok()
    }
}

/// W427 (D-052): OLS versions on which the cache-on recipe's post-password
/// bypass (`E=modcache:0` in the vhost rewrite) was proved. OLS 1.9.3-1 read
/// `modcache` before the rewrite and served the cached public page to an
/// unlocked visitor (W426-F1). A new version joins only after the W426 case
/// passes on it.
pub const PAGE_CACHE_OLS_VERSIONS: &[&str] = &["1.9.4"];
/// The version file of the OLS package.
pub(super) const OLS_VERSION_FILE: &str = "/usr/local/lsws/VERSION";

/// Whether the text of the OLS version file names a tested version: exactly
/// one listed version, with at most one trailing newline.
pub fn page_cache_ols_tested(version: Option<&str>) -> bool {
    version
        .map(|text| text.strip_suffix('\n').unwrap_or(text))
        .is_some_and(|text| PAGE_CACHE_OLS_VERSIONS.contains(&text))
}

/// The OLS version file, read without following a link and bounded; `None`
/// when it is missing, unreadable, or too long.
pub(super) fn read_ols_version() -> Option<String> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::CLOEXEC).bits() as i32)
        .open(OLS_VERSION_FILE)
        .ok()?;
    let mut text = String::new();
    file.take(33).read_to_string(&mut text).ok()?;
    (text.len() <= 32).then_some(text)
}

/// Served-site entries for one generation, derived by the admin helper from
/// the generation's own vhost files and the journal (W200): each managed
/// `rs_<site>` must be a succeeded provision, and every ejected site is added
/// as ejected. A managed account the journal does not explain is refused.
pub fn served_from(
    managed: &[String],
    provisions: &[(
        rustiron_contracts::approval::SiteId,
        Hostname,
        Option<Hostname>,
    )],
    ejected: &[rustiron_contracts::approval::SiteId],
) -> Result<Vec<ServedSite>, ExecutorError> {
    let names = |site: &str| {
        provisions
            .iter()
            .find(|(id, _, _)| id.as_str() == site)
            .map(|(_, hostname, alias)| (hostname.clone(), alias.clone()))
            .ok_or(ExecutorError::PreconditionChanged)
    };
    let mut sites = Vec::new();
    for account in managed {
        let site = account
            .strip_prefix("rs_")
            .ok_or(ExecutorError::PreconditionChanged)?;
        let (hostname, alias_hostname) = names(site)?;
        sites.push(ServedSite {
            account: account.clone(),
            hostname,
            alias_hostname,
            ejected: false,
            static_ejected: false,
            lscache: false,
            tls_alias: None,
            tls: None,
            acme: false,
            proxy: None,
        });
    }
    for site in ejected {
        let account = site.account_name();
        if sites.iter().any(|served| served.account == account) {
            continue;
        }
        let (hostname, alias_hostname) = names(site.as_str())?;
        sites.push(ServedSite {
            account,
            hostname,
            alias_hostname,
            ejected: true,
            static_ejected: false,
            lscache: false,
            tls_alias: None,
            tls: None,
            acme: false,
            proxy: None,
        });
    }
    Ok(sites)
}

/// Whether one file meets the adopted-vhost pin: root-owned, one link,
/// immutable, and not writable by group or other.
pub fn file_is_pinned(uid: u32, mode: u32, nlink: u64, regular: bool, immutable: bool) -> bool {
    regular && nlink == 1 && uid == 0 && mode & 0o022 == 0 && immutable
}

/// Adopted vhost files under the lab server root. An empty list is pinned.
pub fn adopted_vhosts_pinned(names: &[&str]) -> bool {
    names.iter().all(|name| {
        let path = format!("/usr/local/lsws/conf/vhosts/{name}/vhconf.conf");
        pinned_path(&path)
    })
}

pub(super) fn pinned_path(path: &str) -> bool {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let Ok(file) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::CLOEXEC).bits() as i32)
        .open(path)
    else {
        return false;
    };
    let Ok(metadata) = file.metadata() else {
        return false;
    };
    let immutable =
        fs::ioctl_getflags(&file).is_ok_and(|flags| flags.contains(fs::IFlags::IMMUTABLE));
    file_is_pinned(
        metadata.uid(),
        metadata.mode(),
        metadata.nlink(),
        metadata.is_file(),
        immutable,
    )
}

/// The live parent is the enrolled, reviewed one (see [`parent_is_reviewed`]).
pub fn parent_reviewed(parent_sha256: &Sha256Digest) -> bool {
    read_parent().is_ok_and(|bytes| parent_is_reviewed(&bytes, parent_sha256))
}

/// Nothing listens on the WebAdmin port; an unreadable table is not closed.
pub fn webadmin_closed(port: u16) -> bool {
    ["/proc/net/tcp", "/proc/net/tcp6"]
        .iter()
        .all(|table| std::fs::read_to_string(table).is_ok_and(|text| !listening(&text, port)))
}

/// D-028 item 1 (W338, W346): server limits the reviewed parent must hold,
/// as (block, directive, value). OLS 1.9.3 offers them only at server scope
/// (W194), so the Rustiron include cannot set them. OLS counts the
/// per-client limits in each worker process (W343), so these are per-worker
/// values: about 60 and 120 connections per IP with 4 workers.
pub const PARENT_LIMITS: [(&str, &str, &str); 6] = [
    ("tuning", "connTimeout", "60"),
    ("tuning", "maxReqBodySize", "64M"),
    ("perClientConnLimit", "softLimit", "15"),
    ("perClientConnLimit", "hardLimit", "30"),
    ("perClientConnLimit", "gracePeriod", "10"),
    ("perClientConnLimit", "banPeriod", "60"),
];

/// Each [`PARENT_LIMITS`] directive appears exactly once in the whole
/// parent, inside its top-level block, with the required value.
pub(super) fn parent_limits_hold(lines: &[String]) -> bool {
    let mut seen: Vec<(String, String, String)> = Vec::new();
    let (mut block, mut depth) = (String::new(), 0_usize);
    for line in lines {
        if let Some(head) = line.strip_suffix('{') {
            if depth == 0 {
                head.trim().clone_into(&mut block);
            }
            depth += 1;
            continue;
        }
        if line == "}" {
            depth = depth.saturating_sub(1);
            continue;
        }
        let mut fields = line.split(' ');
        if let (Some(key), Some(value), None) = (fields.next(), fields.next(), fields.next())
            && PARENT_LIMITS.iter().any(|(_, wanted, _)| *wanted == key)
        {
            let scope = if depth == 1 {
                block.clone()
            } else {
                String::new()
            };
            seen.push((scope, key.to_owned(), value.to_owned()));
        } else if PARENT_LIMITS
            .iter()
            .any(|(_, wanted, _)| line.split(' ').next() == Some(*wanted))
        {
            return false;
        }
    }
    seen.len() == PARENT_LIMITS.len()
        && PARENT_LIMITS.iter().all(|(block, key, value)| {
            seen.iter()
                .filter(|(_, seen_key, _)| seen_key == key)
                .eq([&((*block).to_owned(), (*key).to_owned(), (*value).to_owned())])
        })
}

/// Pure parent check: exact digest, the two required lines, and the D-028
/// server limits.
pub fn parent_is_reviewed(bytes: &[u8], parent_sha256: &Sha256Digest) -> bool {
    let text = String::from_utf8_lossy(bytes);
    let lines: Vec<String> = text
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect();
    let count = |wanted: &str| lines.iter().filter(|line| line.as_str() == wanted).count();
    let includes = lines
        .iter()
        .filter(|line| line.starts_with("include "))
        .count();
    Sha256Digest::from_bytes(Sha256::digest(bytes).into()) == *parent_sha256
        && count("disableWebAdmin 1") == 1
        && count(INCLUDE_LINE) == 1
        && includes == 1
        && parent_limits_hold(&lines)
}

/// Whether a `/proc/net/tcp{,6}` table shows a LISTEN (0A) socket on `port`.
pub fn listening(table: &str, port: u16) -> bool {
    let wanted = format!("{port:04X}");
    table.lines().skip(1).any(|line| {
        let fields: Vec<_> = line.split_whitespace().collect();
        fields.get(3) == Some(&"0A")
            && fields
                .get(1)
                .and_then(|local| local.rsplit_once(':'))
                .is_some_and(|(_, local_port)| local_port == wanted)
    })
}

/// Reads the parent without following links; refuses a hard-linked,
/// non-root, group/other-writable or mutable file.
pub(super) fn read_parent() -> Result<Vec<u8>, ExecutorError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::CLOEXEC).bits() as i32)
        .open(PARENT)
        .map_err(|_| ExecutorError::Drift)?;
    let metadata = file.metadata().map_err(|_| ExecutorError::Drift)?;
    // OLS re-owns `conf/` to lsadm on reload; a root-owned immutable parent
    // keeps its ownership and bytes (observed, W021). Anything else is drift.
    let immutable =
        fs::ioctl_getflags(&file).is_ok_and(|flags| flags.contains(fs::IFlags::IMMUTABLE));
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
        || !immutable
        || metadata.len() > MAX_FILE as u64
    {
        return Err(ExecutorError::Drift);
    }
    let mut bytes = Vec::new();
    file.take(MAX_FILE as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ExecutorError::Drift)?;
    Ok(bytes)
}
