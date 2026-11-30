//! Lab OLS listener generations (S04 W017): render, observe, switch and probe.
//!
//! The include directory has the fixture registry's shape: `current` is a
//! symlink to `generations/<id>`. Every byte of a generation is rendered here
//! from enrolled policy and provision records; nothing comes from a request.

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    os::fd::OwnedFd,
    path::Path,
    time::Duration,
};

use rustiron_contracts::{
    Id,
    approval::{Hostname, Sha256Digest},
};
use rustix::fs::{self, AtFlags, OFlags};
use sha2::{Digest, Sha256};

use crate::{ExecutorError, files};

pub mod boot_guard;
mod bootstrap;
mod checks;
mod ejected;
mod php;
mod probe;
mod render;
pub(crate) mod stage;

// Items moved into the phase modules keep their old paths.
use checks::read_parent;
pub use checks::{
    DriftReport, PAGE_CACHE_OLS_VERSIONS, PARENT, PARENT_LIMITS, ServerChecks,
    adopted_vhosts_pinned, current_checks, file_is_pinned, generation_checks, generation_refusal,
    listening, observe_drift, page_cache_ols_tested, parent_is_reviewed, parent_reviewed,
    restore_refusal, served_from, webadmin_closed,
};
pub use php::{
    LSAPI_MAX_CONNS, MAINTENANCE_PAGE, PHP_DROPIN_ROOTS, PHP_UNIT, RETRY_AFTER_SECS,
    dropin_overrides_php, ols_workers, online_cpus, php_capacity, php_capacity_at,
    php_capacity_live, php_unit_overridden_in, preflight_report, unit_children,
};
pub use probe::{get, get_response, get_response_tls, probe_all};
#[cfg(test)]
use probe::{parse_response, redirects_to_https};
pub(crate) use probe::{probe_identity, probe_identity_or_https, probe_identity_tls};
pub use render::{
    CACHE_ROOT, EJECTED_PHP_SOCKET_DIR, LSPHP, PHP_CHILDREN, PHP_HEALTH_FILE, PHP_HEALTH_URI,
    PHP_MAX_REQUESTS, cache_storage, ejected_single_static_vhost, ejected_vhost, proxy_vhost,
    render, render_with_tls, vhost,
};
pub(crate) use render::{
    ejected_static_vhost, maps_alias_pair, single_static_maps_ok, single_static_vhost_ok,
};

pub use bootstrap::{
    ActivationMode, BootstrapFacts, BootstrapStage, OLS_UNIT, SHIPPED_KILL_MODE, activation_mode,
    bootstrap_generation, bootstrap_history_admits, bootstrap_restored, clear_current,
    established_generation, is_bootstrap_predecessor, kill_mode, kill_mode_shipped,
    listener_tables, observe_current, ports_closed, stop_and_wait, unit_state, unit_stopped,
};
pub(crate) use ejected::{archive_ejected, has_eject_marker, write_ejected};
#[cfg(test)]
pub(crate) use stage::stage_owned;
pub use stage::{QUARANTINE_MARK, STAGING_MARK, Staged, Staging, leftovers, prepare, publish};

/// The Rustiron-owned include directory. It is deliberately outside the OLS
/// server root: an OLS reload recursively re-owns `conf/` to `lsadm:nobody`
/// (observed, W017), which would make every generation an OLS-writable file.
pub const INCLUDE_DIR: &str = crate::layout::OLS_INCLUDE_DIR;
const SITES: &str = crate::layout::SITES_ROOT;
const SOCKETS: &str = crate::layout::SITE_SOCKETS_DIR;
const MAX_FILE: usize = 256 * 1024;
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// One enrolled, pre-existing (adopted) site and its identity probe.
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdoptedSite {
    /// vhost name and account (for example `site_a`).
    pub name: String,
    /// Mapped hostname.
    pub hostname: Hostname,
    /// UID the site's `g0-identity.php` must report.
    pub uid: u32,
}

/// One provisioned site the generation serves: account and hostname.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServedSite {
    /// `rs_<site_id>`, also vhost and PHP socket name.
    pub account: String,
    /// Hostname from the provision record.
    pub hostname: Hostname,
    /// D-075: an alias on the HTTP listener only.
    pub alias_hostname: Option<Hostname>,
    /// Ejected: its vhost lives in [`EJECTED_DIR`], outside the generation.
    pub ejected: bool,
    /// D-097: ejected as a standalone single-name static site (`enableScript 0`).
    pub static_ejected: bool,
    /// Enrolled for per-site cache storage (lab policy `ols.lscache`).
    pub lscache: bool,
    /// D-059: the SHA-256 of the site's installed certificate chain, whose
    /// files are in [`tls_folder`]; `None` serves the site over HTTP only.
    pub tls: Option<rustiron_contracts::approval::Sha256Digest>,
    /// The second name covered by this installed TLS chain.
    pub tls_alias: Option<Hostname>,
    /// D-059: the site has its HTTP-01 webroot, so its vhost may serve it.
    /// OLS refuses a context whose folder is missing (W461).
    pub acme: bool,
    /// W574 (D-095): a proxy site's journaled routes; its vhost forwards
    /// them to loopback ports and runs no PHP.
    pub proxy: Option<rustiron_journal::ProxyFacts>,
}

/// D-059: where an installed certificate's `fullchain.pem` and `key.pem`
/// are, derived from the account and the certificate digest.
pub fn tls_folder(
    account: &str,
    certificate: &rustiron_contracts::approval::Sha256Digest,
) -> String {
    format!(
        "{}/{account}/{}",
        crate::layout::OLS_TLS_DIR,
        certificate.as_str()
    )
}

/// W461: whether the site's webroot exists as a real folder. Until the
/// issuance record of slice 3, this observation decides the context.
pub fn acme_webroot_present(account: &str) -> bool {
    std::fs::symlink_metadata(acme_webroot(account)).is_ok_and(|meta| meta.is_dir())
        && std::fs::symlink_metadata(format!(
            "{}/.well-known/acme-challenge",
            acme_webroot(account)
        ))
        .is_ok_and(|meta| meta.is_dir())
}

/// D-059: the HTTP-01 webroot of a site, inside its root so that the
/// restrained vhost may serve it. `rustiron-acme` owns it; certbot writes
/// tokens to `<webroot>/.well-known/acme-challenge/`.
pub fn acme_webroot(account: &str) -> String {
    format!("{SITES}/{account}/acme")
}

/// D-059: the context that serves only the challenge tokens, with no
/// rewrite, so a site's `.htaccess` cannot answer for it.
fn acme_context(account: &str) -> String {
    format!(
        "context /.well-known/acme-challenge/ {{\n location {}/.well-known/acme-challenge/\n allowBrowse 1\n rewrite {{\n  enable 0\n }}\n}}\n",
        acme_webroot(account)
    )
}

/// D-060: the per-site link to the served certificate folder. Generations
/// name it, so a renewal swaps one link instead of a generation.
pub fn tls_live(account: &str) -> String {
    format!("{}/{account}/live", crate::layout::OLS_TLS_DIR)
}

/// D-059: the vhost SSL block of a site with a certificate. It sets no
/// ciphers or protocols, so the parent's D-039 defaults apply. D-060: it
/// names the site's `live` link; activation checks the link's target.
fn vhssl(account: &str) -> String {
    let folder = tls_live(account);
    format!(
        "vhssl {{\n keyFile {folder}/key.pem\n certFile {folder}/fullchain.pem\n certChain 1\n}}\n"
    )
}

/// Where ejected sites' vhost files live, outside the Rustiron include, so
/// removing Rustiron's include never removes an ejected site's configuration.
pub const EJECTED_DIR: &str = crate::layout::OLS_EJECTED_DIR;

/// Rendered generation: file name → bytes, in name order.
pub type Generation = crate::generation::Files;

/// Digest over names and bytes of the rendered files only.
pub fn digest(generation: &Generation) -> Sha256Digest {
    let mut hash = Sha256::new();
    for (name, bytes) in generation {
        hash.update(name.as_bytes());
        hash.update([0]);
        hash.update((bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
    }
    Sha256Digest::from_bytes(hash.finalize().into())
}

/// Content-addressed generation id: `r` + 16 hex of the digest.
pub fn generation_id(digest: &Sha256Digest) -> Id {
    Id::try_from(format!("r{}", &digest.as_str()[..16])).unwrap_or_else(|_| unreachable!())
}

/// Reads `current` and the generation it names (root-owned, single-link files).
pub fn observe(include: &OwnedFd) -> Result<(Id, Sha256Digest), ExecutorError> {
    let unavailable = ExecutorError::RegistryUnavailable;
    let target = fs::readlinkat(include, "current", Vec::new()).map_err(|_| unavailable)?;
    let name = target
        .to_str()
        .ok()
        .and_then(|text| text.strip_prefix("generations/"))
        .ok_or(unavailable)?;
    let id = Id::try_from(name.to_owned()).map_err(|_| unavailable)?;
    let digest = generation_digest(include, &id)?;
    Ok((id, digest))
}

/// Digest of one stored generation, ignoring the copies OLS writes itself.
pub fn generation_digest(include: &OwnedFd, id: &Id) -> Result<Sha256Digest, ExecutorError> {
    stored_generation(include, id).map(|generation| digest(&generation))
}

/// W372: the files of one stored generation, without the copies OLS writes
/// itself, for a byte-for-byte comparison with a render.
pub fn stored_generation(include: &OwnedFd, id: &Id) -> Result<Generation, ExecutorError> {
    let generations = files::open_child_directory(include, "generations", 0)?;
    let directory = files::open_child_directory(&generations, id.as_str(), 0)?;
    read_generation(&directory, 0)
}

/// The files of one generation folder owned by `owner`, without the copies
/// OLS writes itself. W384: also reads a temporary staging folder back.
pub(crate) fn read_generation(
    directory: &OwnedFd,
    owner: u32,
) -> Result<Generation, ExecutorError> {
    let unavailable = ExecutorError::RegistryUnavailable;
    let mut generation = Generation::new();
    let mut entries: Vec<String> = Vec::new();
    for entry in fs::Dir::read_from(directory).map_err(|_| unavailable)? {
        let entry = entry.map_err(|_| unavailable)?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name != "." && name != ".." {
            entries.push(name);
        }
    }
    for name in &entries {
        if is_ols_copy(name, &entries) {
            continue;
        }
        let bytes = files::read_child(directory, name, owner, files::Exposure::Readable, MAX_FILE)
            .map_err(|_| unavailable)?;
        generation.insert(name.clone(), bytes);
    }
    Ok(generation)
}

/// W372: the history with a generation adoption applied. An adoption is
/// recorded only while the OLS history is empty, so an empty history then
/// establishes the adopted generation; anything an operation established
/// after it, or an unresolved operation, stands.
pub fn with_adoption(
    history: rustiron_journal::ResourceHistory,
    adoption: Option<(Id, Sha256Digest)>,
) -> rustiron_journal::ResourceHistory {
    match (history, adoption) {
        (rustiron_journal::ResourceHistory::Empty, Some((id, digest))) => {
            rustiron_journal::ResourceHistory::Established(id, digest)
        }
        (history, _) => history,
    }
}

/// Accounts whose vhost the stored generation `id` manages (`<account>.vhost`).
/// A generation that does not exist is a changed precondition (W188), not
/// an access failure; anything else unusable stays refused as before.
pub fn managed_accounts(include: &OwnedFd, id: &Id) -> Result<Vec<String>, ExecutorError> {
    let generations = files::open_child_directory(include, "generations", 0)?;
    if let Err(rustix::io::Errno::NOENT) =
        fs::statat(&generations, id.as_str(), AtFlags::SYMLINK_NOFOLLOW)
    {
        return Err(ExecutorError::PreconditionChanged);
    }
    let directory = files::open_child_directory(&generations, id.as_str(), 0)?;
    let mut accounts = Vec::new();
    for entry in fs::Dir::read_from(&directory).map_err(|_| ExecutorError::RegistryUnavailable)? {
        let entry = entry.map_err(|_| ExecutorError::RegistryUnavailable)?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some(account) = name.strip_suffix(".vhost") {
            accounts.push(account.to_owned());
        }
    }
    accounts.sort();
    Ok(accounts)
}

/// SHA-256 of an ejected site's vhost copy, if readable and root-owned.
pub fn ejected_digest(account: &str) -> Option<Sha256Digest> {
    let base = files::open_traversable_directory(Path::new(EJECTED_DIR), 0).ok()?;
    let directory = files::open_child_directory(&base, account, 0).ok()?;
    files::read_child(
        &directory,
        "vhost.conf",
        0,
        files::Exposure::Readable,
        MAX_FILE,
    )
    .ok()
    .map(|bytes| Sha256Digest::from_bytes(Sha256::digest(&bytes).into()))
}

/// SHA-256 of `<account>.vhost` in the current generation.
///
/// `Ok(None)` means that name is absent. A present file that is a symlink,
/// an extra hard link, or otherwise unreadable is an error, not absence.
pub fn vhost_digest(
    include: &OwnedFd,
    account: &str,
) -> Result<Option<Sha256Digest>, ExecutorError> {
    let (id, _) = observe(include)?;
    let generations = files::open_child_directory(include, "generations", 0)?;
    let directory = files::open_child_directory(&generations, id.as_str(), 0)?;
    let name = format!("{account}.vhost");
    let mut present = false;
    for entry in fs::Dir::read_from(&directory).map_err(|_| ExecutorError::RegistryUnavailable)? {
        let entry = entry.map_err(|_| ExecutorError::RegistryUnavailable)?;
        if entry.file_name().to_string_lossy() == name {
            present = true;
            break;
        }
    }
    if !present {
        return Ok(None);
    }
    let bytes = files::read_child(&directory, &name, 0, files::Exposure::Readable, MAX_FILE)
        .map_err(|_| ExecutorError::RegistryUnavailable)?;
    Ok(Some(Sha256Digest::from_bytes(
        Sha256::digest(&bytes).into(),
    )))
}

/// OLS writes `<name>0` and `<name>.txt` copies of every config file it loads
/// (observed on the lab VM); they are not part of the rendered generation.
fn is_ols_copy(name: &str, entries: &[String]) -> bool {
    let original = name.strip_suffix(".txt").or_else(|| name.strip_suffix('0'));
    original.is_some_and(|original| entries.iter().any(|entry| entry == original))
}

/// W238: the post-switch config test runs as a waited transient unit, in the
/// same SELinux domain as lshttpd.service, not in the caller's domain. Its
/// exit status is the test's (`--wait`).
pub const CONFIG_TEST_ARGV: [&str; 7] = [
    "/usr/bin/systemd-run",
    "--wait",
    "--pipe",
    "--quiet",
    "--collect",
    "/usr/local/lsws/bin/openlitespeed",
    "-t",
];

/// Runs [`CONFIG_TEST_ARGV`].
pub fn config_test() -> Result<(), ExecutorError> {
    crate::provision::run(CONFIG_TEST_ARGV[0], &CONFIG_TEST_ARGV[1..])
}

/// Atomically repoints `current` (temporary symlink + `renameat` + fsync).
pub use crate::generation::switch;

/// Opens the include directory: root-owned, not group/other-writable.
pub fn open_include() -> Result<OwnedFd, ExecutorError> {
    files::open_traversable_directory(Path::new(INCLUDE_DIR), 0)
}

#[cfg(test)]
mod response_tests {
    use super::parse_response;

    /// W511-F3: only the exact redirect to the same marker over HTTPS.
    #[test]
    fn only_the_exact_https_redirect_of_the_marker_counts() {
        use super::redirects_to_https;
        let to = |location: &str| format!("HTTP/1.1 302 Found\r\nLocation: {location}");
        let name = "testwp.example.test";
        assert!(redirects_to_https(
            302,
            &to("https://testwp.example.test/rustiron-site.txt"),
            name
        ));
        assert!(redirects_to_https(
            301,
            "HTTP/1.1 301\r\nlocation:  https://testwp.example.test/rustiron-site.txt ",
            name
        ));
        assert!(!redirects_to_https(
            200,
            &to("https://testwp.example.test/rustiron-site.txt"),
            name
        ));
        assert!(!redirects_to_https(
            302,
            &to("https://other.example.test/rustiron-site.txt"),
            name
        ));
        assert!(!redirects_to_https(
            302,
            &to("http://testwp.example.test/rustiron-site.txt"),
            name
        ));
        assert!(!redirects_to_https(
            302,
            &to("https://testwp.example.test/"),
            name
        ));
        assert!(!redirects_to_https(302, "HTTP/1.1 302 Found", name));
    }

    /// W511-F1: the `s_client -quiet` answer is the server's bytes only.
    #[test]
    fn an_http_answer_parses_into_status_headers_and_body() {
        let text = "HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n\r\n<form id=\"loginform\">";
        let (status, headers, body) = parse_response(text).unwrap();
        assert_eq!(status, 200);
        assert_eq!(headers, "HTTP/1.0 200 OK\r\nContent-Type: text/html");
        assert!(body.contains("loginform"));
        assert!(parse_response("").is_err());
        assert!(parse_response("garbage").is_err());
    }

    #[test]
    fn single_static_generation_checks_require_exact_listener_and_vhost_scope() {
        use super::{ServedSite, render_with_tls, single_static_maps_ok, single_static_vhost_ok};
        use rustiron_contracts::approval::{Hostname, Sha256Digest};

        let host = Hostname::try_from("static.example.test".to_owned()).unwrap();
        let other = Hostname::try_from("other.example.test".to_owned()).unwrap();
        let alias = Hostname::try_from("alt.example.test".to_owned()).unwrap();
        let cert = Sha256Digest::from_bytes([0xaa; 32]);
        let make = |ejected: bool, static_ejected: bool, tls: Option<Sha256Digest>| ServedSite {
            account: "rs_static1".to_owned(),
            hostname: host.clone(),
            alias_hostname: None,
            ejected,
            static_ejected,
            lscache: false,
            tls,
            tls_alias: None,
            acme: false,
            proxy: None,
        };

        let plain_managed = render_with_tls(
            "G0",
            "127.0.0.1:8090",
            Some("127.0.0.1:8443"),
            &[],
            &[make(false, false, None)],
        );
        assert!(single_static_maps_ok(
            &plain_managed,
            "rs_static1",
            &host,
            false
        ));
        assert!(!single_static_maps_ok(
            &plain_managed,
            "rs_static1",
            &host,
            true
        ));
        assert!(!single_static_maps_ok(
            &plain_managed,
            "rs_static1",
            &other,
            false
        ));
        assert!(single_static_vhost_ok(
            &plain_managed,
            "rs_static1",
            false,
            false
        ));
        assert!(!single_static_vhost_ok(
            &plain_managed,
            "rs_static1",
            true,
            false
        ));
        assert!(!single_static_vhost_ok(
            &plain_managed,
            "rs_static1",
            false,
            true
        ));

        let plain_ejected = render_with_tls(
            "G0",
            "127.0.0.1:8090",
            Some("127.0.0.1:8443"),
            &[],
            &[make(true, true, None)],
        );
        assert!(single_static_maps_ok(
            &plain_ejected,
            "rs_static1",
            &host,
            false
        ));
        assert!(single_static_vhost_ok(
            &plain_ejected,
            "rs_static1",
            false,
            true
        ));
        // An ejected site without static_ejected keeps enableScript 1 and must fail.
        let non_static_ejected = render_with_tls(
            "G0",
            "127.0.0.1:8090",
            Some("127.0.0.1:8443"),
            &[],
            &[make(true, false, None)],
        );
        assert!(!single_static_vhost_ok(
            &non_static_ejected,
            "rs_static1",
            false,
            true
        ));

        let tls_managed = render_with_tls(
            "G0",
            "127.0.0.1:8090",
            Some("127.0.0.1:8443"),
            &[],
            &[make(false, false, Some(cert.clone()))],
        );
        assert!(single_static_maps_ok(
            &tls_managed,
            "rs_static1",
            &host,
            true
        ));
        assert!(!single_static_maps_ok(
            &tls_managed,
            "rs_static1",
            &host,
            false
        ));
        assert!(single_static_vhost_ok(
            &tls_managed,
            "rs_static1",
            true,
            false
        ));
        assert!(!single_static_vhost_ok(
            &tls_managed,
            "rs_static1",
            false,
            false
        ));

        let tls_ejected = render_with_tls(
            "G0",
            "127.0.0.1:8090",
            Some("127.0.0.1:8443"),
            &[],
            &[make(true, true, Some(cert))],
        );
        assert!(single_static_maps_ok(
            &tls_ejected,
            "rs_static1",
            &host,
            true
        ));
        assert!(single_static_vhost_ok(
            &tls_ejected,
            "rs_static1",
            true,
            true
        ));

        // Alias pair mapping is rejected for single-name static checks.
        let mut with_alias = make(false, false, None);
        with_alias.alias_hostname = Some(alias);
        let alias_gen = render_with_tls("G0", "127.0.0.1:8090", None, &[], &[with_alias]);
        assert!(!single_static_maps_ok(
            &alias_gen,
            "rs_static1",
            &host,
            false
        ));

        // Another site mapping the same hostname on HTTP is rejected.
        let mut duplicate = make(false, false, None);
        duplicate.account = "rs_other".to_owned();
        let dup_gen = render_with_tls(
            "G0",
            "127.0.0.1:8090",
            None,
            &[],
            &[make(false, false, None), duplicate],
        );
        assert!(!single_static_maps_ok(&dup_gen, "rs_static1", &host, false));
    }
}

#[cfg(test)]
#[path = "ols_race_tests.rs"]
mod race_tests;

#[cfg(test)]
#[path = "ols_stage_tests.rs"]
mod stage_tests;
