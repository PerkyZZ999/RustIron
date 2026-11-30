//! W882 (item 121): verifying an import, and copying and hashing its archive.

use super::*;

/// W451: the fixed import Verify asset, run by the site's own PHP.
pub(super) const VERIFY_SCRIPT: &str = include_str!("../import_assets/verify.php");

/// W451 (D-053): the import's Verify step, in place of the S04 Verify (an
/// imported site has no pinned core checksum list). The serving units are
/// enabled at boot, and the site's own PHP reports its account and domain,
/// its own database login with the imported tables, a site URL at the
/// plan's hostname, read-only code, and no readable other site.
pub(crate) fn verify_import(
    layout: &SiteLayout,
    hostname: &Hostname,
    is_static: bool,
) -> Result<(), ExecutorError> {
    provision::serving_survives_boot(layout)?;
    let (report, level) =
        provision::run_site_php(layout, "rustiron-import-verify", VERIFY_SCRIPT, &[])?;
    let matches = if is_static {
        static_verify_matches(&report, &layout.account, &level)
    } else {
        import_verify_matches(&report, &layout.account, &level, hostname)
    };
    if matches {
        Ok(())
    } else {
        Err(ExecutorError::StepFailed)
    }
}

/// D-074: the Verify report of a static site: its own identity and empty
/// database, no WordPress configuration or site URL, read-only code, and no
/// readable other site.
pub(super) fn static_verify_matches(
    report: &serde_json::Value,
    account: &str,
    level: &str,
) -> bool {
    report["user"] == account
        && report["context"] == format!("system_u:system_r:rustiron_php_t:{level}")
        && report["database"] == account
        && report["db_user"] == format!("{account}@localhost").as_str()
        && report["tables"] == 0
        && report
            .get("siteurl")
            .is_some_and(serde_json::Value::is_null)
        && report["wp_config"] == false
        && report["can_write_html"] == false
        && others_hidden(report)
}

pub(super) fn others_hidden(report: &serde_json::Value) -> bool {
    match &report["reads_other_sites"] {
        serde_json::Value::Object(sites) => sites.values().all(|seen| seen == false),
        serde_json::Value::Array(sites) => sites.is_empty(),
        _ => false,
    }
}

/// Whether the Verify report names exactly this site. PHP writes an empty
/// map as `[]`: the first site on a host sees no other site.
pub(crate) fn import_verify_matches(
    report: &serde_json::Value,
    account: &str,
    level: &str,
    hostname: &Hostname,
) -> bool {
    let host = hostname.as_str();
    let siteurl_ok = report["siteurl"].as_str().is_some_and(|url| {
        url.strip_prefix("https://")
            .or_else(|| url.strip_prefix("http://"))
            .is_some_and(|rest| rest == host || rest.strip_suffix('/') == Some(host))
    });
    report["user"] == account
        && report["context"] == format!("system_u:system_r:rustiron_php_t:{level}")
        && report["database"] == account
        && report["db_user"] == format!("{account}@localhost").as_str()
        && report["tables"].as_u64().is_some_and(|tables| tables > 0)
        && report["wp_config"] == true
        && report["can_write_html"] == false
        && siteurl_ok
        && others_hidden(report)
}

/// The site-owned copy of the archive in the site's `tmp`.
pub(crate) const COPY: &str = "import.tar.gz";

/// W478-F1: after this many bytes, the copy flushes and drops the cached
/// pages of both files. The admin helper runs under `MemoryMax=256M`, and the
/// page cache of a large archive is charged to it: a 740 MB copy was killed
/// by the OOM killer without this.
pub(super) const CACHE_STEP: u64 = 16 * 1024 * 1024;

/// Drops the cached pages of `fd` up to `end`; a failure only costs memory.
pub(super) fn drop_cache(fd: &OwnedFd, end: u64) {
    let _ = fs::fadvise(fd, 0, std::num::NonZeroU64::new(end), fs::Advice::DontNeed);
}

/// Copies the rewound `archive` into `tmp/COPY`, a new file of `uid` with
/// mode 0600, hashing while it copies. A digest other than `expected`, or
/// more than `max_bytes`, removes the copy and fails the step.
pub(crate) fn copy_archive(
    archive: &OwnedFd,
    tmp: &OwnedFd,
    uid: u32,
    expected: &Sha256Digest,
    max_bytes: u64,
) -> Result<(), ExecutorError> {
    fs::seek(archive, SeekFrom::Start(0)).map_err(|_| ExecutorError::StepFailed)?;
    let copy = fs::openat(
        tmp,
        COPY,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|_| ExecutorError::StepFailed)?;
    let written = (|| {
        fs::fchown(
            &copy,
            Some(rustix::fs::Uid::from_raw(uid)),
            Some(rustix::fs::Gid::from_raw(uid)),
        )
        .map_err(|_| ExecutorError::StepFailed)?;
        let mut hash = Sha256::new();
        let mut buffer = vec![0; 256 * 1024];
        let mut total: u64 = 0;
        loop {
            let read = match rustix::io::read(archive, &mut buffer) {
                Ok(0) => break,
                Ok(read) => read,
                Err(Errno::INTR) => continue,
                Err(_) => return Err(ExecutorError::StepFailed),
            };
            total += read as u64;
            if total > max_bytes {
                return Err(ExecutorError::StepFailed);
            }
            hash.update(&buffer[..read]);
            let mut rest = &buffer[..read];
            while !rest.is_empty() {
                match rustix::io::write(&copy, rest) {
                    Ok(0) => return Err(ExecutorError::StepFailed),
                    Ok(done) => rest = &rest[done..],
                    Err(Errno::INTR) => {}
                    Err(_) => return Err(ExecutorError::StepFailed),
                }
            }
            if total % CACHE_STEP < read as u64 {
                fs::fdatasync(&copy).map_err(|_| ExecutorError::StepFailed)?;
                drop_cache(&copy, total);
                drop_cache(archive, total);
            }
        }
        fs::fsync(&copy).map_err(|_| ExecutorError::StepFailed)?;
        if &Sha256Digest::from_bytes(hash.finalize().into()) != expected {
            return Err(ExecutorError::StepFailed);
        }
        Ok(())
    })();
    if written.is_err() {
        let _ = fs::unlinkat(tmp, COPY, AtFlags::empty());
    }
    written
}

/// Which signed fact an observation contradicts; fixed text, no data.
pub(crate) fn observation_mismatch(
    observation: &ExportObservation,
    facts: &ImportFacts,
    hostname: &Hostname,
) -> Option<&'static str> {
    if observation.status != ExportStatus::Complete {
        return Some("report not complete");
    }
    let Some(files) = &observation.files else {
        return Some("files unknown");
    };
    if files.manifest_sha256 != facts.manifest_sha256 {
        return Some("manifest");
    }
    if files.entries != facts.file_entries || files.bytes != facts.file_bytes {
        return Some("file count or bytes");
    }
    if files.unsafe_entries != 0 {
        return Some("unsafe entries");
    }
    match observation.databases.as_deref() {
        Some([dump]) if dump.bytes == facts.dump_bytes && !facts.is_static() => {}
        // D-074: a static import's export holds no dump.
        Some([]) if facts.is_static() => {}
        _ => return Some("database dump"),
    }
    if observation.hostname.as_ref() != Some(hostname) {
        return Some("hostname");
    }
    if let Some(alias) = &facts.alias_hostname
        && observation.aliases.as_deref() != Some(std::slice::from_ref(alias))
    {
        return Some("alias hostname");
    }
    None
}

pub(super) fn hash(fd: &OwnedFd) -> Result<[u8; 32], ExecutorError> {
    let mut hash = Sha256::new();
    let mut buffer = vec![0; 256 * 1024];
    let mut total: u64 = 0;
    loop {
        match rustix::io::read(fd, &mut buffer) {
            Ok(0) => {
                drop_cache(fd, total);
                return Ok(hash.finalize().into());
            }
            Ok(read) => {
                hash.update(&buffer[..read]);
                total += read as u64;
                // W478-F1: keep the archive's cached pages off the helper.
                if total % CACHE_STEP < read as u64 {
                    drop_cache(fd, total);
                }
            }
            Err(Errno::INTR) => {}
            Err(_) => return Err(ExecutorError::Unavailable),
        }
    }
}
