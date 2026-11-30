//! W881 (item 120): the maintenance page and the site PHP capacity: workers, children, drop-in overrides.

use super::*;

/// B09-503: seconds a client is told to wait during a capture freeze; the
/// unfreeze timer restores the pool by then at the latest.
pub const RETRY_AFTER_SECS: u64 = 10;

/// The static, root-owned page served for 503 (capture freeze or PHP down).
/// Lives in `<SITES_ROOT>/<account>/errors/`, outside the site web folder.
pub const MAINTENANCE_PAGE: &str = "<!doctype html>\n<html><head><meta charset=\"utf-8\"><title>Back in a moment</title></head>\n<body><h1>Back in a moment</h1><p>This site is briefly paused for a backup. Please retry in a few seconds.</p></body></html>\n";

/// Connections each OLS worker process may hold to one site's PHP (W212).
/// OLS keeps one pool per worker process, so a site needs at least
/// `workers × LSAPI_MAX_CONNS` PHP children or idle pooled connections pin
/// them and new requests wait in the socket backlog (W209).
pub const LSAPI_MAX_CONNS: u32 = 1;
/// The installed per-site PHP unit template (systemd starts PHP, not OLS).
pub const PHP_UNIT: &str = crate::layout::SITE_PHP_UNIT;

/// OLS worker processes: the parent's single `httpdWorkers N` (clamped to
/// 1..=16, as OLS does), else one per online CPU capped at 8. `None` when
/// unknown or ambiguous.
pub fn ols_workers(parent: &[u8], online_cpus: Option<u32>) -> Option<u32> {
    let text = std::str::from_utf8(parent).ok()?;
    let mut set = text
        .lines()
        .map(str::split_whitespace)
        .filter_map(|mut words| {
            (words.next() == Some("httpdWorkers")).then(|| words.collect::<Vec<_>>())
        });
    match (set.next(), set.next()) {
        (None, _) => online_cpus.filter(|&cpus| cpus > 0).map(|cpus| cpus.min(8)),
        (Some(value), None) => match value.as_slice() {
            [n] => n.parse::<u32>().ok().map(|n| n.clamp(1, 16)),
            _ => None,
        },
        _ => None,
    }
}

/// The single `PHP_LSAPI_CHILDREN=N` (N > 0) on an `Environment=` line.
pub fn unit_children(unit: &str) -> Option<u32> {
    let mut values = unit
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Environment="))
        .flat_map(str::split_whitespace)
        .filter_map(|word| word.strip_prefix("PHP_LSAPI_CHILDREN="));
    match (values.next(), values.next()) {
        (Some(value), None) => value.parse::<u32>().ok().filter(|&n| n > 0),
        _ => None,
    }
}

/// Whether every OLS worker's pool can hold a PHP child: children ≥
/// workers × [`LSAPI_MAX_CONNS`]. Unknown input or a per-site/runtime
/// override of the PHP environment fails closed.
pub fn php_capacity(
    parent: Option<&[u8]>,
    online_cpus: Option<u32>,
    unit: Option<&str>,
    overridden: bool,
) -> bool {
    let workers = parent.and_then(|bytes| ols_workers(bytes, online_cpus));
    let children = unit.and_then(unit_children);
    match (workers, children) {
        (Some(workers), Some(children)) => {
            !overridden && u64::from(children) >= u64::from(workers) * u64::from(LSAPI_MAX_CONNS)
        }
        _ => false,
    }
}

/// CPUs this process may run on (`sched_getaffinity`), standing in for the
/// online CPUs OLS counts. A syscall, not a sysfs read: the admin helper's
/// domain may not read `sysfs_t` files (W212 live finding). The helper unit
/// sets no CPU affinity, so this is every online CPU.
pub fn online_cpus() -> Option<u32> {
    rustix::thread::sched_getaffinity(None)
        .ok()
        .map(|set| set.count())
        .filter(|&count| count > 0)
}

/// Lab and product roots systemd reads PHP unit drop-ins from
/// (persistent, runtime and `set-property`).
pub const PHP_DROPIN_ROOTS: [&str; 3] = [
    "/etc/systemd/system",
    "/run/systemd/system",
    "/run/systemd/system.control",
];

/// Whether any `rustiron-site-php@*.service.d` drop-in under `roots` can
/// change the PHP worker count ([`dropin_overrides_php`]). An unreadable
/// drop-in file or directory fails closed (counts as an override).
pub fn php_unit_overridden_in(roots: &[&Path]) -> bool {
    roots.iter().any(|root| {
        let Ok(dirs) = std::fs::read_dir(root) else {
            return false;
        };
        dirs.flatten().any(|dir| {
            let name = dir.file_name().to_string_lossy().into_owned();
            name.starts_with("rustiron-site-php@")
                && name.ends_with(".service.d")
                && std::fs::read_dir(dir.path()).map_or(true, |files| {
                    files.flatten().any(|file| {
                        std::fs::read_to_string(file.path())
                            .map_or(true, |text| dropin_overrides_php(&text))
                    })
                })
        })
    })
}

/// [`php_capacity`] from files: the parent config, the unit template and the
/// drop-in roots. Used by the helper's `ols_preflight` with the live paths.
pub fn php_capacity_at(parent: &Path, unit: &Path, roots: &[&Path], cpus: Option<u32>) -> bool {
    let parent = std::fs::read(parent).ok();
    let unit = std::fs::read_to_string(unit).ok();
    php_capacity(
        parent.as_deref(),
        cpus,
        unit.as_deref(),
        php_unit_overridden_in(roots),
    )
}

/// The executor's reading of the helper's `ols_preflight` reply: only a
/// `Done` payload that decodes to exactly [`ServerChecks`] yields a report;
/// anything else (no helper, refusal, empty or forged payload) is `None`,
/// which the caller treats as drift.
pub fn preflight_report(
    reply: Result<crate::admin_helper::Reply, ExecutorError>,
    generation: (bool, Option<bool>),
) -> Option<DriftReport> {
    match reply {
        Ok(crate::admin_helper::Reply::Done(Some(payload))) => {
            ServerChecks::decode(&payload).map(|checks| checks.report(generation))
        }
        _ => None,
    }
}

/// Whether a PHP unit drop-in can change the PHP worker count.
/// Any `PHP_LSAPI` mention, an environment file, unset/pass-through
/// environment, or a replaced `ExecStart` counts; an `Environment=` line that
/// sets only other variables (the provision's site level) does not.
pub fn dropin_overrides_php(text: &str) -> bool {
    text.contains("PHP_LSAPI")
        || text.lines().map(str::trim).any(|line| {
            [
                "EnvironmentFile",
                "UnsetEnvironment",
                "PassEnvironment",
                "ExecStart",
            ]
            .iter()
            .any(|key| line.starts_with(key))
        })
}

/// The live capacity check, read by the admin helper.
pub fn php_capacity_live() -> bool {
    let unit = std::fs::read_to_string(PHP_UNIT).ok();
    let roots = PHP_DROPIN_ROOTS.map(Path::new);
    php_capacity(
        read_parent().ok().as_deref(),
        online_cpus(),
        unit.as_deref(),
        php_unit_overridden_in(&roots),
    )
}
