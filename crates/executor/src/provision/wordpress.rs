//! W882 (item 121): the WordPress parts of a site provision: pinned inputs, the site marker, wp-config, verification, install, ownership facts, site PHP runs, and credentials.

use super::*;

pub(crate) const WP_CONFIG_TEMPLATE: &str = include_str!("../provision_assets/wp-config.php.in");
pub(super) const VERIFY_SCRIPT: &str = include_str!("../provision_assets/verify.php");
pub(super) const INSTALL_SCRIPT: &str = include_str!("../provision_assets/install.php");
pub(crate) const SALT_NAMES: [&str; 8] = [
    "AUTH_KEY",
    "SECURE_AUTH_KEY",
    "LOGGED_IN_KEY",
    "NONCE_KEY",
    "AUTH_SALT",
    "SECURE_AUTH_SALT",
    "LOGGED_IN_SALT",
    "NONCE_SALT",
];

/// Reads one root-owned artifact from the recipe store and requires its
/// pinned SHA-256.
pub fn read_pinned(
    recipes: &Path,
    file: &str,
    expected_sha256: &rustiron_contracts::approval::Sha256Digest,
) -> Result<Vec<u8>, ExecutorError> {
    use sha2::{Digest, Sha256};
    let store = files::open_traversable_directory(recipes, 0)?;
    require_present(&store, file)?;
    let bytes = files::read_child(&store, file, 0, files::Exposure::Readable, MAX_RECIPE_BYTES)?;
    if &rustiron_contracts::approval::Sha256Digest::from_bytes(Sha256::digest(&bytes).into())
        != expected_sha256
    {
        return Err(failed("pinned artifact digest mismatch"));
    }
    Ok(bytes)
}

/// An absent artifact gets its own code; any other problem with it (owner,
/// mode, link) stays the trusted-file refusal from `read_child`.
pub(super) fn require_present(store: &OwnedFd, file: &str) -> Result<(), ExecutorError> {
    match fs::statat(store, file, AtFlags::SYMLINK_NOFOLLOW) {
        Err(rustix::io::Errno::NOENT) => {
            eprintln!(
                "{{\"scope\":\"site_provision\",\"step_failure\":\"pinned artifact absent\"}}"
            );
            Err(ExecutorError::ArtifactUnavailable)
        }
        _ => Ok(()),
    }
}

/// Part of the Recipe step: `rustiron-site.txt` naming the account, the
/// static identity marker the OLS activation probes (0644, site-owned).
pub fn write_site_marker(layout: &SiteLayout) -> Result<String, ExecutorError> {
    let passwd = read_etc("passwd")?;
    let uid = account_uid(&passwd, &layout.account).ok_or(ExecutorError::StepFailed)?;
    let html = layout.root.join("html");
    let directory = files::open_traversable_directory(&html, uid)?;
    write_new(
        &directory,
        "rustiron-site.txt",
        format!("{}\n", layout.account).as_bytes(),
    )?;
    let fd = fs::openat(
        &directory,
        "rustiron-site.txt",
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| ExecutorError::StepFailed)?;
    fs::fchown(
        &fd,
        Some(rustix::fs::Uid::from_raw(uid)),
        Some(rustix::fs::Gid::from_raw(uid)),
    )
    .map_err(|_| ExecutorError::StepFailed)?;
    let marker = html.join("rustiron-site.txt");
    run("/usr/sbin/restorecon", &["-F", "--", path_str(&marker)?])?;
    Ok(format!("marker {}", path_str(&marker)?))
}

/// Part of the Recipe step: the fixed `wp-config.php`, site-owned 0600,
/// created exclusively, with fresh random salts and no copied credentials.
pub fn write_wp_config(layout: &SiteLayout) -> Result<String, ExecutorError> {
    let passwd = read_etc("passwd")?;
    let uid = account_uid(&passwd, &layout.account).ok_or(ExecutorError::StepFailed)?;
    let html = layout.root.join("html");
    let directory = files::open_traversable_directory(&html, uid)?;
    let mut salts = String::new();
    for name in SALT_NAMES {
        let mut random = [0_u8; 32];
        rustix::rand::getrandom(&mut random, rustix::rand::GetRandomFlags::empty())
            .map_err(|_| ExecutorError::Unavailable)?;
        let value: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        salts.push_str(&format!("define('{name}', '{value}');\n"));
    }
    let text = WP_CONFIG_TEMPLATE.replace("@SALTS@\n", &salts);
    let fd = fs::openat(
        &directory,
        "wp-config.php",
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
    let config = html.join("wp-config.php");
    run("/usr/sbin/restorecon", &["-F", "--", path_str(&config)?])?;
    Ok(format!(
        "wp-config {} (0600 {})",
        path_str(&config)?,
        layout.account
    ))
}

/// Step 8 (Verify): run the fixed probe with the site's own PHP binary, user
/// and SELinux level in a sandbox, and require the expected identity, its own
/// database login, readable config, read-only code and no other site reachable.
///
/// `core_checksums` is the pinned upstream per-file MD5 list (JSON
/// `{"checksums":{path: md5}}`); the site's own PHP checks every listed file.
/// `installed` is what the recipe promises (W399, D-047): the install recipe
/// needs an installed WordPress, the unpack-only lab recipe needs none.
pub fn verify_site(
    layout: &SiteLayout,
    core_checksums: &[u8],
    installed: bool,
) -> Result<String, ExecutorError> {
    let account = &layout.account;
    serving_survives_boot(layout)?;
    let listed = serde_json::from_slice::<serde_json::Value>(core_checksums)
        .ok()
        .and_then(|value| value["checksums"].as_object().map(serde_json::Map::len))
        .filter(|count| *count > 0)
        .ok_or_else(|| failed("core checksum list unreadable"))?;
    let (value, level) = run_site_php(
        layout,
        "rustiron-verify",
        VERIFY_SCRIPT,
        &[("rustiron-verify.checksums", core_checksums)],
    )?;
    if value["core"]["checked"] != listed
        || value["core"]["mismatched"] != 0
        || value["core"]["missing"] != 0
    {
        return Err(failed("core files do not match the pinned checksums"));
    }
    if !verify_report_matches(&value, account, &level, installed) {
        return Err(failed("verify report does not match the site"));
    }
    Ok(format!(
        "verified {account} context={level} db={account} core_files={listed} installed={installed}"
    ))
}

/// The Verify report names the site's own account, domain level, database
/// login and config, read-only code, and no readable other site. PHP's
/// `json_encode` writes an empty map as `[]`: the first site on a host sees
/// no other site (W361). Any other array refuses. W399: the report's
/// `installed` must equal what the recipe promises.
pub(super) fn verify_report_matches(
    value: &serde_json::Value,
    account: &str,
    level: &str,
    installed: bool,
) -> bool {
    let expected_user = format!("{account}@localhost");
    let others_hidden = match &value["reads_other_sites"] {
        serde_json::Value::Object(sites) => sites.values().all(|seen| seen == false),
        serde_json::Value::Array(sites) => sites.is_empty(),
        _ => false,
    };
    value["user"] == account
        && value["context"] == format!("system_u:system_r:rustiron_php_t:{level}")
        && value["database"] == account
        && value["db_user"] == expected_user.as_str()
        && value["wp_config"] == true
        && value["version"] == true
        && value["can_write_html"] == false
        && value["installed"] == installed
        && others_hidden
}

/// Serving must not depend on anyone starting units by hand: the database,
/// OLS and the site's PHP socket and sandbox re-check are enabled at boot
/// (W024 found MariaDB disabled, so every site failed after a reboot).
pub(crate) fn serving_survives_boot(layout: &SiteLayout) -> Result<(), ExecutorError> {
    let account = &layout.account;
    for unit in [
        "mariadb.service".to_owned(),
        "lshttpd.service".to_owned(),
        format!("rustiron-site-php@{account}.socket"),
        format!("rustiron-site-sandbox-check@{account}.timer"),
    ] {
        let state = output("/usr/bin/systemctl", &["is-enabled", "--", &unit])
            .map_err(|_| failed("serving unit not enabled at boot"))?;
        if state.trim() != "enabled" {
            return Err(failed("serving unit not enabled at boot"));
        }
    }
    Ok(())
}

/// Fixed WordPress administrator login created by the install recipe.
pub const WORDPRESS_ADMIN: &str = "rustiron_admin";

/// Part of the Recipe step for `wordpress713_install_v1`: generate the admin
/// password, hand it over root-only (`private/rustiron-admin.txt`, 0600
/// root), then run the fixed install script as the site in its sandbox. The
/// password reaches the site only through a site-owned 0600 file in its own
/// tmp that the script removes; it is never in argv, environment, journal,
/// logs or the reply.
pub fn install_wordpress(layout: &SiteLayout, host: &Hostname) -> Result<String, ExecutorError> {
    let passwd = read_etc("passwd")?;
    let uid = account_uid(&passwd, &layout.account).ok_or(ExecutorError::StepFailed)?;
    let secret = random_secret()?;
    let private = files::open_traversable_directory(&layout.root.join("private"), uid)?;
    let handover = handover_text(host, &secret);
    write_owned(&private, HANDOVER, handover.as_bytes(), 0, 0o600)?;
    let input = serde_json::json!({ "host": host.as_str(), "title": layout.account });
    let (value, _) = run_site_php(
        layout,
        "rustiron-install",
        INSTALL_SCRIPT,
        &[
            ("rustiron-install.secret", secret.as_bytes()),
            ("rustiron-install.input", input.to_string().as_bytes()),
        ],
    )?;
    let siteurl = format!("http://{}", host.as_str());
    if value["user"] != layout.account.as_str()
        || value["already_installed"] != false
        || value["installed"] != true
        || value["admin_is_administrator"] != true
        || value["password_ok"] != true
        || value["secret_removed"] != true
        || value["siteurl"] != siteurl.as_str()
    {
        return Err(failed("install report does not match the site"));
    }
    Ok(format!("installed {siteurl} admin={WORDPRESS_ADMIN}"))
}

pub(super) const HANDOVER: &str = "rustiron-admin.txt";

/// Read-only ownership facts for a site, observed live (W025 export). Paths
/// and names are derived from the site id; secrets are reported only as
/// present/absent, never read.
pub fn ownership_facts(layout: &SiteLayout) -> serde_json::Value {
    let account = layout.account.as_str();
    let root = layout.root.to_string_lossy().into_owned();
    let passwd = read_etc("passwd").unwrap_or_default();
    let group = read_etc("group").unwrap_or_default();
    let uid = account_uid(&passwd, account);
    let gid = group_id(&group, account);
    let level = output("/usr/bin/stat", &["-c", "%C", "--", &root])
        .ok()
        .and_then(|context| {
            context
                .trim()
                .strip_prefix("system_u:object_r:httpd_sys_content_t:")
                .map(str::to_owned)
        });
    let present = |path: String| exists(Path::new(&path));
    let enabled = |unit: String| {
        let state = output("/usr/bin/systemctl", &["is-enabled", "--", &unit])
            .map_or_else(|_| "not-enabled".to_owned(), |text| text.trim().to_owned());
        serde_json::json!({ "unit": unit, "enabled": state })
    };
    let database = mariadb_query(&format!(
        "SELECT COUNT(*) FROM information_schema.schemata WHERE schema_name='{account}';\n\
                 SELECT COUNT(*) FROM mysql.user WHERE User='{account}' AND Host='localhost';\n"
    ))
    .ok()
    .map(|text| {
        text.split_whitespace()
            .map(|word| word == "1")
            .collect::<Vec<_>>()
    });
    serde_json::json!({
        "account": account,
        "uid": uid,
        "gid": gid,
        "selinux_level": level,
        "paths": {
            "root": root,
            "html": format!("{root}/html"),
            "private": format!("{root}/private"),
            "tmp": format!("{root}/tmp"),
            "logs": format!("{root}/logs"),
        },
        "fcontext_rules": [format!("{root}(/.*)?"), format!("{root}/(tmp|logs)(/.*)?")],
        "database": {
            "name": account,
            "user": format!("{account}@localhost"),
            "exists": database.as_ref().and_then(|seen| seen.first().copied()),
            "user_exists": database.as_ref().and_then(|seen| seen.get(1).copied()),
            "credentials_file_present": present(format!("{root}/private/db.cnf")),
        },
        "admin_handover_present": present(format!("{root}/private/{HANDOVER}")),
        "units": [
            enabled(format!("rustiron-site-php@{account}.socket")),
            enabled(format!("rustiron-site-sandbox-check@{account}.timer")),
            enabled("mariadb.service".to_owned()),
            enabled("lshttpd.service".to_owned()),
        ],
        "php_dropin": format!("{}{account}.service.d", crate::layout::SITE_PHP_UNIT_PREFIX),
        "php_dropin_present": present(format!("{}{account}.service.d", crate::layout::SITE_PHP_UNIT_PREFIX)),
    })
}

/// Runs one fixed script with the site's own PHP, user and SELinux level in a
/// transient sandbox (no network, read-only code, its own tmp writable). The
/// script and its inputs are placed in the site's tmp, because the confined
/// domain may not read pipes or /dev/stdin created by root; inputs are
/// site-owned 0600. Every placed file and the report are removed afterwards.
pub(crate) fn run_site_php(
    layout: &SiteLayout,
    name: &str,
    script: &str,
    inputs: &[(&str, &[u8])],
) -> Result<(serde_json::Value, String), ExecutorError> {
    let root = path_str(&layout.root)?;
    let context = output("/usr/bin/stat", &["-c", "%C", "--", root])?;
    let level = context
        .trim()
        .strip_prefix("system_u:object_r:httpd_sys_content_t:")
        .ok_or(ExecutorError::StepFailed)?
        .to_owned();
    let account = &layout.account;
    let selinux = format!("SELinuxContext=system_u:system_r:rustiron_php_t:{level}");
    let user = format!("User={account}");
    let group = format!("Group={account}");
    let tmp_write = format!("ReadWritePaths={root}/tmp");
    let mut args = vec!["--wait", "--quiet", "--collect"];
    for property in [
        user.as_str(),
        group.as_str(),
        selinux.as_str(),
        tmp_write.as_str(),
        "NoNewPrivileges=yes",
        "CapabilityBoundingSet=",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "PrivateTmp=yes",
        "PrivateDevices=yes",
        "PrivateNetwork=yes",
        "ProtectProc=invisible",
        "RuntimeMaxSec=60",
        "MemoryMax=256M",
        "MemorySwapMax=0",
        "TasksMax=8",
    ] {
        args.extend(["--property", property]);
    }
    let passwd = read_etc("passwd")?;
    let uid = account_uid(&passwd, account).ok_or(ExecutorError::StepFailed)?;
    let tmp = layout.root.join("tmp");
    let tmp_dir = files::open_traversable_directory(&tmp, uid)?;
    let script_name = format!("{name}.php");
    let report_name = format!("{name}.json");
    let script_path = path_str(&tmp.join(&script_name))?.to_owned();
    let mut placed = vec![script_name.clone()];
    let result = (|| {
        write_new(&tmp_dir, &script_name, script.as_bytes())?;
        for (input, bytes) in inputs {
            placed.push((*input).to_owned());
            write_owned(&tmp_dir, input, bytes, uid, 0o600)?;
        }
        for file in &placed {
            let path = tmp.join(file);
            run("/usr/sbin/restorecon", &["-F", "--", path_str(&path)?])?;
        }
        args.extend([
            "--",
            "/usr/local/lsws/lsphp84/bin/lsphp",
            "-q",
            &script_path,
        ]);
        run("/usr/bin/systemd-run", &args)?;
        let bytes = files::read_child(
            &tmp_dir,
            &report_name,
            uid,
            files::Exposure::Readable,
            64 * 1024,
        )
        .map_err(|_| failed("site php report missing"))?;
        String::from_utf8(bytes).map_err(|_| failed("site php report not text"))
    })();
    let mut removed = true;
    for file in &placed {
        match fs::unlinkat(&tmp_dir, file.as_str(), AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => {}
            Err(_) => removed = false,
        }
    }
    let _ = fs::unlinkat(&tmp_dir, report_name.as_str(), AtFlags::empty());
    let report = result?;
    if !removed {
        return Err(failed("site php inputs not removed"));
    }
    let value = serde_json::from_str(report.trim()).map_err(|_| ExecutorError::StepFailed)?;
    Ok((value, level))
}

/// The `private/db.cnf` text: the only place the database password is written.
pub(crate) fn credentials_text(name: &str, password: &str) -> String {
    format!("[client]\nuser={name}\npassword={password}\ndatabase={name}\nsocket={DB_SOCKET}\n")
}

/// The root-only admin handover text: the only place the admin password is written.
pub(crate) fn handover_text(host: &Hostname, secret: &str) -> String {
    format!(
        "user {WORDPRESS_ADMIN}\npassword {secret}\nlogin http://{}/wp-login.php\n",
        host.as_str()
    )
}

/// 24 random bytes as 48 lowercase hex digits; [`crate::redaction`] keys on this shape.
pub(crate) fn random_secret() -> Result<String, ExecutorError> {
    let mut random = [0_u8; 24];
    rustix::rand::getrandom(&mut random, rustix::rand::GetRandomFlags::empty())
        .map_err(|_| ExecutorError::Unavailable)?;
    Ok(random.iter().map(|byte| format!("{byte:02x}")).collect())
}
