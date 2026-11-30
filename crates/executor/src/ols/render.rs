//! W881 (item 120): rendering the OLS include: the listener map, the site vhosts, proxy and ejected vhosts, the page cache, and the static alias checks.

use super::*;

/// Renders the complete listener include for adopted plus provisioned sites.
pub fn render(
    listener: &str,
    address: &str,
    adopted: &[AdoptedSite],
    sites: &[ServedSite],
) -> Generation {
    render_with_tls(listener, address, None, adopted, sites)
}

/// D-059: [`render()`] with an enrolled TLS listener address. When it is set
/// and a managed site has a certificate, a second listener `<listener>TLS`
/// (`secure 1`) maps exactly those sites; SNI picks each vhost's `vhssl`.
/// The listener's own key and certificate are those of the first such site
/// in account order, for clients without SNI, through its `live` link. It sets no `ciphers` and no
/// `enableQuic`, so the D-039 parent defaults apply. With an enrolled TLS
/// address every managed vhost with a webroot also serves it. Without an
/// enrolled TLS address the output is byte-identical to [`render()`].
pub fn render_with_tls(
    listener: &str,
    address: &str,
    tls_address: Option<&str>,
    adopted: &[AdoptedSite],
    sites: &[ServedSite],
) -> Generation {
    let mut vhosts = String::new();
    let mut maps = Vec::new();
    for site in adopted {
        vhosts.push_str(&format!(
            "virtualHost {name} {{\n vhRoot {SITES}/{name}/\n configFile $SERVER_ROOT/conf/vhosts/{name}/vhconf.conf\n allowSymbolLink 0\n enableScript 1\n restrained 1\n setUIDMode 0\n}}\n",
            name = site.name
        ));
        maps.push((site.name.clone(), site.hostname.as_str().to_owned()));
    }
    let mut files = Generation::new();
    for site in sites {
        let account = &site.account;
        let config = if site.ejected {
            format!("{EJECTED_DIR}/{account}/vhost.conf")
        } else {
            format!("{INCLUDE_DIR}/current/{account}.vhost")
        };
        // W574: a proxy site runs no script.
        // D-077 / D-097: an ejected static site runs no script.
        let scripts = u8::from(
            !(site.ejected && (site.alias_hostname.is_some() || site.static_ejected))
                && site.proxy.is_none(),
        );
        vhosts.push_str(&format!(
            "virtualHost {account} {{\n vhRoot {SITES}/{account}/\n configFile {config}\n allowSymbolLink 0\n enableScript {scripts}\n restrained 1\n setUIDMode 0\n}}\n"
        ));
        let http_names = match &site.alias_hostname {
            Some(alias) => format!("{},{}", site.hostname.as_str(), alias.as_str()),
            None => site.hostname.as_str().to_owned(),
        };
        maps.push((account.clone(), http_names));
        if !site.ejected {
            let mut text = match &site.proxy {
                Some(routes) => proxy_vhost(account, site.hostname.as_str(), routes),
                None => vhost(account, site.hostname.as_str(), site.lscache),
            };
            if tls_address.is_some() && site.acme {
                text.push_str(&acme_context(account));
            }
            if site.tls.is_some() {
                text.push_str(&vhssl(account));
            }
            files.insert(format!("{account}.vhost"), text.into_bytes());
        }
    }
    vhosts.push_str(&format!(
        "listener {listener} {{\n address {address}\n secure 0\n"
    ));
    for (name, hostname) in maps {
        vhosts.push_str(&format!(" map {name} {hostname}\n"));
    }
    vhosts.push_str("}\n");
    // D-064: an ejected site keeps HTTPS; its vhssl is in its own vhost.
    let secure: Vec<_> = sites
        .iter()
        .filter_map(|site| site.tls.as_ref().map(|certificate| (site, certificate)))
        .collect();
    if let (Some(tls_address), Some((first, _))) = (tls_address, secure.first()) {
        let folder = tls_live(&first.account);
        vhosts.push_str(&format!(
            "listener {listener}TLS {{\n address {tls_address}\n secure 1\n keyFile {folder}/key.pem\n certFile {folder}/fullchain.pem\n certChain 1\n"
        ));
        for (site, _) in &secure {
            let names = match &site.tls_alias {
                Some(alias) => format!("{},{}", site.hostname.as_str(), alias.as_str()),
                None => site.hostname.as_str().to_owned(),
            };
            vhosts.push_str(&format!(" map {} {}\n", site.account, names));
        }
        vhosts.push_str("}\n");
    }
    files.insert("vhosts.conf".to_owned(), vhosts.into_bytes());
    files
}

/// Checks the exact mapping in a generation rendered by this module.
pub(crate) fn maps_alias_pair(
    generation: &Generation,
    account: &str,
    primary: &Hostname,
    alias: &Hostname,
    secure: bool,
) -> bool {
    let Some(config) = generation
        .get("vhosts.conf")
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
    else {
        return false;
    };
    let listener_mode = if secure { "secure 1" } else { "secure 0" };
    let mapping = format!("map {account} {},{}", primary.as_str(), alias.as_str());
    for block in config.split("\n}\n") {
        let mut lines = block.lines().map(str::trim);
        if lines
            .next()
            .is_some_and(|line| line.starts_with("listener "))
            && lines.any(|line| line == listener_mode)
            && lines.any(|line| line == mapping)
        {
            return true;
        }
    }
    false
}

/// D-097: checks that `vhosts.conf` maps `account` to `hostname` alone on
/// HTTP (`secure 0`), maps `account` to `hostname` alone on TLS (`secure 1`)
/// when `tls` is true or omits it on TLS when `tls` is false, and maps no
/// other account to `hostname` on either checked listener scope.
pub(crate) fn single_static_maps_ok(
    generation: &Generation,
    account: &str,
    hostname: &Hostname,
    tls: bool,
) -> bool {
    let Some(config) = generation
        .get("vhosts.conf")
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
    else {
        return false;
    };
    let mut http_maps = Vec::new();
    let mut tls_maps = Vec::new();
    let mut depth = 0_usize;
    let mut in_listener = false;
    let mut secure: Option<bool> = None;
    let mut current_maps: Vec<(String, String)> = Vec::new();
    for raw in config.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if depth == 0 && line.ends_with('{') {
            in_listener = line.starts_with("listener ");
            secure = None;
            current_maps.clear();
            depth = 1;
            continue;
        }
        if line.ends_with('{') {
            depth += 1;
            continue;
        }
        if line == "}" {
            if depth == 0 {
                return false;
            }
            depth -= 1;
            if depth == 0 && in_listener {
                let Some(is_secure) = secure else {
                    return false;
                };
                for (mapped_account, names) in current_maps.drain(..) {
                    if mapped_account == account {
                        if is_secure {
                            tls_maps.push(names);
                        } else {
                            http_maps.push(names);
                        }
                    } else if names.split(',').any(|name| name == hostname.as_str()) {
                        return false;
                    }
                }
                in_listener = false;
            }
            continue;
        }
        if in_listener && depth == 1 {
            let mut words = line.split_whitespace();
            match words.next() {
                Some("secure") => {
                    let parsed = match (words.next(), words.next()) {
                        (Some("0"), None) => Some(false),
                        (Some("1"), None) => Some(true),
                        _ => None,
                    };
                    if secure.is_some() || parsed.is_none() {
                        return false;
                    }
                    secure = parsed;
                }
                Some("map") => {
                    let (Some(mapped_account), Some(names), None) =
                        (words.next(), words.next(), words.next())
                    else {
                        return false;
                    };
                    current_maps.push((mapped_account.to_owned(), names.to_owned()));
                }
                _ => {}
            }
        }
    }
    if depth != 0 {
        return false;
    }
    let http_ok = http_maps.as_slice() == [hostname.as_str()];
    let tls_ok = if tls {
        tls_maps.as_slice() == [hostname.as_str()]
    } else {
        tls_maps.is_empty()
    };
    http_ok && tls_ok
}

/// D-097: checks the `virtualHost <account>` block and managed vhost file in
/// `generation` for either the managed predecessor (`ejected == false`) or
/// the standalone ejected target (`ejected == true`).
pub(crate) fn single_static_vhost_ok(
    generation: &Generation,
    account: &str,
    tls: bool,
    ejected: bool,
) -> bool {
    let Some(config) = generation
        .get("vhosts.conf")
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
    else {
        return false;
    };
    let wanted_head = format!("virtualHost {account} {{");
    let expected_config = if ejected {
        format!("{EJECTED_DIR}/{account}/vhost.conf")
    } else {
        format!("{INCLUDE_DIR}/current/{account}.vhost")
    };
    let mut matches = 0_usize;
    let mut depth = 0_usize;
    let mut in_target = false;
    let mut config_files = Vec::new();
    let mut enable_scripts = Vec::new();
    for raw in config.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if depth == 0 && line.ends_with('{') {
            let normalized = line.split_whitespace().collect::<Vec<_>>().join(" ");
            in_target = normalized == wanted_head;
            if in_target {
                matches += 1;
            }
            depth = 1;
            continue;
        }
        if line.ends_with('{') {
            depth += 1;
            continue;
        }
        if line == "}" {
            if depth == 0 {
                return false;
            }
            depth -= 1;
            if depth == 0 {
                in_target = false;
            }
            continue;
        }
        if in_target && depth == 1 {
            let mut words = line.split_whitespace();
            match (words.next(), words.next(), words.next()) {
                (Some("configFile"), Some(path), None) => config_files.push(path.to_owned()),
                (Some("configFile"), _, _) => return false,
                (Some("enableScript"), Some(value), None) => {
                    enable_scripts.push(value.to_owned());
                }
                (Some("enableScript"), _, _) => return false,
                _ => {}
            }
        }
    }
    if depth != 0 || matches != 1 || config_files.as_slice() != [expected_config.as_str()] {
        return false;
    }
    let vhost_key = format!("{account}.vhost");
    if ejected {
        enable_scripts.as_slice() == ["0"] && !generation.contains_key(&vhost_key)
    } else {
        let Some(vhost) = generation
            .get(&vhost_key)
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
        else {
            return false;
        };
        let has_vhssl = vhost.contains("\nvhssl {\n");
        let has_live = vhost.contains(&format!(" keyFile {}/key.pem\n", tls_live(account)))
            && vhost.contains(&format!(" certFile {}/fullchain.pem\n", tls_live(account)));
        if tls {
            has_vhssl && has_live
        } else {
            !has_vhssl
        }
    }
}

/// The vhost rewrite block every site renders.
pub(super) const REWRITE: &str = "rewrite {\n enable 1\n autoLoadHtaccess 1\n}\n";
/// W370: the same block for an opted-in site, with one rule. A GET or HEAD
/// that carries a WordPress post-password cookie and no login cookie turns
/// the cache module off for that request. OLS 1.9.4 reads `modcache` at
/// `URI_MAP`, after the vhost rewrite (1.9.3 read it with a one-byte buffer,
/// which is why W201 saw no effect). Login cookies are not matched, so the
/// plugin's purge headers on those responses still reach the module.
pub(super) const REWRITE_POSTPASS: &str = concat!(
    "rewrite {\n enable 1\n autoLoadHtaccess 1\n rules <<<END_rules\n",
    "RewriteCond %{REQUEST_METHOD} ^(GET|HEAD)$\n",
    "RewriteCond %{HTTP_COOKIE} (^|;\\s*)wp-postpass_[^=;]*=\n",
    "RewriteCond %{HTTP_COOKIE} !(^|;\\s*)wordpress_logged_in_[^=;]*=\n",
    "RewriteRule .* - [E=modcache:0]\n",
    " END_rules\n}\n",
);
/// W370: the cache module off for a vhost that is not opted in. OLS applies
/// a vhost `ls_enabled 0` to every hook of the module for the vhost's
/// sessions, so nothing is looked up, stored or served for it, and the
/// parent's shared default storage is never used.
pub(super) const CACHE_OFF: &str = "module cache {\n ls_enabled 0\n}\n";

/// The fixed vhost text for one provisioned site. With `lscache` (D-028
/// item 2), a vhost-level `module cache` block gives the site its own cache
/// storage and keeps the module's own switches off: `enableCache 0` and
/// `enablePrivateCache 0`. Only a response that the site's LiteSpeed Cache
/// plugin marks cacheable is stored, and the post-password rule above
/// applies. Without it, the module is off for the vhost (W370). The lookup
/// settings come from the reviewed parent. Nothing at server scope changes.
/// See `docs/technical/PAGE-CACHE.md`.
pub fn vhost(account: &str, hostname: &str, lscache: bool) -> String {
    let mut text = vhost_base(account, hostname);
    if lscache {
        text = text.replacen(REWRITE, REWRITE_POSTPASS, 1);
    }
    text.push_str(&cache_block(account, lscache));
    text.push_str(&probe_context(account));
    text.push_str(PHP_HEALTH_CONTEXT);
    text
}

/// W574 (D-095): the vhost of a proxy site. It serves the identity file
/// from disk and forwards every route to its port on `127.0.0.1` through
/// one `proxy` external app per port, and each WebSocket path through a
/// `websocket` block (a proxy context alone hangs after the 101, W570). It
/// has no PHP, no rewrite (so no `.htaccess`), no maintenance page (a
/// stopped service answers 503 from OLS, not "paused for a backup"), and
/// the cache module off. OLS picks the longest matching prefix, so the
/// identity and ACME contexts win over `/`. W577-F1: OLS answers a plain
/// request under a `websocket` path 404 unless a context has the same
/// path, so a WebSocket path that is not also a route gets a context to the
/// port of its longest matching route. The address is fixed here; the
/// journal holds only prefixes and ports. See
/// `docs/technical/PROXY-SITE.md`.
pub fn proxy_vhost(account: &str, hostname: &str, routes: &rustiron_journal::ProxyFacts) -> String {
    let mut text = format!("docRoot {SITES}/{account}/html/\nvhDomain {hostname}\n");
    for port in routes.ports() {
        text.push_str(&format!(
            "extprocessor proxy_{port} {{\n type proxy\n address 127.0.0.1:{port}\n maxConns 100\n initTimeout 60\n retryTimeout 0\n respBuffer 0\n}}\n"
        ));
    }
    text.push_str(CACHE_OFF);
    text.push_str(&probe_context(account));
    for route in &routes.routes {
        text.push_str(&format!(
            "context {} {{\n type proxy\n handler proxy_{}\n addDefaultCharset off\n}}\n",
            route.prefix, route.port
        ));
    }
    for path in &routes.websockets {
        let routed = routes
            .routes
            .iter()
            .any(|route| route.prefix == path.prefix);
        let owner = routes
            .routes
            .iter()
            .filter(|route| path.prefix.starts_with(&route.prefix))
            .max_by_key(|route| route.prefix.len());
        if let (false, Some(owner)) = (routed, owner) {
            text.push_str(&format!(
                "context {} {{\n type proxy\n handler proxy_{}\n addDefaultCharset off\n}}\n",
                path.prefix, owner.port
            ));
        }
    }
    for path in &routes.websockets {
        text.push_str(&format!(
            "websocket {} {{\n address 127.0.0.1:{}\n}}\n",
            path.prefix, path.port
        ));
    }
    text
}

/// D-073 (W487): the URI of the PHP health check of a managed site.
pub const PHP_HEALTH_URI: &str = "/rustiron-php-health.php";
/// D-073: the one root-owned file that every managed vhost serves there.
pub const PHP_HEALTH_FILE: &str = "/usr/share/rustiron/ols/php-health.php";
/// D-073: the site's own PHP runs the shared health file, with rewriting off
/// (as D-068), and answers with its account. An ejected vhost has no such
/// context: the file belongs to Rustiron.
pub(super) const PHP_HEALTH_CONTEXT: &str = "context /rustiron-php-health.php {\n location /usr/share/rustiron/ols/php-health.php\n allowBrowse 1\n rewrite {\n  enable 0\n }\n}\n";

/// D-068 (W478): the identity file that every activation probes is served
/// with rewriting off, so a site's own rules (for example a forced HTTPS
/// redirect in its `.htaccess`) cannot fail the probe. The ACME context
/// relies on the same rule.
pub(super) fn probe_context(account: &str) -> String {
    format!(
        "context /rustiron-site.txt {{\n location {SITES}/{account}/html/rustiron-site.txt\n allowBrowse 1\n rewrite {{\n  enable 0\n }}\n}}\n"
    )
}

/// The vhost-level cache module block of [`vhost`] and [`ejected_vhost`].
pub(super) fn cache_block(account: &str, lscache: bool) -> String {
    if lscache {
        format!(
            "module cache {{\n ls_enabled 1\n enableCache 0\n enablePrivateCache 0\n storagePath {}\n}}\n",
            cache_storage(account)
        )
    } else {
        CACHE_OFF.to_owned()
    }
}

/// W387 (D-037): where OpenLiteSpeed keeps the socket of a PHP that it
/// starts itself. The folder belongs to the OLS package, not to Rustiron.
pub const EJECTED_PHP_SOCKET_DIR: &str = "/tmp/lshttpd";
/// PHP children of an ejected site: the value of the site PHP unit template.
pub const PHP_CHILDREN: u32 = 4;
/// Requests per PHP child of an ejected site: the unit template value.
pub const PHP_MAX_REQUESTS: u32 = 500;
/// The PHP binary of the OLS package that every site uses.
pub const LSPHP: &str = "/usr/local/lsws/lsphp84/bin/lsphp";

/// W387 (D-037): the standalone vhost of an ejected site. OpenLiteSpeed
/// starts the site's PHP itself (`autoStart 1`) through its own suEXEC
/// daemon, as the site account (`extUser`, `extGroup`), on a socket in the
/// OLS runtime folder. The text names no Rustiron path, unit, or page, so
/// the site keeps serving after Rustiron is uninstalled.
///
/// The site settings stay those of [`vhost`]: document root, domain, index,
/// PHP capacity and `php.ini` overrides, rewrite, and cache module. The
/// Rustiron maintenance page goes: no capture freezes an ejected site.
/// The isolation changes: OLS processes run in `unconfined_service_t`, so
/// the PHP has the site account's file access and none of the PHP unit's
/// sandbox, network refusal, or cgroup limits. OLS sets only rlimits.
///
/// D-064: a site with a certificate keeps its `vhssl` block, which names the
/// installed chain; Rustiron no longer renews it.
pub fn ejected_vhost(account: &str, hostname: &str, lscache: bool, tls: bool) -> String {
    let rewrite = if lscache { REWRITE_POSTPASS } else { REWRITE };
    let mut text = format!(
        "docRoot {SITES}/{account}/html/\nvhDomain {hostname}\nenableGzip 1\nindex {{\n useServer 0\n indexFiles index.php,index.html\n}}\n\
extprocessor lsphp_{account} {{\n type lsapi\n address uds:/{EJECTED_PHP_SOCKET_DIR}/{account}.sock\n maxConns {LSAPI_MAX_CONNS}\n env PHP_LSAPI_CHILDREN={PHP_CHILDREN}\n env PHP_LSAPI_MAX_REQUESTS={PHP_MAX_REQUESTS}\n env TMPDIR={SITES}/{account}/tmp\n initTimeout 30\n retryTimeout 0\n respBuffer 0\n autoStart 1\n path {LSPHP}\n extUser {account}\n extGroup {account}\n instances 1\n memSoftLimit 2047M\n memHardLimit 2047M\n procSoftLimit 400\n procHardLimit 500\n}}\n\
scripthandler {{\n add lsapi:lsphp_{account} php\n}}\n\
phpIniOverride {{\n php_admin_value session.save_path {SITES}/{account}/tmp\n php_admin_value upload_tmp_dir {SITES}/{account}/tmp\n php_admin_value sys_temp_dir {SITES}/{account}/tmp\n php_admin_value memory_limit 256M\n}}\n\
{rewrite}{cache}",
        cache = cache_block(account, lscache),
    );
    if tls {
        text.push_str(&vhssl(account));
    }
    text
}

/// Standalone vhost for a certified static alias. The parent disables scripts.
pub(crate) fn ejected_static_vhost(account: &str, hostname: &str) -> String {
    format!(
        "# Standalone static vhost\ndocRoot {SITES}/{account}/html/\nvhDomain {hostname}\nenableGzip 1\nindex {{\n useServer 0\n indexFiles index.html\n}}\n\
rewrite {{\n enable 1\n autoLoadHtaccess 1\n rules <<<END_rules\nRewriteRule \\.(php[0-9]*|phtml|phar)(/|$) - [F,NC,L]\n END_rules\n}}\n{ssl}",
        ssl = vhssl(account),
    )
}

/// D-097: standalone vhost for a single-name static import. The parent
/// disables scripts; `tls` appends the site's installed `vhssl` block only
/// when the site is served over HTTPS.
pub fn ejected_single_static_vhost(account: &str, hostname: &str, tls: bool) -> String {
    let mut text = format!(
        "# Standalone single-name static vhost\ndocRoot {SITES}/{account}/html/\nvhDomain {hostname}\nenableGzip 1\nindex {{\n useServer 0\n indexFiles index.html\n}}\n\
rewrite {{\n enable 1\n autoLoadHtaccess 1\n rules <<<END_rules\nRewriteRule \\.(php[0-9]*|phtml|phar)(/|$) - [F,NC,L]\n END_rules\n}}\n"
    );
    if tls {
        text.push_str(&vhssl(account));
    }
    text
}

/// The one cache storage folder of a site, derived from its account.
pub fn cache_storage(account: &str) -> String {
    format!("{CACHE_ROOT}/{account}")
}

/// The OLS cache folder that holds every site's own storage.
pub const CACHE_ROOT: &str = "/usr/local/lsws/cachedata";

pub(super) fn vhost_base(account: &str, hostname: &str) -> String {
    format!(
        "docRoot {SITES}/{account}/html/\nvhDomain {hostname}\nenableGzip 1\nindex {{\n useServer 0\n indexFiles index.php,index.html\n}}\n\
extprocessor lsphp_{account} {{\n type lsapi\n address uds:/{SOCKETS}/{account}.sock\n maxConns {LSAPI_MAX_CONNS}\n initTimeout 30\n retryTimeout 0\n respBuffer 0\n autoStart 0\n path /usr/local/lsws/lsphp84/bin/lsphp\n instances 1\n}}\n\
scripthandler {{\n add lsapi:lsphp_{account} php\n}}\n\
phpIniOverride {{\n php_admin_value session.save_path {SITES}/{account}/tmp\n php_admin_value upload_tmp_dir {SITES}/{account}/tmp\n php_admin_value sys_temp_dir {SITES}/{account}/tmp\n php_admin_value memory_limit 256M\n}}\n\
rewrite {{\n enable 1\n autoLoadHtaccess 1\n}}\n\
errorpage 503 {{\n url /.rustiron-errors/503.html\n}}\n\
context /.rustiron-errors/ {{\n location {SITES}/{account}/errors/\n allowBrowse 1\n extraHeaders <<<END_extraHeaders\nRetry-After {RETRY_AFTER_SECS}\nCache-Control no-store\n END_extraHeaders\n rewrite {{\n  enable 0\n }}\n}}\n"
    )
}
