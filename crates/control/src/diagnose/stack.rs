//! W850 (item 79): the stack versions, app units and their confinement, proxy and PHP sites, packages, and the verifier.

use super::*;

/// Dotted decimal parts, or `None` for anything else.
pub(super) fn version_parts(text: &str) -> Option<Vec<u64>> {
    text.split('.').map(|part| part.parse().ok()).collect()
}

/// The observed version of one matrix component.
pub(super) fn observed_version<'a>(
    machine: &'a Value,
    name: &str,
    series: &str,
) -> Option<&'a str> {
    match name {
        "os" => machine["os"]["version"].as_str(),
        // Several PHP builds may be installed; the managed one is the series.
        "php" => machine["stack"]["php"]
            .as_array()?
            .iter()
            .find_map(|version| {
                version
                    .as_str()
                    .filter(|text| *text == series || text.starts_with(&format!("{series}.")))
            }),
        _ => machine["stack"][name].as_str(),
    }
}

/// D-063: each stack component against the reviewed matrix.
pub(super) fn stack(machine: &Value, now: u64, matrix: &Value, out: &mut Vec<Finding>) {
    let (Some(components), Some(reviewed), Some(review_days), Some(warn_days)) = (
        matrix["components"].as_array(),
        matrix["reviewed_unix"].as_u64(),
        matrix["review_days"].as_u64(),
        matrix["warn_before_end_days"].as_u64(),
    ) else {
        out.push(finding(
            "support",
            "unknown",
            "rustiron",
            "support matrix",
            "The built-in support matrix could not be read.",
            "Reinstall the reviewed rustiron-control build.",
        ));
        return;
    };
    if now.saturating_sub(reviewed) > review_days * 86_400 {
        out.push(finding(
            "support",
            "warn",
            "rustiron",
            "support matrix",
            "The support matrix is past its review date.",
            "Review end-of-life dates and minimum versions (D-063) and update Rustiron.",
        ));
    }
    for component in components {
        let (Some(name), Some(series), Some(minimum)) = (
            component["name"].as_str(),
            component["series"].as_str(),
            component["minimum"].as_str().and_then(version_parts),
        ) else {
            continue;
        };
        let label = component["label"].as_str().unwrap_or(name).to_owned();
        // W562: a component marked `when_installed` (PowerDNS) is checked
        // only where the host reports it.
        if component["when_installed"].as_bool() == Some(true) && machine["stack"][name].is_null() {
            continue;
        }
        let Some(version) = observed_version(machine, name, series) else {
            out.push(finding(
                "support",
                "unknown",
                "host",
                label,
                "The installed version could not be read or is not in the supported series.",
                "Run `rustiron-control --host-status` as an operator and compare D-063.",
            ));
            continue;
        };
        let in_series = version == series || version.starts_with(&format!("{series}."));
        let end = component["end_of_life_unix"].as_u64();
        out.push(match version_parts(version) {
            _ if !in_series => finding(
                "support",
                "fail",
                "host",
                label,
                "The installed series is not in the support matrix.",
                "Return to the supported series (D-063); do not downgrade a database in place.",
            ),
            Some(parts) if parts < minimum => finding(
                "support",
                "fail",
                "host",
                label,
                "The installed version is older than the reviewed minimum.",
                "Apply the pending security updates with dnf.",
            ),
            None => finding(
                "support",
                "unknown",
                "host",
                label,
                "The installed version could not be parsed.",
                "Compare the installed version with D-063 by hand.",
            ),
            _ if end.is_some_and(|end| now >= end) => finding(
                "support",
                "fail",
                "host",
                label,
                "The supported series has reached its end of life.",
                "Plan the move to a newer supported series before more updates.",
            ),
            _ if end.is_some_and(|end| end - now < warn_days * 86_400) => finding(
                "support",
                "warn",
                "host",
                label,
                "The supported series reaches its end of life within 180 days.",
                "Plan the move to a newer supported series.",
            ),
            _ => finding(
                "support",
                "ok",
                "host",
                label,
                "The installed version is supported.",
                "None.",
            ),
        });
    }
}

/// W575: a site with journaled proxy ports.
pub(super) fn is_proxy(site: &Value) -> bool {
    site["proxy_ports"]
        .as_array()
        .is_some_and(|ports| !ports.is_empty())
}

/// W598 (D-099): read-only systemd unit health for enrolled P27 app sites.
pub(super) fn app_units(merged: &Value, out: &mut Vec<Finding>) {
    let empty = Vec::new();
    for site in merged["sites"].as_array().unwrap_or(&empty) {
        if site["app_runtime"].as_str().is_none()
            || !matches!(site["state"].as_str(), Some("succeeded" | "adopted"))
            || site["ejected"] == true
        {
            continue;
        }
        let name = site["site_id"].as_str().unwrap_or("unknown site");
        if site["app_runtime"].as_str() == Some("static_v1") {
            let deployed = site["app_active_release"].as_str().is_some();
            out.push(if deployed {
                finding(
                    "app",
                    "ok",
                    "host",
                    name,
                    "Static SPA app is deployed and served directly by Caddy (no app daemon required).",
                    "None.",
                )
            } else {
                finding(
                    "app",
                    "ok",
                    "host",
                    name,
                    "Static SPA app site is provisioned with no deployed release yet.",
                    "Deploy a signed static release bundle with app_deploy.",
                )
            });
            continue;
        }
        let deployed = site["app_active_release"].as_str().is_some();
        let unit = &site["app_unit"];
        let active = unit["active_state"].as_str();
        out.push(match (deployed, active) {
            (false, _) => finding(
                "app",
                "ok",
                "host",
                name,
                "App site is provisioned with no deployed release yet.",
                "Deploy a signed release bundle with app_deploy.",
            ),
            (true, Some("active")) => app_unit_confinement_finding(name, unit),
            (true, Some(_)) => finding(
                "app",
                "warn",
                "host",
                name,
                "The deployed app systemd unit is not active; OLS answers 503 for its routes.",
                "Inspect journalctl -u rustiron-app@rs_<site> and run a signed app_lifecycle restart.",
            ),
            (true, None) => finding(
                "app",
                "unknown",
                "host",
                name,
                "The app unit status was not observed.",
                "Run the diagnosis on the host with --merge-observation.",
            ),
        });
    }
}

/// W633 (V-03): never claim confinement solely from `ActiveState=active`.
/// Inspect observed systemd hardening and SELinux context fields truthfully.
pub(super) fn app_unit_confinement_finding(name: &str, unit: &Value) -> Finding {
    let no_new_privs = unit["no_new_privileges"].as_str();
    let protect_sys = unit["protect_system"].as_str();
    let ip_deny = unit["ip_address_deny"].as_str();
    let priv_net = unit["private_network"].as_str();
    let selinux = unit["selinux_context"].as_str();
    let hardening_observed = no_new_privs.is_some()
        || protect_sys.is_some()
        || ip_deny.is_some()
        || priv_net.is_some()
        || selinux.is_some();
    if !hardening_observed {
        return finding(
            "app",
            "ok",
            "host",
            name,
            "The app systemd unit is active (confinement properties were not present in this observation).",
            "Re-run --merge-observation with current rustiron-control to inspect unit hardening.",
        );
    }
    let fs_ok = no_new_privs == Some("yes") && protect_sys == Some("strict");
    // W640-F1: systemd expands IPAddressDeny=any to "0.0.0.0/0 ::/0" in `systemctl show`.
    let net_ok = priv_net == Some("yes")
        || ip_deny
            .is_some_and(|v| v.contains("any") || (v.contains("0.0.0.0/0") && v.contains("::/0")));
    let mac_ok = selinux.is_some_and(|ctx| {
        ctx.contains(":rustiron_app_t:s0:c")
            || ctx.contains(":rustiron_app_mariadb_t:s0:c")
            || ctx.contains(":rustiron_app_pg_t:s0:c")
    });
    if !fs_ok || !net_ok {
        return finding(
            "app",
            "warn",
            "host",
            name,
            "The app systemd unit is active, but expected filesystem or network confinement properties are missing.",
            "Verify rustiron-app@.service has NoNewPrivileges=yes, ProtectSystem=strict, and IPAddressDeny=any.",
        );
    }
    if !mac_ok {
        return finding(
            "app",
            "ok",
            "host",
            name,
            "The app systemd unit is active with systemd filesystem and loopback network hardening; no dedicated SELinux MCS app domain is observed.",
            "Track dedicated SELinux MCS app domain rollout before claiming MAC cross-app isolation.",
        );
    }
    finding(
        "app",
        "ok",
        "host",
        name,
        "The app systemd unit is active with verified systemd filesystem, network, and SELinux MCS confinement.",
        "None.",
    )
}

/// W575 (D-095): each served proxy site's ports, from the kernel's listener
/// tables only. A port where nothing listens is a stopped service: OLS
/// answers 503 for its routes. A service that also listens beyond loopback
/// can be reached without the proxy site; a Docker-published port bypasses
/// firewalld. Rustiron starts, changes, and backs up nothing behind the port.
pub(super) fn proxy(merged: &Value, out: &mut Vec<Finding>) {
    let empty = Vec::new();
    for site in merged["sites"].as_array().unwrap_or(&empty) {
        if !is_proxy(site) || !matches!(site["state"].as_str(), Some("succeeded" | "adopted")) {
            continue;
        }
        let name = site["site_id"].as_str().unwrap_or("unknown site");
        let Some(ports) = site["proxy"].as_array() else {
            out.push(finding(
                "proxy",
                "unknown",
                "host",
                name,
                "The kernel's listener tables were not readable, so the ports behind the proxy site were not checked.",
                "Run the diagnosis on the host with --merge-observation.",
            ));
            continue;
        };
        for port in ports {
            let subject = format!("{name} port {}", port["port"]);
            out.push(
                match (port["listening"].as_u64(), port["beyond_loopback"].as_u64()) {
                    (Some(0), _) => finding(
                        "proxy",
                        "warn",
                        "host",
                        subject,
                        "Nothing listens on this port at 127.0.0.1: the service behind the proxy site is stopped, and OLS answers 503 for its routes.",
                        "Start the service behind the port. Rustiron does not manage it.",
                    ),
                    (Some(_), Some(0)) => finding(
                        "proxy",
                        "ok",
                        "host",
                        subject,
                        "A service listens on this port on loopback only.",
                        "None.",
                    ),
                    (Some(_), Some(_)) => finding(
                        "proxy",
                        "warn",
                        "host",
                        subject,
                        "The service on this port also listens beyond loopback, so it can be reached without the proxy site. A Docker-published port bypasses firewalld.",
                        "Publish the port on 127.0.0.1 only (for Docker, 127.0.0.1:PORT:PORT).",
                    ),
                    _ => finding(
                        "proxy",
                        "unknown",
                        "host",
                        subject,
                        "The listener facts for this port are malformed.",
                        "Run the diagnosis again.",
                    ),
                },
            );
        }
    }
}

/// D-073 (W487, W484-F1): each managed site's own PHP must answer its health
/// request with its account. The identity file is static, so a broken PHP
/// build shows only here. A 404 or a redirect is a vhost without the health
/// context (rendered before W487, or a site that no generation serves): the
/// context has rewriting off, so it never redirects.
pub(super) fn php(merged: &Value, out: &mut Vec<Finding>) {
    let empty = Vec::new();
    for site in merged["sites"].as_array().unwrap_or(&empty) {
        let health = &site["php_health"];
        if health.is_null() {
            continue;
        }
        let name = site["site_id"]
            .as_str()
            .unwrap_or("unknown site")
            .to_owned();
        out.push(match (health["status"].as_u64(), health["account_matches"].as_bool()) {
            (Some(200), Some(true)) => finding(
                "php",
                "ok",
                "rustiron",
                name,
                "The site's own PHP answers as the site account.",
                "None.",
            ),
            (Some(404 | 300..=399), _) => finding(
                "php",
                "unknown",
                "rustiron",
                name,
                "The site's vhost has no PHP health context: it was rendered before D-073, or no generation serves the site.",
                "If the site is served, run a config_activate; the new generation adds the context (D-073).",
            ),
            _ => finding(
                "php",
                "fail",
                "rustiron",
                name,
                "The site's PHP does not answer as the site account: PHP pages fail even when the identity file answers.",
                "Check `systemctl status rustiron-site-php@<account>` and `rpm -V lsphp84`; after an interrupted update, repair forward (support matrix).",
            ),
        });
    }
}

/// W485 (W484-F2): a package installed twice is what an interrupted dnf
/// transaction leaves; the files of either version may be broken.
pub(super) fn packages(machine: &Value, out: &mut Vec<Finding>) {
    let facts = &machine["packages"];
    if facts.is_null() {
        return;
    }
    let names: Option<Vec<&str>> = facts["duplicates"]
        .as_array()
        .map(|list| list.iter().filter_map(Value::as_str).collect());
    out.push(match (facts["readable"].as_bool(), names) {
        (Some(true), Some(names)) if names.is_empty() => finding(
            "packages",
            "ok",
            "host",
            "packages",
            "No package is installed twice.",
            "None.",
        ),
        (Some(true), Some(names)) => finding(
            "packages",
            "fail",
            "host",
            format!(
                "{}{}",
                names.join(", "),
                if facts["truncated"] == true { " and more" } else { "" }
            ),
            "An interrupted package update left two versions of these packages. Their files may be broken: a site can answer 500 while its identity file answers 200.",
            "As root, repair forward: `dnf remove --duplicates`, `dnf distro-sync`, then `rpm -V` the named packages and restart the services that use them (support matrix).",
        ),
        _ => finding(
            "packages",
            "unknown",
            "host",
            "packages",
            "The installed packages could not be listed.",
            "Run `rpm -qa` as an operator.",
        ),
    });
}

/// W483-F1 (P06): the executor checks that the installed `ssh-keygen` still
/// has the enrolled digest. An observation before W483 has no such fact.
pub(super) fn verifier(merged: &Value, out: &mut Vec<Finding>) {
    let fact = &merged["host"]["signature_verifier"]["matches_enrollment"];
    if fact.is_null() {
        return;
    }
    out.push(match fact.as_bool() {
        Some(true) => finding(
            "verifier",
            "ok",
            "rustiron",
            "signature verifier",
            "The installed ssh-keygen has the enrolled digest.",
            "None.",
        ),
        Some(false) => finding(
            "verifier",
            "fail",
            "rustiron",
            "signature verifier",
            "The installed ssh-keygen differs from the enrolled digest, so every signed request is refused (an openssh update replaces it).",
            "Check the package with `rpm -V openssh-clients`, then measure the verifier again and write the policy with the enrollment tool (operator page 09).",
        ),
        None => finding(
            "verifier",
            "unknown",
            "rustiron",
            "signature verifier",
            "The verifier fact could not be read.",
            "Run the executor observation as an operator.",
        ),
    });
}
