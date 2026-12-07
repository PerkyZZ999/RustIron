//! W852 (item 79): annotating the observation with app units, site HTTP answers, proxy ports, and PHP health.

use super::*;

/// W599-F4: indices of active P27 app sites bounded by [`MAX_PROBED_SITES`]
/// after filtering (so non-app provisions never crowd out app sites).
pub(super) fn app_unit_indices(sites: &[Value]) -> Vec<usize> {
    sites
        .iter()
        .enumerate()
        .filter(|(_, site)| {
            site["app_runtime"].as_str().is_some()
                && matches!(site["state"].as_str(), Some("succeeded" | "adopted"))
        })
        .take(MAX_PROBED_SITES)
        .map(|(idx, _)| idx)
        .collect()
}

/// W598 (D-099): read-only `systemctl show` for each enrolled P27 app site's
/// systemd unit (`rustiron-app@rs_<site_id>.service`). Never mutates state.
pub(super) fn annotate_app_units(observation: &mut Value) {
    let Some(sites) = observation.get_mut("sites").and_then(Value::as_array_mut) else {
        return;
    };
    for idx in app_unit_indices(sites) {
        let site = &mut sites[idx];
        let Some(site_id) = site["site_id"].as_str() else {
            continue;
        };
        let unit = format!("rustiron-app@rs_{site_id}.service");
        let output = Command::new("/usr/bin/systemctl")
            .args([
                "show",
                "--no-pager",
                "--property=ActiveState,SubState,NRestarts,SELinuxContext,IPAddressDeny,IPAddressAllow,PrivateNetwork,NoNewPrivileges,ProtectSystem",
                "--",
                &unit,
            ])
            .output();
        let Ok(out) = output else {
            continue;
        };
        if !out.status.success() {
            continue;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let mut active_state = None;
        let mut sub_state = None;
        let mut restarts: Option<u64> = None;
        let mut selinux_context = None;
        let mut ip_address_deny = None;
        let mut ip_address_allow = None;
        let mut private_network = None;
        let mut no_new_privileges = None;
        let mut protect_system = None;
        for line in text.lines() {
            if let Some(v) = line.strip_prefix("ActiveState=") {
                active_state = Some(v.to_owned());
            } else if let Some(v) = line.strip_prefix("SubState=") {
                sub_state = Some(v.to_owned());
            } else if let Some(v) = line.strip_prefix("NRestarts=") {
                restarts = v.parse::<u64>().ok();
            } else if let Some(v) = line.strip_prefix("SELinuxContext=") {
                selinux_context = (!v.is_empty()).then(|| v.to_owned());
            } else if let Some(v) = line.strip_prefix("IPAddressDeny=") {
                ip_address_deny = (!v.is_empty()).then(|| v.to_owned());
            } else if let Some(v) = line.strip_prefix("IPAddressAllow=") {
                ip_address_allow = (!v.is_empty()).then(|| v.to_owned());
            } else if let Some(v) = line.strip_prefix("PrivateNetwork=") {
                private_network = (!v.is_empty()).then(|| v.to_owned());
            } else if let Some(v) = line.strip_prefix("NoNewPrivileges=") {
                no_new_privileges = (!v.is_empty()).then(|| v.to_owned());
            } else if let Some(v) = line.strip_prefix("ProtectSystem=") {
                protect_system = (!v.is_empty()).then(|| v.to_owned());
            }
        }
        if let Some(active) = active_state {
            site["app_unit"] = json!({
                "unit": unit,
                "active_state": active,
                "sub_state": sub_state,
                "restarts": restarts,
                "selinux_context": selinux_context,
                "ip_address_deny": ip_address_deny,
                "ip_address_allow": ip_address_allow,
                "private_network": private_network,
                "no_new_privileges": no_new_privileges,
                "protect_system": protect_system,
            });
        }
    }
}

/// The most sites one merge asks the listener about.
pub(super) const MAX_PROBED_SITES: usize = 32;

/// W578 (W577-F3): which sites the merge probes, in order: the served ones
/// (succeeded or adopted, not ejected) first, then the others, never a
/// `deleted` site, at most [`MAX_PROBED_SITES`]. The journal keeps every
/// provision, so taking the first 32 rows left later served sites unprobed
/// on a host with a long history.
pub(super) fn probe_order(sites: &[Value]) -> Vec<usize> {
    let served = |site: &Value| {
        matches!(site["state"].as_str(), Some("succeeded" | "adopted")) && site["ejected"] != true
    };
    let (first, rest): (Vec<usize>, Vec<usize>) = (0..sites.len())
        .filter(|&index| sites[index]["state"] != "deleted")
        .partition(|&index| served(&sites[index]));
    first
        .into_iter()
        .chain(rest)
        .take(MAX_PROBED_SITES)
        .collect()
}

/// Ask the enrolled listener for each site's identity file. A missing or
/// unreadable answer leaves the site without `http_status`.
pub(super) fn annotate_site_http(observation: &mut Value) {
    let Some(address) = observation["host"]["ols_listener"].as_str() else {
        return;
    };
    let Ok(address) = address.parse::<SocketAddr>() else {
        return;
    };
    let Some(sites) = observation.get_mut("sites").and_then(Value::as_array_mut) else {
        return;
    };
    for index in probe_order(sites) {
        let site = &mut sites[index];
        let Some(host) = site["hostname"].as_str().and_then(map_hostname) else {
            continue;
        };
        if let Some(code) = probe_http(address, &host) {
            site["http_status"] = json!(code);
        }
        // D-073 (W487): the site's own PHP answers with its account. An
        // ejected or unfinished site has no health context.
        // W575: a proxy site has no PHP.
        let managed = matches!(site["state"].as_str(), Some("succeeded" | "adopted"))
            && site["ejected"] != true
            && site["proxy_ports"]
                .as_array()
                .is_none_or(std::vec::Vec::is_empty);
        let Some(account) = site["site_id"].as_str().map(|id| format!("rs_{id}")) else {
            continue;
        };
        if managed && let Some(answer) = probe_php(address, &host) {
            site["php_health"] = match answer {
                Some((status, body)) => php_health(status, &body, &account),
                // W487-F1: connected, but no valid answer (a hung pool).
                None => json!({"status": null, "account_matches": false}),
            };
        }
    }
}

/// W575 (D-095): the kernel's TCP tables (`/proc/net/tcp` and `tcp6`),
/// which any account may read. `None` when neither is readable or one is
/// too large or not text.
pub(super) fn proc_tcp_tables() -> Option<Vec<String>> {
    let mut tables = Vec::new();
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(bytes) = fs::read(path) else {
            continue;
        };
        if bytes.len() > 1024 * 1024 {
            return None;
        }
        tables.push(String::from_utf8(bytes).ok()?);
    }
    (!tables.is_empty()).then_some(tables)
}

/// W575: whether a `/proc/net/tcp{,6}` local address is the wildcard.
pub(super) fn wildcard_hex(address: &str) -> bool {
    !address.is_empty() && address.bytes().all(|byte| byte == b'0')
}

/// W575: listening sockets on `port` that a connection to `127.0.0.1`
/// reaches (loopback or wildcard), and those beyond loopback (wildcard or
/// another address).
#[cfg(test)]
pub(super) fn proxy_listeners(tables: &[String], port: u16) -> (u64, u64) {
    proxy_listener_index(tables)
        .get(&port)
        .copied()
        .unwrap_or((0, 0))
}

/// W575: single-pass index of `/proc/net/tcp{,6}` listening sockets by port.
fn proxy_listener_index(tables: &[String]) -> std::collections::HashMap<u16, (u64, u64)> {
    let mut index: std::collections::HashMap<u16, (u64, u64)> = std::collections::HashMap::new();
    for line in tables.iter().flat_map(|text| text.lines()) {
        let mut columns = line.split_whitespace();
        let (Some(_), Some(local), Some(_), Some(state)) = (
            columns.next(),
            columns.next(),
            columns.next(),
            columns.next(),
        ) else {
            continue;
        };
        if state != "0A" {
            continue;
        }
        let Some((address, port_hex)) = local.rsplit_once(':') else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(port_hex, 16) else {
            continue;
        };
        let entry = index.entry(port).or_insert((0, 0));
        if loopback_hex(address) || wildcard_hex(address) {
            entry.0 += 1;
        }
        if !loopback_hex(address) {
            entry.1 += 1;
        }
    }
    index
}

/// W575 (D-095): for each proxy site, whether something listens on each of
/// its ports where OLS connects (`127.0.0.1`), and whether it also listens
/// beyond loopback. Only the kernel's tables are read: no connection is
/// made and no answer is read. Unreadable tables leave the facts absent.
/// W577-F2: the bound counts proxy sites only; a journal with more than 32
/// provisions of any kind left the later proxy sites unchecked.
pub(super) fn annotate_proxy_ports(observation: &mut Value, tables: Option<&[String]>) {
    let Some(tables) = tables else {
        return;
    };
    let Some(sites) = observation.get_mut("sites").and_then(Value::as_array_mut) else {
        return;
    };
    let index = proxy_listener_index(tables);
    let proxies = sites.iter_mut().filter(|site| {
        site["proxy_ports"]
            .as_array()
            .is_some_and(|ports| !ports.is_empty())
    });
    for site in proxies.take(32) {
        let ports: Vec<u16> = site["proxy_ports"]
            .as_array()
            .map(|ports| {
                ports
                    .iter()
                    .filter_map(Value::as_u64)
                    .filter_map(|port| u16::try_from(port).ok())
                    .take(16)
                    .collect()
            })
            .unwrap_or_default();
        if ports.is_empty() {
            continue;
        }
        site["proxy"] = ports
            .iter()
            .map(|port| {
                let (listening, exposed) = index.get(port).copied().unwrap_or((0, 0));
                json!({"port": port, "listening": listening, "beyond_loopback": exposed})
            })
            .collect();
    }
}

/// D-073: a PHP health answer as a fact: the status, and whether the body
/// is exactly the site's account. The body itself is never copied.
pub(super) fn php_health(status: u16, body: &str, account: &str) -> Value {
    json!({"status": status, "account_matches": status == 200 && body.trim_end() == account})
}

fn read_bounded_until(
    stream: &mut TcpStream,
    limit: usize,
    deadline: std::time::Instant,
    stop_on_newline: bool,
) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(limit.min(512));
    let mut chunk = [0_u8; 512];
    while out.len() < limit {
        let remaining = deadline.checked_duration_since(std::time::Instant::now())?;
        if remaining.is_zero() {
            return None;
        }
        stream.set_read_timeout(Some(remaining)).ok()?;
        let want = (limit - out.len()).min(chunk.len());
        match stream.read(&mut chunk[..want]) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&chunk[..n]);
                if stop_on_newline && chunk[..n].contains(&b'\n') {
                    break;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    Some(out)
}

/// `None` when the listener cannot be reached (no fact, as for
/// `http_status`); `Some(None)` when it accepted the request but gave no
/// valid answer within the time.
pub(super) fn probe_php(address: SocketAddr, host: &str) -> Option<Option<(u16, String)>> {
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_millis(500)).ok()?;
    let answer = (|| {
        // A socket-activated pool may start cold; enforce a single cumulative deadline.
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        stream
            .set_write_timeout(Some(Duration::from_millis(500)))
            .ok()?;
        let request = format!(
            "GET /rustiron-php-health.php HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).ok()?;
        let response = read_bounded_until(&mut stream, 4096, deadline, false)?;
        let status = parse_http_status(&response)?;
        let text = String::from_utf8_lossy(&response);
        let body = text.split_once("\r\n\r\n").map_or("", |(_, body)| body);
        Some((status, body.to_owned()))
    })();
    Some(answer)
}

pub(super) fn probe_http(address: SocketAddr, host: &str) -> Option<u16> {
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_millis(500)).ok()?;
    let deadline = std::time::Instant::now() + Duration::from_millis(500);
    stream
        .set_write_timeout(Some(Duration::from_millis(500)))
        .ok()?;
    let request =
        format!("GET /rustiron-site.txt HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).ok()?;
    let response = read_bounded_until(&mut stream, 64, deadline, true)?;
    parse_http_status(&response)
}

pub(super) fn parse_http_status(bytes: &[u8]) -> Option<u16> {
    let text = std::str::from_utf8(bytes).ok()?;
    let code = text.split_whitespace().nth(1)?;
    let code = code.parse().ok()?;
    (100..600).contains(&code).then_some(code)
}

pub(crate) fn read_observation(path: &Path) -> Result<Value, ErrorCode> {
    read_json(path, MAX_RESPONSE_BYTES)
}
