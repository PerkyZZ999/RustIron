//! W852 (item 79): the service facts: MariaDB, PHP, site accounts, stack versions, PostgreSQL, Caddy, SSH and firewall policy, executor SELinux, chrony, logrotate, site PHP units, failed units, packages, and the OLS map.

use super::*;

pub(super) const MARIADB_SOCKET: &str = "/var/lib/mysql/mysql.sock";

/// `mariadb-admin ping` exits 0 when the server answers, including an
/// authentication refusal. That is not a successful query.
pub(super) fn database_ping(ran: bool, success: bool) -> Value {
    let ping = if !ran {
        "unknown"
    } else if success {
        "responding"
    } else {
        "not_responding"
    };
    json!({
        "socket": MARIADB_SOCKET,
        "ping": ping,
    })
}

pub(super) fn version_after(text: &str, marker: &str) -> Option<String> {
    let rest = text.split_once(marker)?.1;
    let token: String = rest
        .chars()
        .take_while(|character| character.is_ascii_digit() || *character == '.')
        .collect();
    if token.is_empty()
        || token.len() > 32
        || token.starts_with('.')
        || token.ends_with('.')
        || token.contains("..")
    {
        return None;
    }
    Some(token)
}

pub(super) fn command_version(program: &str, args: &[&str], marker: &str) -> Option<String> {
    let output = Command::new(program)
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    version_after(&String::from_utf8_lossy(&output.stdout), marker)
}

/// Parses `lsphp -m` output into sorted distinct lowercase PHP extension names.
/// Skips blank lines and `[PHP Modules]` / `[Zend Modules]` section headers;
/// refuses unexpected or malformed tokens so the host observation never guesses.
pub(super) fn parse_php_modules(text: &str) -> Option<Vec<String>> {
    let mut modules = std::collections::BTreeSet::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || (line.starts_with('[') && line.ends_with(']')) {
            continue;
        }
        let normalized = line.to_ascii_lowercase().replace(' ', "_");
        let bytes = normalized.as_bytes();
        if !(1..=32).contains(&bytes.len())
            || !bytes[0].is_ascii_lowercase()
            || !bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
        {
            return None;
        }
        modules.insert(normalized);
        if modules.len() > 256 {
            return None;
        }
    }
    (!modules.is_empty()).then(|| modules.into_iter().collect())
}

pub(super) fn php_modules(program: &str) -> Option<Vec<String>> {
    let output = Command::new(program)
        .arg("-m")
        .env_clear()
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() || output.stdout.len() > 64 * 1024 {
        return None;
    }
    let text = std::str::from_utf8(&output.stdout).ok()?;
    parse_php_modules(text)
}

/// Extracts sorted distinct `rs_*` site account names from `/etc/passwd`.
pub(super) fn site_accounts_from_passwd(text: &str) -> Vec<String> {
    let mut accounts = std::collections::BTreeSet::new();
    for line in text.lines() {
        let Some(name) = line.split(':').next() else {
            continue;
        };
        if name.starts_with("rs_")
            && (4..=32).contains(&name.len())
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            accounts.insert(name.to_owned());
        }
    }
    accounts.into_iter().collect()
}

pub(super) fn site_accounts() -> Option<Vec<String>> {
    let flags = (rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::NOFOLLOW)
        .bits()
        .try_into()
        .ok()?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open("/etc/passwd")
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut text = String::new();
    file.take(256 * 1024 + 1).read_to_string(&mut text).ok()?;
    if text.len() > 256 * 1024 {
        return None;
    }
    Some(site_accounts_from_passwd(&text))
}

pub(super) fn stack_versions() -> Value {
    let mut php = Vec::new();
    let mut php_extensions = serde_json::Map::new();
    for (series, lsphp, cli) in [
        (
            "8.4",
            "/usr/local/lsws/lsphp84/bin/lsphp",
            "/usr/local/lsws/lsphp84/bin/php",
        ),
        (
            "8.3",
            "/usr/local/lsws/lsphp83/bin/lsphp",
            "/usr/local/lsws/lsphp83/bin/php",
        ),
    ] {
        if let Some(version) = command_version(lsphp, &["-v"], "PHP ") {
            php.push(version);
            if let Some(modules) = php_modules(cli) {
                php_extensions.insert(series.to_owned(), json!(modules));
            }
        }
    }
    json!({
        "openlitespeed": command_version("/usr/local/lsws/bin/lshttpd", &["-v"], "LiteSpeed/"),
        "mariadb": command_version("/usr/bin/mariadb", &["--version"], "Distrib "),
        "php": php,
        "php_extensions": php_extensions,
        // W562 / W651 / W656: Optional components (`when_installed: true` in support-matrix.json)
        // report their version only when installed; absent binaries/packages stay null.
        "powerdns": command_version(RPM, &["-q", "--qf", "%{VERSION}", "pdns"], ""),
        "nodejs": command_version("/usr/bin/node", &["--version"], "v")
            .or_else(|| command_version(RPM, &["-q", "--qf", "%{VERSION}", "nodejs"], "")),
        "bun": command_version("/usr/local/bin/bun", &["--version"], ""),
        "caddy": command_version("/usr/local/bin/caddy", &["version"], "v")
            .or_else(|| command_version("/usr/bin/caddy", &["version"], "v")),
        "postgresql": command_version("/usr/pgsql-18/bin/postgres", &["--version"], "postgres (PostgreSQL) ")
            .or_else(|| command_version(RPM, &["-q", "--qf", "%{VERSION}", "postgresql18-server"], "")),
    })
}

pub(super) fn postgresql_status() -> Value {
    let pg_isready = Path::new("/usr/pgsql-18/bin/pg_isready");
    let installed = pg_isready.is_file() || Path::new("/usr/pgsql-18/bin/postgres").is_file();
    if !installed {
        return json!({
            "installed": false,
            "ping": "not_installed",
            "listeners_beyond_loopback": 0,
        });
    }
    let output = Command::new(pg_isready)
        .args(["-h", "127.0.0.1", "-p", "5432", "-q"])
        .env_clear()
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output();
    let ping = match output {
        Ok(out) if out.status.success() => "responding",
        Ok(_) => "not_responding",
        Err(_) => "unknown",
    };
    json!({
        "installed": true,
        "ping": ping,
        "listeners_beyond_loopback": exposed_listeners_on(5432),
    })
}

pub(super) fn caddy_status() -> Value {
    let installed =
        Path::new("/usr/local/bin/caddy").is_file() || Path::new("/usr/bin/caddy").is_file();
    if !installed {
        return json!({
            "installed": false,
            "admin_port_listeners": 0,
        });
    }
    json!({
        "installed": true,
        "admin_port_listeners": listeners_on(2019),
    })
}

pub(super) fn database_status() -> Value {
    let output = Command::new("/usr/bin/mariadb-admin")
        .args(["--protocol=socket", "--socket", MARIADB_SOCKET, "ping"])
        .env_clear()
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output();
    let mut status = match output {
        Ok(output) => database_ping(true, output.status.success()),
        Err(_) => database_ping(false, false),
    };
    // W569 (W558-F1): MariaDB serves only its socket and loopback.
    status["listeners_beyond_loopback"] = json!(exposed_listeners_on(3306));
    status
}

pub(super) fn firewall_policy() -> Value {
    let Some(state) = firewall_output(&["--state"]) else {
        return unread_firewall();
    };
    let Some(zone) = firewall_output(&["--get-default-zone"]) else {
        return unread_firewall();
    };
    let Some(services) = firewall_output(&["--list-services"]) else {
        return unread_firewall();
    };
    parse_firewall(&state, &zone, &services)
}

pub(super) fn unread_ssh() -> Value {
    json!({
        "readable": false,
        "permit_root_login": null,
        "password_authentication": null,
        "pubkey_authentication": null,
        "kbd_interactive_authentication": null,
    })
}

pub(super) fn ssh_policy() -> Value {
    let output = Command::new("/usr/sbin/sshd")
        .args(["-T"])
        .env_clear()
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output();
    let Ok(output) = output else {
        return unread_ssh();
    };
    if !output.status.success() {
        return unread_ssh();
    }
    parse_sshd_effective(&String::from_utf8_lossy(&output.stdout))
}

/// A kernel SELinux label is `user:role:type:level`. The trailing NUL is
/// stripped. Anything else is not a context.
pub(super) fn parse_selinux_context(text: &str) -> Option<String> {
    let token = text.trim_matches(|character: char| character == '\0' || character.is_whitespace());
    if token.is_empty()
        || token.len() > 256
        || token.split(':').count() < 4
        || !token.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'_' | b'-' | b'.' | b',')
        })
    {
        return None;
    }
    Some(token.to_owned())
}

pub(super) fn unread_executor_selinux() -> Value {
    json!({
        "unit": EXECUTOR_UNIT,
        "readable": false,
        "context": null,
    })
}

/// `MainPID` of the lab executor, then `/proc/<pid>/attr/current`. A missing
/// unit or an unreadable label stays unread. This does not set a domain.
pub(super) fn executor_selinux() -> Value {
    let output = Command::new(SYSTEMCTL)
        .args(["show", "-p", "MainPID", "--value", EXECUTOR_UNIT])
        .env_clear()
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output();
    let Ok(output) = output else {
        return unread_executor_selinux();
    };
    if !output.status.success() {
        return unread_executor_selinux();
    }
    let pid: u32 = String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse()
        .unwrap_or(0);
    if pid == 0 {
        return unread_executor_selinux();
    }
    let Some(text) = read_small(&format!("/proc/{pid}/attr/current")) else {
        return unread_executor_selinux();
    };
    let Some(context) = parse_selinux_context(&text) else {
        return unread_executor_selinux();
    };
    json!({
        "unit": EXECUTOR_UNIT,
        "readable": true,
        "context": context,
    })
}

/// W239: chronyd's local command protocol (candm.h, version 6) `tracking`
/// request over UDP 127.0.0.1:323 — what unprivileged `chronyc tracking`
/// sends. No exec, so it works under NoNewPrivileges (running `chronyc`
/// there was denied: `nnp_transition` to `chronyc_t`). Read only.
pub(super) const CHRONY_CMD: (std::net::Ipv4Addr, u16) = (std::net::Ipv4Addr::LOCALHOST, 323);
pub(super) const REQ_TRACKING: u16 = 33;
pub(super) const RPY_TRACKING: u16 = 5;
/// chronyd answers only requests at least as long as the reply.
pub(super) const TRACKING_REQUEST_LEN: usize = 108;

pub(super) fn tracking_request(sequence: u32) -> Vec<u8> {
    let mut request = vec![0u8; TRACKING_REQUEST_LEN];
    request[0] = 6; // protocol version
    request[1] = 1; // PKT_TYPE_CMD_REQUEST
    request[4..6].copy_from_slice(&REQ_TRACKING.to_be_bytes());
    request[8..12].copy_from_slice(&sequence.to_be_bytes());
    request
}

/// chronyd's network float: 7-bit signed exponent, 25-bit signed coefficient.
pub(super) fn chrony_float(word: u32) -> f64 {
    let mut exponent = (word >> 25) as i32;
    if exponent >= 1 << 6 {
        exponent -= 1 << 7;
    }
    let mut coefficient = (word & ((1 << 25) - 1)) as i32;
    if coefficient >= 1 << 24 {
        coefficient -= 1 << 25;
    }
    f64::from(coefficient) * 2f64.powi(exponent - 25)
}

/// `current_correction` is what chronyc prints as "System time": positive
/// means the clock is slow (behind NTP, negative microseconds here).
pub(super) fn parse_tracking_reply(reply: &[u8], sequence: u32) -> Option<i64> {
    let be16 = |at: usize| u16::from_be_bytes([reply[at], reply[at + 1]]);
    if reply.len() < 72
        || reply[0] != 6
        || reply[1] != 2
        || be16(4) != REQ_TRACKING
        || be16(6) != RPY_TRACKING
        || be16(8) != 0
        || reply[16..20] != sequence.to_be_bytes()
    {
        return None;
    }
    let correction = chrony_float(u32::from_be_bytes(reply[68..72].try_into().ok()?));
    let micros = (-correction * 1e6).round();
    (micros.is_finite() && micros.abs() < 1e15).then_some(micros as i64)
}

pub(super) fn chrony_offset_us() -> Option<i64> {
    let mut seed = [0u8; 4];
    rustix::rand::getrandom(&mut seed, rustix::rand::GetRandomFlags::empty()).ok()?;
    let sequence = u32::from_be_bytes(seed);
    let socket = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).ok()?;
    socket
        .set_read_timeout(Some(std::time::Duration::from_secs(1)))
        .ok()?;
    socket.connect(CHRONY_CMD).ok()?;
    socket.send(&tracking_request(sequence)).ok()?;
    let mut reply = [0u8; 512];
    let length = socket.recv(&mut reply).ok()?;
    parse_tracking_reply(&reply[..length], sequence)
}

pub(super) fn ntp_synchronized() -> Option<bool> {
    let output = Command::new(TIMEDATECTL)
        .args(["show", "-p", "NTPSynchronized", "--value"])
        .env_clear()
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_ntp_synchronized(&String::from_utf8_lossy(&output.stdout))
}

/// `--timestamp=unix` prints `@seconds`. Some `*USec` fields are raw
/// microseconds. `n/a` and zero mean the event has not happened.
pub(super) fn systemd_unix(value: &str) -> Option<u64> {
    let text = value.trim();
    if text.is_empty() || text == "n/a" || text == "0" {
        return None;
    }
    let digits = text.strip_prefix('@').unwrap_or(text);
    let parsed: u64 = digits.parse().ok()?;
    if parsed == 0 {
        return None;
    }
    if parsed > 10_000_000_000 {
        Some(parsed / 1_000_000)
    } else {
        Some(parsed)
    }
}

/// `busctl` prints `t <microseconds>`. Zero means the timer has not fired.
pub(super) fn parse_busctl_usec(text: &str) -> Option<u64> {
    let digits = text.trim().strip_prefix("t ")?.split_whitespace().next()?;
    let usec: u64 = digits.parse().ok()?;
    if usec == 0 {
        return None;
    }
    Some(usec / 1_000_000)
}

pub(super) fn logrotate_last_trigger() -> Option<u64> {
    let output = Command::new("/usr/bin/busctl")
        .args([
            "get-property",
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1/unit/logrotate_2etimer",
            "org.freedesktop.systemd1.Timer",
            "LastTriggerUSec",
        ])
        .env_clear()
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_busctl_usec(&String::from_utf8_lossy(&output.stdout))
}

pub(super) fn unknown_unit(unit: &str) -> Value {
    json!({
        "unit": unit,
        "active": null,
        "sub": null,
        "since": null,
        "last_trigger": null,
        "selinux_context": null,
    })
}

/// SELinux label of a unit `MainPID`. Zero, a bad pid, or an unreadable
/// label stays unknown. This does not change the domain.
pub(super) fn context_for_main_pid(pid_text: Option<&str>) -> Option<String> {
    let pid: u32 = pid_text?.trim().parse().ok()?;
    if pid == 0 {
        return None;
    }
    parse_selinux_context(&read_small(&format!("/proc/{pid}/attr/current"))?)
}

/// Loaded instances of the per-site PHP pool template.
pub(super) fn site_php_units() -> Vec<String> {
    let output = Command::new(SYSTEMCTL)
        .args(["list-units", "--all", "--plain", "--no-legend", SITE_PHP])
        .env_clear()
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output();
    let Ok(output) = output else {
        return Vec::new();
    };
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .filter(|unit| {
            unit.starts_with("rustiron-site-php@")
                && unit.ends_with(".service")
                && unit
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"@-_.".contains(&b))
        })
        .take(MAX_UNITS)
        .map(str::to_owned)
        .collect()
}

pub(super) fn failed_unit_name(token: &str) -> Option<String> {
    if token.is_empty() || token.len() > 128 {
        return None;
    }
    let (name, suffix) = token.rsplit_once('.')?;
    if !matches!(
        suffix,
        "service" | "timer" | "socket" | "mount" | "path" | "target" | "scope"
    ) || name.is_empty()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"@-_.".contains(&byte))
    {
        return None;
    }
    Some(token.to_owned())
}

/// First column of `systemctl --failed --plain --no-legend`. At most 32 names.
/// `truncated` is true when another valid name was present after that.
pub(super) fn parse_failed_units(text: &str) -> (Vec<String>, bool) {
    let mut units = Vec::new();
    let mut truncated = false;
    for line in text.lines() {
        let Some(name) = line.split_whitespace().next().and_then(failed_unit_name) else {
            continue;
        };
        if units.len() == 32 {
            truncated = true;
            break;
        }
        units.push(name);
    }
    (units, truncated)
}

/// W485 (W484-F2): package names installed more than once, from
/// `rpm -qa --qf '%{NAME}.%{ARCH}\n'`. Kernels and GPG keys are installed in
/// several versions by design; any other repeat is what an interrupted
/// transaction leaves. At most 32 names, sorted.
pub(super) fn parse_duplicate_packages(text: &str) -> (Vec<String>, bool) {
    let mut seen = std::collections::BTreeMap::<&str, usize>::new();
    for line in text.lines() {
        let name = line.trim();
        let package = name.rsplit_once('.').map_or(name, |(package, _)| package);
        if name.is_empty()
            || package.starts_with("kernel")
            || package == "gpg-pubkey"
            || name.len() > 256
            || !name.bytes().all(|byte| byte.is_ascii_graphic())
        {
            continue;
        }
        *seen.entry(name).or_default() += 1;
    }
    let repeated: Vec<String> = seen
        .into_iter()
        .filter(|(_, count)| *count > 1)
        .map(|(name, _)| name.to_owned())
        .collect();
    let truncated = repeated.len() > 32;
    (repeated.into_iter().take(32).collect(), truncated)
}

pub(super) fn duplicate_packages() -> Value {
    let output = Command::new(RPM)
        .args(["-qa", "--qf", "%{NAME}.%{ARCH}\n"])
        .env_clear()
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output();
    match output {
        Ok(output) if output.status.success() => {
            let (names, truncated) =
                parse_duplicate_packages(&String::from_utf8_lossy(&output.stdout));
            json!({"readable": true, "duplicates": names, "truncated": truncated})
        }
        _ => json!({"readable": false, "duplicates": null, "truncated": false}),
    }
}

/// W466: whether a map token is a plain hostname.
pub(crate) fn hostname_token(token: &str) -> bool {
    map_hostname(token).is_some()
}

pub(super) fn map_hostname(token: &str) -> Option<String> {
    if token.is_empty()
        || token.len() > 253
        || token.starts_with(['.', '-'])
        || token.ends_with(['.', '-'])
        || token.contains("..")
        || !token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-')
    {
        return None;
    }
    Some(token.to_owned())
}

/// `map <vhost> <hostname>` lines only. Other lines are ignored.
pub(super) fn parse_ols_hosts(text: &str) -> Vec<String> {
    let mut hosts = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() != Some("map") {
            continue;
        }
        let _vhost = parts.next();
        let Some(host) = parts.next().and_then(map_hostname) else {
            continue;
        };
        if parts.next().is_some() || hosts.len() == 64 {
            continue;
        }
        hosts.push(host);
    }
    hosts
}

pub(super) fn ols_map() -> Value {
    match read_small(OLS_MAP) {
        Some(text) => json!({"readable": true, "hosts": parse_ols_hosts(&text)}),
        None => json!({"readable": false, "hosts": null}),
    }
}

pub(super) fn failed_units() -> Value {
    let output = Command::new(SYSTEMCTL)
        .args(["--failed", "--plain", "--no-legend", "--no-pager"])
        .env_clear()
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output();
    let Ok(output) = output else {
        return json!({"readable": false, "units": null, "truncated": false});
    };
    if !output.status.success() {
        return json!({"readable": false, "units": null, "truncated": false});
    }
    let (units, truncated) = parse_failed_units(&String::from_utf8_lossy(&output.stdout));
    json!({"readable": true, "units": units, "truncated": truncated})
}
