//! W852 (item 79): bounded reads of the host itself: memory, load, OS, disks, units, NTP, SSH, listeners, and the firewall.

use super::*;

pub(crate) fn read_small(path: &str) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    (text.len() <= MAX_PROC_BYTES).then_some(text)
}

pub(super) fn meminfo_bytes(text: &str, key: &str) -> Option<u64> {
    let line = text.lines().find(|line| line.starts_with(key))?;
    let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    kib.checked_mul(1024)
}

pub(super) fn loadavg(text: &str) -> Option<[f64; 3]> {
    let mut parts = text.split_whitespace().map(|part| part.parse::<f64>().ok());
    Some([parts.next()??, parts.next()??, parts.next()??])
}

pub(super) fn os_field(text: &str, key: &str) -> Option<String> {
    text.lines()
        .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
        .map(|value| value.trim_matches('"').chars().take(128).collect())
}

pub(super) fn inode_counts(total: u64, available: u64) -> (Option<u64>, Option<u64>) {
    if total == 0 || available > total {
        (None, None)
    } else {
        (Some(total), Some(available))
    }
}

pub(super) fn disk(path: &str) -> Value {
    match rustix::fs::statvfs(path) {
        Ok(stat) => {
            let (inode_total, inode_available) = inode_counts(stat.f_files, stat.f_favail);
            json!({
                "path": path,
                "total_bytes": stat.f_blocks.saturating_mul(stat.f_frsize),
                "available_bytes": stat.f_bavail.saturating_mul(stat.f_frsize),
                "inode_total": inode_total,
                "inode_available": inode_available,
            })
        }
        Err(_) => json!({
            "path": path,
            "total_bytes": null,
            "available_bytes": null,
            "inode_total": null,
            "inode_available": null,
        }),
    }
}

/// `systemctl show` output for fixed units; one `key=value` block per unit.
pub(super) fn show(units: &[&str]) -> Vec<Value> {
    if units.is_empty() {
        return Vec::new();
    }
    let output = Command::new(SYSTEMCTL)
        .args([
            "show",
            "--timestamp=unix",
            "-p",
            "Id,LoadState,ActiveState,SubState,ActiveEnterTimestamp,LastTriggerUSec,MainPID",
        ])
        .args(units)
        .env_clear()
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output();
    let Ok(output) = output else {
        return units.iter().map(|unit| unknown_unit(unit)).collect();
    };
    let text = String::from_utf8_lossy(&output.stdout);
    text.split("\n\n")
        .filter(|block| !block.trim().is_empty())
        .take(MAX_UNITS)
        .map(|block| {
            let get = |key: &str| {
                block
                    .lines()
                    .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
                    .map(str::to_owned)
            };
            let since = get("ActiveEnterTimestamp")
                .as_deref()
                .and_then(systemd_unix);
            let last_trigger = get("LastTriggerUSec").as_deref().and_then(systemd_unix);
            json!({
                "unit": get("Id"),
                "load": get("LoadState"),
                "active": get("ActiveState"),
                "sub": get("SubState"),
                "since": since,
                "last_trigger": last_trigger,
                "selinux_context": context_for_main_pid(get("MainPID").as_deref()),
            })
        })
        .collect()
}

/// `timedatectl` prints `yes` or `no`. Anything else, including a missing
/// binary, stays unknown.
pub(super) fn parse_ntp_synchronized(text: &str) -> Option<bool> {
    match text.trim() {
        "yes" => Some(true),
        "no" => Some(false),
        _ => None,
    }
}

pub(super) fn ssh_token(value: &str) -> Option<String> {
    let token = value.split_whitespace().next()?;
    if token.is_empty()
        || token.len() > 64
        || !token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return None;
    }
    Some(token.to_owned())
}

/// Effective `sshd -T` lines. Only the four fixed keys are kept. A failed
/// command, including a config the process cannot read, is not a policy.
pub(super) fn parse_sshd_effective(text: &str) -> Value {
    let mut permit_root_login = None;
    let mut password_authentication = None;
    let mut pubkey_authentication = None;
    let mut kbd_interactive_authentication = None;
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let Some(value) = parts.next().and_then(ssh_token) else {
            continue;
        };
        match key {
            "permitrootlogin" => permit_root_login = Some(value),
            "passwordauthentication" => password_authentication = Some(value),
            "pubkeyauthentication" => pubkey_authentication = Some(value),
            "kbdinteractiveauthentication" => kbd_interactive_authentication = Some(value),
            _ => {}
        }
    }
    let readable = permit_root_login.is_some()
        || password_authentication.is_some()
        || pubkey_authentication.is_some()
        || kbd_interactive_authentication.is_some();
    json!({
        "readable": readable,
        "permit_root_login": permit_root_login,
        "password_authentication": password_authentication,
        "pubkey_authentication": pubkey_authentication,
        "kbd_interactive_authentication": kbd_interactive_authentication,
    })
}

/// Count TCP listeners on `port` in a `/proc/net/tcp` table. State `0A` is
/// listen. The address is not returned.
pub(super) fn count_listeners(text: &str, port: u16) -> u64 {
    text.lines()
        .filter_map(|line| {
            let mut columns = line.split_whitespace();
            let _slot = columns.next()?;
            let local = columns.next()?;
            let _remote = columns.next()?;
            let state = columns.next()?;
            let port_hex = local.rsplit_once(':')?.1;
            let parsed_port = u16::from_str_radix(port_hex, 16).ok()?;
            let parsed_state = u8::from_str_radix(state, 16).ok()?;
            (parsed_port == port && parsed_state == 0x0A).then_some(1_u64)
        })
        .sum()
}

/// W569 (W558-F1): whether a `/proc/net/tcp{,6}` local address is loopback:
/// 127.0.0.0/8, `::1`, or `::ffff:127.0.0.0/104`. The kernel prints each
/// 32-bit word in host order (little-endian here), so 127.x.x.x ends in
/// `7F`.
pub(super) fn loopback_hex(address: &str) -> bool {
    match address.len() {
        8 => address.ends_with("7F"),
        32 => {
            address == "00000000000000000000000001000000"
                || (address.starts_with("0000000000000000FFFF0000") && address.ends_with("7F"))
        }
        _ => false,
    }
}

/// W569: listening sockets on `port` whose address is not loopback.
pub(super) fn count_exposed_listeners(text: &str, port: u16) -> u64 {
    text.lines()
        .filter_map(|line| {
            let mut columns = line.split_whitespace();
            let _slot = columns.next()?;
            let local = columns.next()?;
            let _remote = columns.next()?;
            let state = columns.next()?;
            let (address, port_hex) = local.rsplit_once(':')?;
            let parsed_port = u16::from_str_radix(port_hex, 16).ok()?;
            let parsed_state = u8::from_str_radix(state, 16).ok()?;
            (parsed_port == port && parsed_state == 0x0A && !loopback_hex(address)).then_some(1_u64)
        })
        .sum()
}

/// W569: MariaDB's TCP listeners beyond loopback, from `/proc/net/tcp` and
/// `/proc/net/tcp6`, which any account may read. `None` when unreadable.
pub(super) fn exposed_listeners_on(port: u16) -> Option<u64> {
    let mut seen = false;
    let mut total = 0u64;
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(bytes) = fs::read(path) else {
            continue;
        };
        if bytes.len() > 1024 * 1024 {
            return None;
        }
        let Ok(text) = String::from_utf8(bytes) else {
            return None;
        };
        seen = true;
        total = total.saturating_add(count_exposed_listeners(&text, port));
    }
    seen.then_some(total)
}

pub(super) fn listeners_on(port: u16) -> Option<u64> {
    let mut seen = false;
    let mut total = 0u64;
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(bytes) = fs::read(path) else {
            continue;
        };
        if bytes.len() > 1024 * 1024 {
            return None;
        }
        let Ok(text) = String::from_utf8(bytes) else {
            return None;
        };
        seen = true;
        total = total.saturating_add(count_listeners(&text, port));
    }
    seen.then_some(total)
}

pub(super) fn firewall_token(value: &str) -> Option<String> {
    if value.is_empty()
        || value.len() > 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return None;
    }
    Some(value.to_owned())
}

pub(super) fn parse_firewall(state: &str, zone: &str, services: &str) -> Value {
    let state = match state.trim() {
        "running" => "running",
        "not running" => "not running",
        _ => return unread_firewall(),
    };
    let Some(default_zone) = firewall_token(zone.trim()) else {
        return unread_firewall();
    };
    let mut names = Vec::new();
    for name in services.split_whitespace() {
        let Some(token) = firewall_token(name) else {
            return unread_firewall();
        };
        names.push(token);
        if names.len() == 32 {
            break;
        }
    }
    json!({
        "readable": true,
        "state": state,
        "default_zone": default_zone,
        "services": names,
    })
}

pub(super) fn unread_firewall() -> Value {
    json!({
        "readable": false,
        "state": null,
        "default_zone": null,
        "services": null,
    })
}

pub(super) fn firewall_output(args: &[&str]) -> Option<String> {
    let output = Command::new("/usr/bin/firewall-cmd")
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}
