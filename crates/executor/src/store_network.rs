//! W315/W317 (B01/B09): launch the product repository identity worker only
//! inside the verified loopback-only store namespace.
//!
//! Fixed host units, outside the executor, create the named network namespace
//! with the enrolled endpoint address on `lo`, load one nftables table into
//! it, and bind the store relay's listener inside it. The relay
//! (`systemd-socket-proxyd`, W316) forwards each connection from the host
//! namespace to the same endpoint; TLS stays end to end.
//!
//! Before each launch the executor checks that the host endpoint file names
//! the enrolled endpoint address and port, that the name is a namespace
//! handle in a root-owned directory, that the namespace has only `lo` with
//! the endpoint local on it, that its whole ruleset is exactly the endpoint
//! table, and that one listener is bound on the enrolled port (443 by
//! default, W352) in this namespace. Only then does PID 1
//! start the worker there, in the capture domain at the site's level, with
//! the four credential copies. Any observed difference refuses the launch.
//!
//! These checks observe; they do not make the namespace safe against a later
//! change by root. The serving firewall and host routing stay untouched.

use std::{
    net::{Ipv4Addr, SocketAddrV4},
    path::Path,
};

use rustiron_contracts::{
    Id,
    approval::{ProductBackupPolicy, Sha256Digest, SiteId},
};
use rustix::fs::{self, FileType};

use crate::{
    ExecutorError, TrustAnchor, capture,
    durable::repository_preflight::{self, StoreIdentity},
    files, layout, provision,
    retention_evidence::WrittenIndexes,
};

mod restore;
mod snapshots;
mod worker;

// W851: items moved into the phase modules keep their `store_network::` paths.
#[cfg(test)]
use restore::parse_restore_size;
use restore::{Job, RESTORE_MEMORY_HIGH, launch, namespace_read};
pub use restore::{
    check_lock, check_repository, check_structure, clone_restore, clone_restore_size,
    probe_restore, probe_restore_size, site_restore, site_restore_size,
};
use snapshots::verify_store;
pub use snapshots::{
    WriteFailure, WrittenSnapshot, find_tagged_snapshot, snapshot_manifest, write_app_snapshot,
    write_app_snapshot_for_db, write_snapshot,
};
#[cfg(test)]
use snapshots::{parse_tag_result, parse_write_result};
pub use worker::{WorkerAction, worker_arguments};

const SYSTEMD_RUN: &str = "/usr/bin/systemd-run";
const NFT: &str = "/usr/sbin/nft";
const IP: &str = "/usr/sbin/ip";
const SS: &str = "/usr/sbin/ss";
/// Host endpoint file in the policy directory. The store units read it as
/// `EnvironmentFile=`; the executor requires it to name the enrolled endpoint.
pub const STORE_NETWORK_FILE: &str = "store-network.env";
/// Read bound of the endpoint file; the longest valid file is 66 bytes.
const MAX_NETWORK_FILE_BYTES: usize = 128;
/// `NSFS_MAGIC` from `linux/magic.h`: the namespace filesystem.
const NSFS_MAGIC: u64 = 0x6e73_6673;
/// The worker allows its restic child 15 s; this bounds the whole unit.
const WORKER_RUNTIME_SECS: u64 = 30;
const _: () = assert!(WORKER_RUNTIME_SECS + 15 <= provision::COMMAND_TIMEOUT.as_secs());
/// W356: the snapshot write (its restic child gets 90 s) and the manifest
/// walk. Like the lab capture unit (100 s), with the same 5 s stop bound.
const WRITE_RUNTIME_SECS: u64 = 100;
const _: () = assert!(WRITE_RUNTIME_SECS + 5 + 10 <= provision::COMMAND_TIMEOUT.as_secs());
/// The manifest worker's stdout bound, as the lab capture unit's (W203).
const MAX_MANIFEST_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
/// The snapshot write's one result line, including its reported index keys.
const MAX_WRITE_OUTPUT_BYTES: usize = 256 + WrittenIndexes::MAX_BYTES;

/// Exact `nft -s list ruleset` text of the store namespace for one endpoint
/// (nftables 1.1.5 on the AlmaLinux 10 profile). One table, one output
/// chain, default drop, the endpoint flow and the relay listener's replies.
pub fn expected_ruleset(endpoint: SocketAddrV4) -> String {
    let (address, port) = (endpoint.ip(), endpoint.port());
    format!(
        "table inet rustiron_store {{\n\tchain output {{\n\t\ttype filter hook output priority filter; policy drop;\n\t\tip daddr {address} tcp dport {port} accept\n\t\tip saddr {address} tcp sport {port} accept\n\t}}\n}}\n"
    )
}

/// Exact content of the host endpoint file for one endpoint: the enrolled
/// IPv4 address and TCP port (W352), in this order and nothing else.
pub fn expected_network_file(endpoint: SocketAddrV4) -> String {
    format!(
        "RUSTIRON_STORE_ENDPOINT={}\nRUSTIRON_STORE_PORT={}\n",
        endpoint.ip(),
        endpoint.port()
    )
}

/// Refuses any ruleset other than the exact endpoint-only table.
pub fn check_ruleset(observed: &str, endpoint: SocketAddrV4) -> Result<(), ExecutorError> {
    if observed == expected_ruleset(endpoint) {
        Ok(())
    } else {
        Err(ExecutorError::PreconditionChanged)
    }
}

/// Checks `ip -4 -o route get ENDPOINT` output from inside the namespace:
/// the endpoint is a local address on `lo`, so the only way out is the relay.
pub fn check_route(observed: &str, endpoint: Ipv4Addr) -> Result<(), ExecutorError> {
    let words: Vec<&str> = observed.split_whitespace().collect();
    let address = endpoint.to_string();
    if words.len() >= 4 && words[..4] == ["local", address.as_str(), "dev", "lo"] {
        Ok(())
    } else {
        Err(ExecutorError::PreconditionChanged)
    }
}

/// Checks `ip -o link show` output from inside the namespace: `lo` and no
/// other link, so no veth, tunnel or moved device gives a second path.
pub fn check_links(observed: &str) -> Result<(), ExecutorError> {
    let lines: Vec<&str> = observed.lines().collect();
    match lines.as_slice() {
        [only] if only.split_whitespace().nth(1) == Some("lo:") => Ok(()),
        _ => Err(ExecutorError::PreconditionChanged),
    }
}

/// Checks `ss -Hltn` output from inside the namespace: exactly one TCP
/// listener, on IPv4 port `port`. A namespace replaced after the relay
/// socket started has none (W316), so the launch is refused.
pub fn check_listener(observed: &str, port: u16) -> Result<(), ExecutorError> {
    let lines: Vec<&str> = observed.lines().collect();
    let [only] = lines.as_slice() else {
        return Err(ExecutorError::PreconditionChanged);
    };
    let words: Vec<&str> = only.split_whitespace().collect();
    if words.first() == Some(&"LISTEN") && words.get(3) == Some(&format!("0.0.0.0:{port}").as_str())
    {
        Ok(())
    } else {
        Err(ExecutorError::PreconditionChanged)
    }
}

/// Checks that `path` is a namespace handle owned by `owner` in a directory
/// owned by `owner` that no group or other user can write.
pub fn check_namespace(path: &Path, owner: u32) -> Result<(), ExecutorError> {
    let parent = path.parent().ok_or(ExecutorError::AccessDenied)?;
    let directory = fs::lstat(parent).map_err(|_| ExecutorError::PreconditionChanged)?;
    if FileType::from_raw_mode(directory.st_mode) != FileType::Directory
        || directory.st_uid != owner
        || directory.st_mode & 0o022 != 0
    {
        return Err(ExecutorError::AccessDenied);
    }
    // `lstat` reports the mounted namespace inode, never a symbolic link.
    let handle = fs::lstat(path).map_err(|_| ExecutorError::PreconditionChanged)?;
    let filesystem = fs::statfs(path).map_err(|_| ExecutorError::PreconditionChanged)?;
    if FileType::from_raw_mode(handle.st_mode) == FileType::Symlink
        || handle.st_uid != owner
        || u64::try_from(filesystem.f_type) != Ok(NSFS_MAGIC)
    {
        return Err(ExecutorError::PreconditionChanged);
    }
    Ok(())
}

/// `systemd-run` arguments for one fixed read inside the store namespace.
/// The reader keeps only `CAP_NET_ADMIN` (nft needs it to list) and netlink.
/// It omits `NoNewPrivileges=`: on the guest that blocked PID 1's policy
/// transition into the tools' own domains (`iptables_t`, `ifconfig_t`), and
/// the transition is what confines them (W315 first probe).
///
/// PID 1 writes the reader's stdout to `output` in the admin helper's
/// runtime directory. `--pipe` is not used: it passes the caller's pipes to
/// PID 1 over D-Bus, and the broker may not write to a pipe of the helper
/// domain (W318).
fn namespace_read_arguments(unit: &str, output: &str, command: &[&str]) -> Vec<String> {
    let properties = [
        format!("NetworkNamespacePath={}", layout::STORE_NETNS),
        "CapabilityBoundingSet=CAP_NET_ADMIN".to_owned(),
        "RestrictAddressFamilies=AF_NETLINK".to_owned(),
        "IPAddressDeny=any".to_owned(),
        "ProtectSystem=strict".to_owned(),
        "ProtectHome=yes".to_owned(),
        "PrivateTmp=yes".to_owned(),
        "PrivateDevices=yes".to_owned(),
        "RuntimeMaxSec=10".to_owned(),
        format!("StandardOutput=truncate:{output}"),
    ];
    let mut args = vec![
        "--unit".to_owned(),
        unit.to_owned(),
        "--wait".to_owned(),
        "--quiet".to_owned(),
        "--collect".to_owned(),
    ];
    for property in properties {
        args.extend(["--property".to_owned(), property]);
    }
    args.push("--".to_owned());
    args.extend(command.iter().map(|value| (*value).to_owned()));
    args
}

/// A site's MCS level: `s0:cN` or `s0:cN,cM` with category numbers below 1024.
fn valid_level(level: &str) -> bool {
    let Some(categories) = level.strip_prefix("s0:") else {
        return false;
    };
    let parts: Vec<&str> = categories.split(',').collect();
    (1..=2).contains(&parts.len())
        && parts.iter().all(|part| {
            part.strip_prefix('c').is_some_and(|number| {
                (1..=4).contains(&number.len())
                    && number.bytes().all(|byte| byte.is_ascii_digit())
                    && (number == "0" || !number.starts_with('0'))
                    && number.parse::<u16>().is_ok_and(|value| value < 1024)
            })
        })
}

/// `systemd-run` arguments for the repository identity worker. The worker
/// runs as the site account in the capture domain inside the store
/// namespace, with only the four credential copies and no other secrets.
pub fn repository_check_arguments(
    unit: &str,
    site: &SiteId,
    level: &str,
    policy_digest: &Sha256Digest,
    endpoint: SocketAddrV4,
    credentials: &[String; 4],
) -> Result<Vec<String>, ExecutorError> {
    worker_arguments(
        unit,
        site,
        level,
        policy_digest,
        endpoint,
        credentials,
        WorkerAction::RepositoryId,
    )
}

#[cfg(test)]
mod tests;
