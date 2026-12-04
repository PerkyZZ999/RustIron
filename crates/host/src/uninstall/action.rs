//! Ordered removal steps shared by the preview and execution.

use std::fmt::{self, Display, Formatter};

use serde::Serialize;

use crate::{conflicts::OLS_PARENT, install::INSTALL_RECORD};

#[derive(Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub(super) enum Action {
    CreateArchive {
        path: String,
    },
    StopOls {
        ports: Vec<u16>,
    },
    StopAndDisable {
        units: Vec<String>,
    },
    SaveSelinux,
    UnpinParent,
    CopyVhost {
        account: String,
        sha256: String,
        uid: u32,
        gid: u32,
        mode: u32,
        leaf_sha256: Option<String>,
    },
    InstallParent {
        sha256: String,
        uid: u32,
        gid: u32,
        mode: u32,
        selinux_type: Option<String>,
        standalone_config: Option<String>,
    },
    RelabelParent,
    CopyInstallRecord {
        destination: String,
    },
    ArchiveEvidence {
        path: String,
        destination: String,
        excluded_credentials: Vec<&'static str>,
    },
    DeleteEvidence {
        path: String,
    },
    RemovePayload {
        path: String,
        sha256: String,
    },
    RemoveDirectory {
        path: String,
    },
    CleanRuntime,
    DeletePort {
        kind: String,
        protocol: String,
        port: String,
    },
    RemoveModules {
        modules: Vec<String>,
    },
    Relabel {
        path: String,
        recursive: bool,
    },
    DeleteUser {
        name: String,
    },
    DeleteGroup {
        name: String,
    },
    UnmaskCertbot,
    DaemonReload,
    VerifyOlsUnit,
    StartAndProbeOls {
        accounts: Vec<String>,
        listener: String,
        address: String,
    },
    ReduceRecord {
        payload: Vec<String>,
        modules: Vec<&'static str>,
    },
    SealArchive {
        path: String,
    },
}

impl Display for Action {
    fn fmt(&self, out: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::CreateArchive { path } => write!(out, "MKDIR /{path} mode 0700"),
            Self::StopOls { ports } => {
                let names = ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                let ports = if names.is_empty() { "none" } else { &names };
                write!(
                    out,
                    "STOP lshttpd.service, then wait until no listener uses port {ports}"
                )
            }
            Self::StopAndDisable { units } => write!(out, "STOP and DISABLE {}", units.join(" ")),
            Self::SaveSelinux => {
                out.write_str("SAVE selinux-local-ports.txt and selinux-local-fcontexts.txt")
            }
            Self::UnpinParent => write!(out, "UNPIN /{OLS_PARENT} (keep the Rustiron parent)"),
            Self::CopyVhost {
                account,
                sha256,
                uid,
                gid,
                mode,
                leaf_sha256,
            } => {
                write!(
                    out,
                    "COPY /etc/rustiron-ejected/{account}/vhost.conf -> /usr/local/lsws/conf/vhosts/{account}/vhconf.conf sha256={sha256} owner {uid}:{gid} mode {mode:04o}"
                )?;
                if let Some(leaf) = leaf_sha256 {
                    write!(out, " with certificate leaf sha256={leaf}")?;
                }
                Ok(())
            }
            Self::InstallParent {
                sha256,
                uid,
                gid,
                mode,
                selinux_type,
                standalone_config,
            } => {
                let kind = selinux_type.as_deref().unwrap_or("unrecorded");
                if let Some(config) = standalone_config {
                    writeln!(
                        out,
                        "WRITE /{OLS_PARENT} (standalone parent sha256={sha256} owner {uid}:{gid} mode {mode:04o} type {kind})"
                    )?;
                    for line in config.lines() {
                        writeln!(out, "  | {line}")?;
                    }
                    out.write_str("  Report the OLS configuration test")
                } else {
                    write!(
                        out,
                        "RESTORE /{OLS_PARENT} from /var/lib/rustiron/ols-package/httpd_config.conf sha256={sha256} owner {uid}:{gid} mode {mode:04o} type {kind}, then report the OLS configuration test"
                    )
                }
            }
            Self::RelabelParent => write!(
                out,
                "RESTORECON -F /{OLS_PARENT} (the parent already holds the selected bytes)"
            ),
            Self::CopyInstallRecord { destination } => {
                write!(
                    out,
                    "COPY /{INSTALL_RECORD} -> /{destination}/{INSTALL_RECORD}"
                )
            }
            Self::ArchiveEvidence {
                path,
                destination,
                excluded_credentials,
            } => {
                for credential in excluded_credentials {
                    writeln!(
                        out,
                        "DELETE /{credential} (credential excluded from the archive)"
                    )?;
                }
                write!(out, "ARCHIVE /{path} -> /{destination}/{path}")
            }
            Self::DeleteEvidence { path } => write!(out, "DELETE /{path} (--destroy-evidence)"),
            Self::RemovePayload { path, sha256 } => write!(out, "REMOVE /{path} sha256={sha256}"),
            Self::RemoveDirectory { path } => write!(out, "RMDIR /{path}"),
            Self::CleanRuntime => {
                out.write_str("CLEAN /run/rustiron-sites and /run/rustiron-check-site-sandbox.lock")
            }
            Self::DeletePort {
                kind,
                protocol,
                port,
            } => write!(out, "SEMANAGE delete port {kind} {protocol} {port}"),
            Self::RemoveModules { modules } => write!(out, "SEMODULE remove {}", modules.join(" ")),
            Self::Relabel { path, recursive } => {
                let option = if *recursive { " -R" } else { "" };
                write!(out, "RESTORECON{option} /{path}")
            }
            Self::DeleteUser { name } => write!(out, "USERDEL {name}"),
            Self::DeleteGroup { name } => write!(out, "GROUPDEL {name}"),
            Self::UnmaskCertbot => out.write_str(
                "UNMASK certbot-renew.timer (back to the package state, not started now)",
            ),
            Self::DaemonReload => out.write_str("DAEMON-RELOAD"),
            Self::VerifyOlsUnit => {
                out.write_str("CHECK lshttpd.service is the package unit with no drop-in")
            }
            Self::StartAndProbeOls {
                accounts,
                listener,
                address,
            } => write!(
                out,
                "START lshttpd.service, then probe {} through listener {listener} on {address}",
                accounts.join(" ")
            ),
            Self::ReduceRecord { payload, modules } => write!(
                out,
                "RECORD /{INSTALL_RECORD} (what stays: {} files, modules {})",
                payload.len(),
                modules.join(" ")
            ),
            Self::SealArchive { path } => write!(out, "MANIFEST /{path}/MANIFEST and METADATA"),
        }
    }
}
