//! Read-only observations used in the install blueprint and reboot gate.

use std::{collections::BTreeMap, fs, io, path::Path};

use serde::Serialize;

#[derive(Serialize)]
pub(super) struct Facts {
    pub os_id: String,
    pub version_id: String,
    is_almalinux_10: bool,
    selinux_configured: String,
    pub selinux_runtime: &'static str,
    pub selinux_reboot_needed: bool,
    pub sites_usrquota_mounted: bool,
    ssh_hardening_dropin_present: bool,
    packages: BTreeMap<&'static str, bool>,
}

impl Facts {
    pub(super) fn inspect(root: &Path) -> io::Result<Self> {
        let release = read_optional(&root.join("etc/os-release"))?;
        let get_release_field = |name| {
            release
                .lines()
                .filter_map(|line| line.strip_prefix(name))
                .next_back()
                .map(|value| value.trim().trim_matches('"'))
                .filter(|value| !value.is_empty())
                .unwrap_or("unknown")
                .to_owned()
        };
        let os_id = get_release_field("ID=");
        let version_id = get_release_field("VERSION_ID=");
        let is_almalinux_10 = os_id == "almalinux" && version_id.starts_with("10.");
        let config = read_optional(&root.join("etc/selinux/config"))?;
        let selinux_configured = config
            .lines()
            .find_map(|line| line.trim().strip_prefix("SELINUX="))
            .map_or("unknown", str::trim)
            .to_owned();
        let enforce = root.join("sys/fs/selinux/enforce");
        let selinux_runtime = if enforce.is_file() {
            if read_optional(&enforce)?.trim() == "1" {
                "enforcing"
            } else {
                "permissive"
            }
        } else {
            "disabled"
        };
        let mounts = read_optional(&root.join("proc/self/mountinfo"))?;
        let sites_usrquota_mounted = mounts.lines().any(|line| {
            let mut fields = line.split_whitespace();
            fields.nth(4) == Some("/srv/sites")
                && fields.next().is_some()
                && line.contains("usrquota")
        });
        let packages = [
            ("openlitespeed", "usr/local/lsws/bin/openlitespeed"),
            ("lsphp84", "usr/local/lsws/lsphp84/bin/lsphp"),
            ("mariadb", "usr/libexec/mariadbd"),
            ("certbot", "usr/bin/certbot"),
            ("restic", "usr/bin/restic"),
            ("firewalld", "usr/sbin/firewalld"),
            ("bun", "usr/local/bin/bun"),
            ("caddy", "usr/local/bin/caddy"),
            ("postgresql18", "usr/pgsql-18/bin/postgres"),
        ]
        .into_iter()
        .map(|(name, path)| {
            let installed = root.join(path).is_file()
                || (name == "mariadb" && root.join("usr/sbin/mariadbd").is_file());
            (name, installed)
        })
        .collect();

        Ok(Self {
            os_id,
            version_id,
            is_almalinux_10,
            selinux_configured,
            selinux_runtime,
            selinux_reboot_needed: selinux_runtime != "enforcing",
            sites_usrquota_mounted,
            ssh_hardening_dropin_present: root.join(super::templates::SSH).is_file(),
            packages,
        })
    }

    pub(super) fn postgres_installed(&self) -> bool {
        self.packages["postgresql18"]
    }
}

fn read_optional(path: &Path) -> io::Result<String> {
    if path.is_file() {
        return fs::read(path)
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .map_err(|error| {
                io::Error::new(error.kind(), format!("read {}: {error}", path.display()))
            });
    }
    Ok(String::new())
}
