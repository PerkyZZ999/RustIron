//! Apply the narrow host firewalld zone from its operator-enrolled policy.

mod live;
mod state;
#[cfg(test)]
mod tests;

use std::{
    io,
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::Args;
use serde::Deserialize;
use serde_json::Value;

use self::{
    live::{Live, Runner, System, Zone},
    state::{Disk, Snapshot, Store},
};
use crate::command::{read_bounded, regular_file, trusted_regular};

const ZONE_PATH: &str = "/etc/firewalld/zones/rustiron.xml";

#[derive(Args)]
pub(crate) struct FirewallZone {
    /// Read the enrolled firewall policy from this file.
    #[arg(long, default_value = "/etc/rustiron/policy.json")]
    policy: PathBuf,
    /// Apply a change. Without this flag, print the proposed change.
    #[arg(long)]
    apply: bool,
    /// Restore the public zone and remove the Rustiron zone.
    #[arg(long)]
    restore: bool,
    /// Check the file and running configuration for drift.
    #[arg(long, conflicts_with_all = ["apply", "restore"])]
    check: bool,
}

impl FirewallZone {
    pub(crate) fn run(&self, root: bool) -> ExitCode {
        if (self.apply || self.check || self.restore) && !root {
            super::usage_error("root inspection is required for the firewalld zone");
        }
        match self.execute() {
            Ok(true) => ExitCode::SUCCESS,
            Ok(false) => ExitCode::FAILURE,
            Err(error) => {
                eprintln!("REFUSED: {error}");
                ExitCode::FAILURE
            }
        }
    }

    fn execute(&self) -> io::Result<bool> {
        if !self.apply && !self.check && !self.restore {
            let policy = Policy::read(&self.policy, false)?;
            print!("{}", policy.render());
            println!(
                "plan: write {ZONE_PATH}, check sshd on {}/tcp, reload, set the default zone to rustiron, verify",
                policy.ssh_port
            );
            return Ok(true);
        }

        let mut live = Live(System);
        let mut files = Disk::open(self.apply)?;
        if let Some(snapshot) = files.pending()? {
            if self.restore && self.apply {
                live.require_supported_default()?;
                live.require_ssh(snapshot.ssh_port)?;
                rollback(&mut live, &mut files, &snapshot)?;
                println!(
                    "recovered: restored the previous {} zone after an interrupted change",
                    snapshot.default.as_str()
                );
                return Ok(true);
            }
            return Err(io::Error::other(
                "an interrupted firewall change needs recovery; run firewall-zone --restore --apply",
            ));
        }
        if self.restore {
            restore(&mut live, &mut files, &self.policy, self.apply)?;
            return Ok(true);
        }
        let policy = Policy::read(&self.policy, true)?;
        let file = files.zone()?;
        if self.check {
            let problems = live.drift(&policy, file.as_deref())?;
            if problems.is_empty() {
                println!("verified: the rustiron zone matches the policy");
                return Ok(true);
            }
            for problem in problems {
                println!("drift: {problem}");
            }
            return Ok(false);
        }
        apply(&mut live, &mut files, &policy, file)?;
        Ok(true)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FirewallPolicy {
    ssh_port: u16,
    dhcpv6_client: bool,
}

struct Policy {
    ssh_port: u16,
    dhcpv6: bool,
    dns: bool,
    http3: bool,
}

impl Policy {
    fn read(path: &Path, trusted: bool) -> io::Result<Self> {
        const LIMIT: usize = 16 * 1024;
        let bytes = if trusted {
            trusted_regular(path, LIMIT)?
        } else {
            read_bounded(regular_file(path)?.0, LIMIT)?
        };
        Self::parse(&bytes)
    }

    fn parse(bytes: &[u8]) -> io::Result<Self> {
        let parsed: Value = serde_json::from_slice(bytes).map_err(io::Error::other)?;
        let fields = parsed
            .as_object()
            .ok_or_else(|| io::Error::other("the host policy must be a JSON object"))?;
        let firewall = fields.get("firewall").ok_or_else(|| {
            io::Error::other(
                "the policy has no firewall section; enroll one with --firewall-ssh-port",
            )
        })?;
        let section = FirewallPolicy::deserialize(firewall).map_err(io::Error::other)?;
        if matches!(section.ssh_port, 0 | 53 | 80 | 443) {
            return Err(io::Error::other(
                "firewall.ssh_port must be a port other than 53, 80 and 443",
            ));
        }
        Ok(Self {
            ssh_port: section.ssh_port,
            dhcpv6: section.dhcpv6_client,
            dns: fields.contains_key("dns"),
            http3: fields.contains_key("caddy"),
        })
    }

    fn services(&self) -> Vec<&'static str> {
        let mut services = vec!["http", "https"];
        if self.dns {
            services.push("dns");
        }
        if self.dhcpv6 {
            services.push("dhcpv6-client");
        }
        services
    }

    fn ports(&self) -> Vec<String> {
        let mut ports = vec![format!("{}/tcp", self.ssh_port)];
        if self.http3 {
            ports.push("443/udp".to_owned());
        }
        ports.sort_unstable();
        ports
    }

    fn render(&self) -> String {
        use std::fmt::Write as _;
        // Keep the historical description so installed Python-rendered zones
        // remain byte-identical during drift checks and repeat applications.
        let mut text = concat!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<zone>\n  <short>Rustiron</short>\n",
            "  <description>Rendered by packaging/firewall-zone.py from /etc/rustiron/policy.json ",
            "(D-095). Do not edit.</description>\n",
        )
        .to_owned();
        for name in self.services() {
            writeln!(text, "  <service name=\"{name}\"/>")
                .expect("writing to a string cannot fail");
        }
        writeln!(
            text,
            "  <port protocol=\"tcp\" port=\"{}\"/>",
            self.ssh_port
        )
        .expect("writing to a string cannot fail");
        if self.http3 {
            text.push_str("  <port protocol=\"udp\" port=\"443\"/>\n");
        }
        text.push_str("</zone>\n");
        text
    }
}

fn apply(
    live: &mut Live<impl Runner>,
    files: &mut impl Store,
    policy: &Policy,
    old: Option<String>,
) -> io::Result<()> {
    let (previous, interfaces) = live.preflight(policy.ssh_port)?;
    let text = policy.render();
    if previous == Zone::Rustiron
        && old.as_deref() == Some(text.as_str())
        && live.mismatches(policy, &interfaces)?.is_empty()
    {
        println!("unchanged: the zone is applied and matches the policy");
        return Ok(());
    }
    let snapshot = Snapshot::new(previous, old, policy.ssh_port)?;
    transact(live, files, &snapshot, |live, files| {
        files.write_zone(Some(&text))?;
        println!("wrote: {ZONE_PATH}");
        live.install(Zone::Rustiron)?;
        let current = live.interfaces()?;
        if current != interfaces {
            return Err(io::Error::other(
                "routed interfaces changed while applying the zone",
            ));
        }
        let problems = live.mismatches(policy, &current)?;
        if problems.is_empty() {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "verification failed: {}",
                problems.join("; ")
            )))
        }
    })?;
    println!(
        "verified: {} in zone rustiron; allowed {} and {}",
        interfaces.join(", "),
        policy.services().join(" "),
        policy.ports().join(" ")
    );
    Ok(())
}

fn restore(
    live: &mut Live<impl Runner>,
    files: &mut impl Store,
    path: &Path,
    change: bool,
) -> io::Result<()> {
    live.require_running()?;
    let previous = live.default()?;
    let old = files.zone()?;
    if previous != "rustiron" && old.is_none() {
        println!("unchanged: the default zone is {previous} and no Rustiron zone file exists");
        return Ok(());
    }
    let previous = Zone::parse(&previous)?;
    let port = match Policy::read(path, true) {
        Ok(policy) => policy.ssh_port,
        Err(policy) => live.standard_ssh_port().map_err(|ssh| {
            io::Error::other(format!(
                "{ssh}; could not read a trusted firewall policy: {policy}"
            ))
        })?,
    };
    if !change {
        let extra = if port == 22 {
            String::new()
        } else {
            format!(" (ensuring {port}/tcp in public)")
        };
        println!("plan: set the default zone to public{extra}, remove {ZONE_PATH}, reload");
        return Ok(());
    }
    live.require_ssh(port)?;
    let snapshot = Snapshot::new(previous, old, port)?;
    transact(live, files, &snapshot, |live, files| {
        live.fallback_ssh(port)?;
        live.set_default(Zone::Public)?;
        files.write_zone(None)?;
        live.reload()?;
        live.verify_default(Zone::Public)
    })?;
    println!("restored: the default zone is public");
    Ok(())
}

fn transact<R: Runner, S: Store>(
    live: &mut Live<R>,
    files: &mut S,
    snapshot: &Snapshot,
    change: impl FnOnce(&mut Live<R>, &mut S) -> io::Result<()>,
) -> io::Result<()> {
    files.begin(snapshot)?;
    match change(live, files) {
        Ok(()) => files.finish(),
        Err(error) => match rollback(live, files, snapshot) {
            Ok(()) => Err(io::Error::other(format!(
                "{error}; restored previous {} zone",
                snapshot.default.as_str()
            ))),
            Err(rollback) => Err(io::Error::other(format!(
                "{error}; rollback incomplete: {rollback}; recovery record kept"
            ))),
        },
    }
}

fn rollback(
    live: &mut Live<impl Runner>,
    files: &mut impl Store,
    snapshot: &Snapshot,
) -> io::Result<()> {
    if snapshot.default == Zone::Public {
        live.fallback_ssh(snapshot.ssh_port)?;
        live.set_default(Zone::Public)?;
    }
    files.write_zone(snapshot.xml.as_deref())?;
    if snapshot.xml.is_some() {
        live.relabel()?;
    }
    live.reload()?;
    if snapshot.default == Zone::Rustiron {
        live.set_default(Zone::Rustiron)?;
    }
    live.verify_default(snapshot.default)?;
    files.finish()
}
