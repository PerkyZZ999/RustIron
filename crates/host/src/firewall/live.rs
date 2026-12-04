//! Inspect and change firewalld through fixed system programs and scoped arguments.

use std::{
    collections::BTreeSet,
    fs::File,
    io::{self, Seek},
    net::IpAddr,
    time::Duration,
};

use rustix::fs::{MemfdFlags, memfd_create};
use serde::{Deserialize, Serialize};

use super::{Policy, ZONE_PATH};
use crate::command::{fixed_command, read_bounded, wait};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Zone {
    Public,
    Rustiron,
}

impl Zone {
    pub(super) fn parse(name: &str) -> io::Result<Self> {
        match name {
            "public" => Ok(Self::Public),
            "rustiron" => Ok(Self::Rustiron),
            _ => Err(io::Error::other(format!(
                "the default zone is '{name}', not 'public' or 'rustiron'"
            ))),
        }
    }

    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Rustiron => "rustiron",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Tool {
    Cmd,
    Ip,
    Ss,
    Restorecon,
}

impl Tool {
    fn path(self) -> &'static str {
        match self {
            Self::Cmd => "/usr/bin/firewall-cmd",
            Self::Ip => "/usr/sbin/ip",
            Self::Ss => "/usr/sbin/ss",
            Self::Restorecon => "/usr/sbin/restorecon",
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Cmd => "firewall-cmd",
            Self::Ip => "ip",
            Self::Ss => "ss",
            Self::Restorecon => "restorecon",
        }
    }
}

pub(super) struct Response {
    pub(super) code: Option<i32>,
    pub(super) stdout: String,
    pub(super) stderr: String,
}

impl Response {
    fn checked(self, tool: Tool, args: &[&str]) -> io::Result<String> {
        if self.code == Some(0) {
            return Ok(self.stdout.trim().to_owned());
        }
        let details = if self.stderr.trim().is_empty() {
            self.stdout.trim()
        } else {
            self.stderr.trim()
        };
        Err(io::Error::other(format!(
            "{} {} failed ({:?}): {details}",
            tool.name(),
            args.join(" "),
            self.code
        )))
    }
}

pub(super) trait Runner {
    fn run(&mut self, tool: Tool, args: &[&str]) -> io::Result<Response>;
}

pub(super) struct System;

impl Runner for System {
    fn run(&mut self, tool: Tool, args: &[&str]) -> io::Result<Response> {
        let mut output = File::from(memfd_create(
            "rustiron-firewall-output",
            MemfdFlags::CLOEXEC,
        )?);
        let mut errors = File::from(memfd_create(
            "rustiron-firewall-errors",
            MemfdFlags::CLOEXEC,
        )?);
        let mut child = fixed_command(tool.path())
            .args(args)
            .stdout(output.try_clone()?)
            .stderr(errors.try_clone()?)
            .spawn()?;
        let code = wait(&mut child, Duration::from_secs(60))?.code();
        output.rewind()?;
        errors.rewind()?;
        Ok(Response {
            code,
            stdout: String::from_utf8(read_bounded(output, 1024 * 1024)?)
                .map_err(io::Error::other)?,
            stderr: String::from_utf8_lossy(&read_bounded(errors, 16 * 1024)?).into_owned(),
        })
    }
}

pub(super) struct Live<R>(pub(super) R);

impl<R: Runner> Live<R> {
    pub(super) fn interfaces(&mut self) -> io::Result<Vec<String>> {
        #[derive(Deserialize)]
        struct Route {
            dev: Option<String>,
        }
        let mut interfaces = BTreeSet::new();
        for protocol in ["-4", "-6"] {
            let args = ["-j", protocol, "route", "show", "default"];
            let stdout = self.0.run(Tool::Ip, &args)?.checked(Tool::Ip, &args)?;
            let routes: Vec<Route> = serde_json::from_str(&stdout).map_err(io::Error::other)?;
            for name in routes.into_iter().filter_map(|route| route.dev) {
                if name.is_empty()
                    || name.len() > 15
                    || !name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"_.-:".contains(&byte))
                {
                    return Err(io::Error::other(
                        "unexpected interface name in the default routes",
                    ));
                }
                interfaces.insert(name);
            }
        }
        if interfaces.is_empty() {
            return Err(io::Error::other("no interface holds a default route"));
        }
        Ok(interfaces.into_iter().collect())
    }

    pub(super) fn require_running(&mut self) -> io::Result<()> {
        if self.query(&["--state"])? != "running" {
            return Err(io::Error::other("firewalld is not running"));
        }
        Ok(())
    }

    pub(super) fn default(&mut self) -> io::Result<String> {
        self.query(&["--get-default-zone"])
    }

    pub(super) fn require_supported_default(&mut self) -> io::Result<Zone> {
        self.require_running()?;
        Zone::parse(&self.default()?)
    }

    pub(super) fn require_ssh(&mut self, port: u16) -> io::Result<()> {
        if !self.ssh_ports()?.contains(&port) {
            return Err(io::Error::other(format!(
                "sshd does not listen on TCP port {port} on a non-loopback address"
            )));
        }
        Ok(())
    }

    pub(super) fn standard_ssh_port(&mut self) -> io::Result<u16> {
        if self.ssh_ports()? != BTreeSet::from([22]) {
            return Err(io::Error::other(
                "a policy naming the active SSH port is required to restore the public zone",
            ));
        }
        Ok(22)
    }

    fn ssh_ports(&mut self) -> io::Result<BTreeSet<u16>> {
        let args = ["-Htlnp"];
        let stdout = self.0.run(Tool::Ss, &args)?.checked(Tool::Ss, &args)?;
        Ok(ssh_listeners(&stdout))
    }

    pub(super) fn preflight(&mut self, port: u16) -> io::Result<(Zone, Vec<String>)> {
        let default = self.require_supported_default()?;
        let interfaces = self.interfaces()?;
        for name in &interfaces {
            let option = format!("--get-zone-of-interface={name}");
            let args = ["--permanent", &option];
            let bound = self.0.run(Tool::Cmd, &args)?;
            let diagnostic = (bound.stdout.trim(), bound.stderr.trim());
            if bound.code == Some(2) && matches!(diagnostic, ("no zone", "") | ("", "no zone")) {
                continue;
            }
            let zone = bound.checked(Tool::Cmd, &args)?;
            if !matches!(zone.as_str(), "" | "no zone" | "rustiron") {
                return Err(io::Error::other(format!(
                    "{name} is bound to zone '{zone}' permanently"
                )));
            }
        }
        self.require_ssh(port)?;
        Ok((default, interfaces))
    }

    pub(super) fn drift(&mut self, policy: &Policy, file: Option<&str>) -> io::Result<Vec<String>> {
        self.require_running()?;
        let mut problems = Vec::new();
        match file {
            None => problems.push(format!("{ZONE_PATH} is missing")),
            Some(found) if found != policy.render() => problems.push(format!(
                "{ZONE_PATH} differs from the zone the policy renders"
            )),
            _ => (),
        }
        if !self
            .query(&["--get-zones"])?
            .split_whitespace()
            .any(|zone| zone == "rustiron")
        {
            problems.push("firewalld has no rustiron zone loaded".to_owned());
            problems.push(format!("the default zone is {}", self.default()?));
            return Ok(problems);
        }
        let interfaces = self.interfaces()?;
        problems.extend(self.mismatches(policy, &interfaces)?);
        Ok(problems)
    }

    pub(super) fn mismatches(
        &mut self,
        policy: &Policy,
        interfaces: &[String],
    ) -> io::Result<Vec<String>> {
        let mut problems = Vec::new();
        if self.default()? != "rustiron" {
            problems.push("the default zone is not rustiron".to_owned());
        }
        for name in interfaces {
            let zone = self.query(&[&format!("--get-zone-of-interface={name}")])?;
            if zone != "rustiron" {
                problems.push(format!("{name} is in zone {zone}"));
            }
        }
        let mut services = policy.services();
        services.sort_unstable();
        for (option, expected) in [
            ("--list-services", services.join(" ")),
            ("--list-ports", policy.ports().join(" ")),
            ("--list-protocols", String::new()),
            ("--list-source-ports", String::new()),
            ("--list-forward-ports", String::new()),
            ("--list-rich-rules", String::new()),
            ("--list-sources", String::new()),
            ("--list-icmp-blocks", String::new()),
        ] {
            let raw = self.query(&["--zone=rustiron", option])?;
            let mut values: Vec<_> = raw.split_whitespace().collect();
            values.sort_unstable();
            let found = values.join(" ");
            if expected != found {
                problems.push(format!("{option} is '{found}', expected '{expected}'"));
            }
        }
        let args = ["--zone=rustiron", "--query-masquerade"];
        let masquerade = self.0.run(Tool::Cmd, &args)?;
        match (masquerade.code, masquerade.stdout.trim()) {
            (Some(1), "no") if masquerade.stderr.trim().is_empty() => (),
            (Some(0), "yes") => problems.push("masquerade is on".to_owned()),
            _ => {
                return Err(io::Error::other(
                    "firewalld did not report the masquerade state",
                ));
            }
        }
        Ok(problems)
    }

    pub(super) fn fallback_ssh(&mut self, port: u16) -> io::Result<()> {
        let rule = format!("{port}/tcp");
        let add = format!("--add-port={rule}");
        for permanent in [true, false] {
            let mut args = Vec::new();
            if permanent {
                args.push("--permanent");
            }
            args.push("--zone=public");
            let mut query = args.clone();
            query.push("--list-ports");
            if self
                .query(&query)?
                .split_whitespace()
                .any(|entry| entry == rule)
            {
                continue;
            }
            if port == 22 {
                query.pop();
                query.push("--list-services");
                if self
                    .query(&query)?
                    .split_whitespace()
                    .any(|service| service == "ssh")
                {
                    continue;
                }
            }
            args.push(&add);
            self.step(Tool::Cmd, &args)?;
        }
        Ok(())
    }

    pub(super) fn set_default(&mut self, zone: Zone) -> io::Result<()> {
        self.step(
            Tool::Cmd,
            &[&format!("--set-default-zone={}", zone.as_str())],
        )
    }

    pub(super) fn verify_default(&mut self, zone: Zone) -> io::Result<()> {
        let current = self.default()?;
        if current != zone.as_str() {
            return Err(io::Error::other(format!(
                "the default zone is {current}, expected {}",
                zone.as_str()
            )));
        }
        Ok(())
    }

    pub(super) fn relabel(&mut self) -> io::Result<()> {
        self.step(Tool::Restorecon, &[ZONE_PATH])
    }
    pub(super) fn reload(&mut self) -> io::Result<()> {
        self.step(Tool::Cmd, &["--reload"])
    }

    pub(super) fn install(&mut self, zone: Zone) -> io::Result<()> {
        self.relabel()?;
        self.step(Tool::Cmd, &["--check-config"])?;
        self.reload()?;
        self.set_default(zone)
    }

    fn query(&mut self, args: &[&str]) -> io::Result<String> {
        self.0.run(Tool::Cmd, args)?.checked(Tool::Cmd, args)
    }

    fn step(&mut self, tool: Tool, args: &[&str]) -> io::Result<()> {
        self.0.run(tool, args)?.checked(tool, args)?;
        println!("ran: {} {}", tool.name(), args.join(" "));
        Ok(())
    }
}

fn ssh_listeners(stdout: &str) -> BTreeSet<u16> {
    stdout
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            if fields.next()? != "LISTEN" {
                return None;
            }
            let (address, port) = fields.nth(2)?.rsplit_once(':')?;
            let address = address.trim_start_matches('[').trim_end_matches(']');
            if address != "*" && !address.parse::<IpAddr>().is_ok_and(|ip| !ip.is_loopback()) {
                return None;
            }
            let process = fields.nth(1)?;
            if process.contains("(\"sshd\",") || process.contains("(\"sshd-session\",") {
                return port.parse().ok();
            }
            None
        })
        .collect()
}
