//! Read-only host setup planning and explicit, bounded application.

mod apply;
mod config;
mod inspection;
mod plan;
mod templates;

use std::{
    io::{self, Write},
    path::{Component, Path, PathBuf},
    process::ExitCode,
};

use clap::Args;
use serde_json::json;

use self::{config::Config, inspection::Facts};

#[derive(Args)]
pub(crate) struct Wizard {
    /// Prompt for host settings before producing the blueprint.
    #[arg(long)]
    interactive: bool,
    /// Write the host-preparation files described in the plan.
    #[arg(long, conflicts_with = "plan")]
    apply: bool,
    /// Inspect and print the blueprint without writing files (default).
    #[arg(long)]
    plan: bool,
    /// Emit the blueprint and apply result as JSON.
    #[arg(long)]
    json: bool,
    /// Inspect a fixture root instead of the running host.
    #[arg(long, default_value = "/")]
    root: PathBuf,
    #[arg(long)]
    no_console: bool,
    #[arg(long)]
    no_dhcpv6_client: bool,
    #[command(flatten)]
    config: Config,
}

impl Wizard {
    pub(crate) fn run(self, root_user: bool) -> ExitCode {
        match self.execute(root_user) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("REFUSED {error}");
                ExitCode::FAILURE
            }
        }
    }

    fn execute(mut self, root_user: bool) -> io::Result<()> {
        let root = std::path::absolute(&self.root)?;
        if root.components().any(|part| part == Component::ParentDir) {
            return Err(io::Error::other(
                "wizard root must have no parent traversal",
            ));
        }
        if self.apply && root == Path::new("/") && !root_user {
            return Err(io::Error::other("--apply on / requires root:root"));
        }
        self.config.enable_console = !self.no_console;
        self.config.dhcpv6_client = !self.no_dhcpv6_client;
        if self.interactive {
            self.config
                .prompt(&mut io::stdin().lock(), &mut io::stderr().lock())?;
        }
        self.config.validate()?;
        let facts = Facts::inspect(&root)?;
        let plan = plan::build(&self.config, &facts);
        if self.apply {
            let outcome = apply::run(&root, &self.config, &facts, |line| {
                if !self.json {
                    println!("{line}");
                }
            })?;
            if self.json {
                write_json(&json!({"plan": plan, "apply_result": outcome}))?;
            }
        } else if self.json {
            write_json(&plan)?;
        } else {
            let mut output = io::stdout().lock();
            writeln!(
                output,
                "RustIron Installation Blueprint — host={} ({})",
                self.config.host_id, self.config.public_ipv4
            )?;
            writeln!(
                output,
                "OS={} {} | SELinux={} | /srv/sites usrquota={}",
                facts.os_id, facts.version_id, facts.selinux_runtime, facts.sites_usrquota_mounted
            )?;
            writeln!(
                output,
                "Mode: dry-run plan (no changes written; pass --apply to write host-prep files)\n"
            )?;
            if let Some(steps) = plan["steps"].as_array() {
                for (index, step) in steps.iter().enumerate() {
                    writeln!(
                        output,
                        "{}. {} [{}]",
                        index + 1,
                        step["title"].as_str().unwrap_or_default(),
                        step["id"].as_str().unwrap_or_default()
                    )?;
                    for (field, marker) in [("commands", "$"), ("notes", "!")] {
                        for line in step[field]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(serde_json::Value::as_str)
                        {
                            writeln!(output, "   {marker} {line}")?;
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

fn write_json(value: &serde_json::Value) -> io::Result<()> {
    let mut output = io::stdout().lock();
    serde_json::to_writer_pretty(&mut output, value)?;
    writeln!(output)
}
