//! Configure and inspect Rustiron's per-site outbound Postfix relay.

mod effects;
mod files;
mod plan;

use std::{io, process::ExitCode};

use clap::{Args, Subcommand};

use self::plan::Account;

#[derive(Args)]
pub(crate) struct MailRelay {
    #[command(subcommand)]
    command: Operation,
}

#[derive(Subcommand)]
enum Operation {
    /// Configure dedicated host Postfix for local discard or an authenticated smarthost.
    ConfigureHost {
        #[arg(
            long,
            required_unless_present = "relay_host",
            conflicts_with = "relay_host"
        )]
        lab_discard: bool,
        #[arg(long, value_parser = plan::dns_name)]
        relay_host: Option<String>,
        #[arg(long, default_value_t = 587, value_parser = clap::value_parser!(u16).range(1..))]
        relay_port: u16,
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u16).range(1..=600))]
        rate_limit: u16,
        #[arg(long)]
        apply: bool,
    },
    /// Provision one site's private, sender-restricted SMTP socket.
    EnableSite {
        #[arg(long, value_parser = Account::parse)]
        account: Account,
        #[arg(long, value_parser = plan::sender_domain)]
        domain: String,
        /// Require this level to match the enrolled site PHP unit.
        #[arg(long, value_parser = plan::mcs_level)]
        mcs_level: Option<String>,
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u16).range(1..=600))]
        rate_limit: u16,
        #[arg(long)]
        install_mu_plugin: bool,
        #[arg(long)]
        apply: bool,
    },
    /// Disable one site's SMTP socket and remove its managed relay configuration.
    DisableSite {
        #[arg(long, value_parser = Account::parse)]
        account: Account,
        #[arg(long)]
        remove_mu_plugin: bool,
        #[arg(long)]
        apply: bool,
    },
    /// Check host Postfix configuration and any named site relay sockets.
    Check {
        #[arg(long, value_parser = Account::parse)]
        account: Vec<Account>,
    },
}

impl MailRelay {
    pub(crate) fn run(self, root: bool) -> ExitCode {
        match self.execute(root) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("Mail relay: {error}");
                ExitCode::FAILURE
            }
        }
    }

    fn execute(self, root: bool) -> io::Result<()> {
        match self.command {
            Operation::ConfigureHost {
                relay_host,
                relay_port,
                rate_limit,
                apply,
                ..
            } => {
                let settings = plan::host_settings(relay_host.as_deref(), relay_port, rate_limit);
                if apply {
                    let host = effects::Host::open(root, true)?;
                    host.configure(&settings)
                } else {
                    for (key, value) in settings {
                        println!("{key} = {value}");
                    }
                    println!("Preview only. Pass --apply as root to configure Postfix.");
                    Ok(())
                }
            }
            Operation::EnableSite {
                account,
                domain,
                mcs_level,
                rate_limit,
                install_mu_plugin,
                apply,
            } => {
                if apply {
                    effects::Host::open(root, true)?.enable(
                        &account,
                        &domain,
                        mcs_level.as_deref(),
                        rate_limit,
                        install_mu_plugin,
                    )
                } else {
                    println!("Sender map: {}", account.sender_map());
                    print!("{}", plan::sender_map_text(&domain));
                    println!("Postfix: {}", plan::master_service(&account, rate_limit));
                    println!("Socket: {}", account.unit("socket"));
                    if let Some(level) = mcs_level {
                        println!("Required PHP MCS level: {level}");
                    } else {
                        println!("MCS level is read from the enrolled PHP unit on apply.");
                    }
                    println!("Install the packaged WordPress plugin: {install_mu_plugin}");
                    println!("Preview only. Pass --apply as root to enable the site relay.");
                    Ok(())
                }
            }
            Operation::DisableSite {
                account,
                remove_mu_plugin,
                apply,
            } => {
                if apply {
                    effects::Host::open(root, true)?.disable(&account, remove_mu_plugin)
                } else {
                    println!("Disable {}", account.unit("socket"));
                    println!("Remove the packaged WordPress plugin: {remove_mu_plugin}");
                    println!("Preview only. Pass --apply as root to disable the site relay.");
                    Ok(())
                }
            }
            Operation::Check { account } => effects::Host::open(root, false)?.check(&account),
        }
    }
}
