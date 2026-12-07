//! Rustiron host tooling entry point.

mod advisory_watch;
mod app_pack;
mod assemble;
mod check_docs;
mod conflicts;
mod console_backup;
mod dns_zone_sets;
mod emdash_migration;
mod emdash_recipe;
mod enrollment;
mod firewall;
mod fixture_checks;
mod install;
mod inventory;
mod jobs;
mod mail;
mod offline;
#[cfg(test)]
mod packaging_tests;
mod prerequisites;
mod public_export;
mod release;
mod sbom;
mod target;
mod uninstall;
mod update;
mod updater;
mod wizard;
mod wordpress_recipe;

use std::{
    ffi::OsStr,
    io,
    path::{Component, Path, PathBuf},
    process::ExitCode,
};

use clap::{Args, CommandFactory, Parser, Subcommand, error::ErrorKind};
use rustiron_host::{
    command, receipt_check, sshsig, staged_payload::StagedPayload, unique_json, workspace,
};

#[derive(Parser)]
#[command(about = "Rustiron host tools")]
struct Host {
    #[command(subcommand)]
    command: HostCommand,
}

#[derive(Parser)]
#[command(name = "mail-relay", about = "Rustiron per-site outbound mail relay")]
struct MailRelayEntrypoint {
    #[command(flatten)]
    mail: mail::MailRelay,
}

#[derive(Subcommand)]
enum HostCommand {
    /// Check staged inputs and a fresh AlmaLinux host without installing.
    InstallPreflight(Preflight),
    /// Stage the pinned RPM job tools into a new host job root, as an unprivileged user.
    StageJobTools(jobs::StageJobTools),
    /// Assemble a private offline installation root from the checked staging inputs.
    AssembleInstallRoot(assemble::AssembleRoot),
    /// Install the verified offline root on a fresh AlmaLinux host.
    InstallProduct(install::Install),
    /// Plan installation or explicitly write bounded host-preparation files.
    InstallWizard(wizard::Wizard),
    /// Plan or apply a verified product update or rollback.
    UpdateProduct(update::Update),
    /// Write reviewable host enrollment files from explicit inputs.
    EnrollmentPolicy(enrollment::Enrollment),
    /// Preview, check, apply, or restore the enrolled firewalld zone.
    FirewallZone(firewall::FirewallZone),
    /// Show a PowerDNS zone's record sets and digests for a signed DNS change.
    DnsZoneSets(dns_zone_sets::DnsZoneSets),
    /// Preview, configure, or check the per-site outbound mail relay.
    MailRelay(mail::MailRelay),
    /// Package pre-built application artifacts without running the app or its build tools.
    AppPack(app_pack::AppPack),
    /// Package an EmDash release or prepare a reviewed upgrade.
    EmdashRecipe(emdash_recipe::EmdashRecipe),
    /// Prepare or verify an offline WordPress-to-EmDash migration bundle.
    #[command(name = "wordpress-to-emdash")]
    WordPressToEmdash(emdash_migration::Migration),
    /// Prepare the pinned LiteSpeed Cache page-cache recipe for the recipe store.
    PageCacheRecipe(wordpress_recipe::page_cache::PageCacheRecipe),
    /// Find newer WordPress releases for one site and optionally build their recipes.
    #[command(name = "wordpress-update-watch")]
    WordPressUpdateWatch(wordpress_recipe::watch::UpdateWatch),
    /// Build an offline WordPress plugin, theme, or core update recipe.
    #[command(name = "wordpress-recipe")]
    WordPressRecipe(wordpress_recipe::WordPressRecipe),
    /// Check installed files, units, journal, SELinux and archive inputs for removal.
    UninstallPreflight(uninstall::Preflight),
    /// Preview or apply the ordered product removal.
    UninstallProduct(uninstall::Removal),
    /// Inspect the installed release and check signed release channels.
    Updater(updater::Updater),
    /// Copy, check, or restore the Console's own SQLite state (item 170).
    ConsoleBackup(console_backup::ConsoleBackup),
    /// Pack, sign, verify, or index release artifacts off-host.
    ReleaseBundle(updater::ReleaseBundle),
    /// Build or audit an offline public repository snapshot.
    ExportPublic(public_export::ExportPublic),
    /// Generate and verify an offline release SBOM.
    Sbom(sbom::Sbom),
    /// Monitor public software security advisories and the local support matrix.
    AdvisoryWatch(advisory_watch::Watch),
    /// Verify links, preserved evidence, and design contrast in an internal checkout.
    CheckDocs(check_docs::CheckDocs),
    /// Run the offline fixture reviewer and synthetic SSHSIG check.
    CheckFixtureReview(fixture_checks::CheckReview),
    /// Run the two-process fixture journal and post-commit restart check.
    CheckFixtureJournal(fixture_checks::CheckJournal),
    /// Verify the repository's independent canonical byte and digest fixtures.
    CheckCanonicalVectors(fixture_checks::CheckCanonicalVectors),
    /// Check a self-attested recovery receipt and optionally verify its host signature.
    CheckReceipt(receipt_check::CheckReceipt),
    /// Exercise the local CLI and coordinator with disposable same-user state.
    CheckLocalCli(fixture_checks::CheckLocalCli),
    /// Run the local acceptance check inside a read-only namespaced host view.
    CheckReadonlyAcceptance(fixture_checks::CheckReadonlyAcceptance),
}

#[derive(Args)]
struct Preflight {
    management_root: PathBuf,
    host_job_root: PathBuf,
    job_profile: PathBuf,
    #[command(flatten)]
    release: release::ReleaseOptions,
}

fn main() -> ExitCode {
    let root = rustix::process::getuid().is_root() && rustix::process::geteuid().is_root();
    if std::env::args_os()
        .next()
        .is_some_and(|arg| Path::new(&arg).file_name() == Some(OsStr::new("mail-relay")))
    {
        return MailRelayEntrypoint::parse()
            .mail
            .run(root && rustix::process::getegid().is_root());
    }
    match Host::parse().command {
        HostCommand::InstallPreflight(args) => {
            if !root {
                usage_error("root inspection is required for host accounts and SELinux policy");
            }
            args.check()
        }
        HostCommand::AssembleInstallRoot(args) => {
            if !root || !rustix::process::getegid().is_root() {
                usage_error("root:root is required to assemble the installation root");
            }
            match args.absolute_parent() {
                Ok(parent) => {
                    if parent
                        .components()
                        .any(|component| component == Component::ParentDir)
                    {
                        usage_error(
                            "output parent must be an absolute path without parent traversal",
                        );
                    }
                    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
                    report_assembly(args.assemble(&parent))
                }
                Err(error) => report_assembly(Err(error)),
            }
        }
        HostCommand::InstallProduct(args) => {
            if !root || !rustix::process::getegid().is_root() {
                usage_error("root:root is required to install");
            }
            rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
            args.run()
        }
        HostCommand::UpdateProduct(args) => {
            if !root || !rustix::process::getegid().is_root() {
                usage_error("root:root is required to update");
            }
            args.run()
        }
        HostCommand::Updater(args) => args.run(),
        HostCommand::ConsoleBackup(args) => args.run(),
        HostCommand::StageJobTools(args) => args.run(),
        HostCommand::ReleaseBundle(args) => args.run(),
        HostCommand::ExportPublic(args) => args.run(),
        HostCommand::Sbom(args) => args.run(),
        HostCommand::AdvisoryWatch(args) => args.run(),
        HostCommand::CheckDocs(args) => args.run(),
        HostCommand::CheckFixtureReview(args) => args.run(),
        HostCommand::CheckFixtureJournal(args) => args.run(),
        HostCommand::CheckCanonicalVectors(args) => args.run(),
        HostCommand::CheckReceipt(args) => args.run(),
        HostCommand::CheckLocalCli(args) => args.run(),
        HostCommand::CheckReadonlyAcceptance(args) => args.run(),
        HostCommand::EnrollmentPolicy(args) => args.run(),
        HostCommand::FirewallZone(args) => args.run(root),
        HostCommand::DnsZoneSets(args) => args.run(),
        HostCommand::MailRelay(args) => args.run(root && rustix::process::getegid().is_root()),
        HostCommand::AppPack(args) => args.run(),
        HostCommand::EmdashRecipe(args) => args.run(),
        HostCommand::WordPressToEmdash(args) => args.run(),
        HostCommand::WordPressRecipe(args) => args.run(),
        HostCommand::PageCacheRecipe(args) => args.run(),
        HostCommand::WordPressUpdateWatch(args) => args.run(),
        HostCommand::UninstallPreflight(args) => {
            args.run(root && rustix::process::getegid().is_root())
        }
        HostCommand::UninstallProduct(args) => {
            args.run(root && rustix::process::getegid().is_root())
        }
        HostCommand::InstallWizard(args) => args.run(root && rustix::process::getegid().is_root()),
    }
}

fn usage_error(message: &str) -> ! {
    Host::command()
        .error(ErrorKind::InvalidValue, message)
        .exit();
}

fn report_assembly(result: io::Result<PathBuf>) -> ExitCode {
    match result {
        Ok(path) => {
            println!("install_root={}", path.display());
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("Installation root assembly failed: {error}");
            ExitCode::FAILURE
        }
    }
}

impl Preflight {
    fn check(&self) -> ExitCode {
        let mut failures = Vec::new();
        let management = StagedPayload::open(&self.management_root);
        report(
            "release signature",
            self.release.verify(&management).map(drop),
            &mut failures,
        );
        report(
            "management artifacts",
            management.and_then(|staged| inventory::management_inventory(&staged).map(drop)),
            &mut failures,
        );
        report(
            "host job artifacts",
            jobs::verify(&self.host_job_root, &self.job_profile).map(drop),
            &mut failures,
        );
        report("host prerequisites", prerequisites::verify(), &mut failures);
        failures.extend(conflicts::inspect());
        if failures.is_empty() {
            println!("PASS fresh-host preflight");
            return ExitCode::SUCCESS;
        }
        for failure in failures {
            eprintln!("REFUSED {failure}");
        }
        ExitCode::FAILURE
    }
}

fn report(label: &str, result: io::Result<()>, failures: &mut Vec<String>) {
    match result {
        Ok(()) => println!("PASS {label}"),
        Err(error) => failures.push(format!("{label}: {error}")),
    }
}
