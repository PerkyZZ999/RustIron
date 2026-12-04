//! Check the installation and preview or apply product removal.

mod action;
mod checks;
mod execute;
mod ols;
mod plan;
mod record;
mod units;

use std::{io, process::ExitCode};

use clap::{Args, ValueEnum};
use serde::Serialize;

use self::record::Record;
use crate::{target::Target, update};

#[derive(Clone, Copy, ValueEnum)]
enum OlsParent {
    Keep,
    Package,
}

#[derive(Args)]
pub(crate) struct Preflight {
    /// Choose the OLS parent for the removal checks.
    #[arg(long, value_enum)]
    ols_parent: OlsParent,
    /// Acknowledge that keep leaves managed sites on the Rustiron parent.
    #[arg(long)]
    leave_managed_sites: bool,
    /// Acknowledge sites that the package parent would stop serving.
    #[arg(long)]
    unserve_sites: bool,
    /// Acknowledge that unresolved operations would be archived.
    #[arg(long)]
    accept_unresolved: bool,
    /// Skip the archive destination checks for an evidence-destruction plan.
    #[arg(long)]
    destroy_evidence: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
pub(crate) struct Removal {
    #[command(flatten)]
    preflight: Preflight,
    /// Apply the verified removal plan. Without this flag, print the plan only.
    #[arg(long, conflicts_with = "json")]
    apply: bool,
}

impl Removal {
    pub(crate) fn run(&self, root: bool) -> ExitCode {
        if !self.apply {
            return self.preflight.report(root, true);
        }
        if !root {
            eprintln!("REFUSED root:root is required");
            return ExitCode::from(2);
        }
        match self.apply() {
            Ok(status) => status,
            Err(problems) => refused(problems),
        }
    }

    fn apply(&self) -> Result<ExitCode, Vec<String>> {
        let target = Target::open().map_err(reasons)?;
        let _lock = update::lock(&target).map_err(reasons)?;
        update::refuse_pending(&target).map_err(reasons)?;
        let (record, original) = read_record(&target)?;
        let report = self.preflight.inspect(&target, &record, true)?;
        report.print_removal_notes();
        match execute::apply(
            &target,
            &record,
            original,
            &report,
            self.preflight.accept_unresolved,
        ) {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(error) => {
                eprintln!("FAILED incomplete uninstallation: {error}");
                Ok(ExitCode::FAILURE)
            }
        }
    }
}

#[derive(Serialize)]
struct Report {
    payload_present: Vec<String>,
    payload_missing: Vec<String>,
    units: units::Paths,
    unsettled_operations: Vec<String>,
    selinux: checks::Selinux,
    evidence: checks::Evidence,
    ols: ols::Report,
    sites_mount_kept: bool,
    serving_kept: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    actions: Option<Vec<action::Action>>,
}

impl Report {
    fn print_removal_notes(&self) {
        self.ols.print();
        for operation in &self.unsettled_operations {
            println!("UNRESOLVED {operation}");
        }
        for path in &self.payload_missing {
            println!("ABSENT /{path}");
        }
        if let Some(parent) = &self.ols.package_parent
            && parent.already_restored
        {
            let which = if parent.standalone_config.is_some() {
                "standalone"
            } else {
                "package"
            };
            println!(
                "RESTORED /{} holds the {which} parent already",
                crate::conflicts::OLS_PARENT
            );
        }
    }
}

impl Preflight {
    pub(crate) fn run(&self, root: bool) -> ExitCode {
        self.report(root, false)
    }

    fn report(&self, root: bool, preview: bool) -> ExitCode {
        if !root {
            eprintln!("REFUSED root:root is required");
            return ExitCode::from(2);
        }
        match self.inspect_read_only(preview) {
            Ok(report) if self.json => match serde_json::to_string_pretty(&report) {
                Ok(text) => {
                    println!("{text}");
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("REFUSED {error}");
                    ExitCode::FAILURE
                }
            },
            Ok(report) => {
                if let Some(actions) = &report.actions {
                    println!("DRY RUN: each action below is planned");
                    report.print_removal_notes();
                    for action in actions {
                        println!("{action}");
                    }
                    return ExitCode::SUCCESS;
                }
                println!(
                    "PASS removal inputs checked: {} present and {} absent payload files",
                    report.payload_present.len(),
                    report.payload_missing.len(),
                );
                for operation in report.unsettled_operations {
                    println!("UNRESOLVED {operation}");
                }
                report.ols.print();
                ExitCode::SUCCESS
            }
            Err(problems) => refused(problems),
        }
    }

    fn inspect_read_only(&self, preview: bool) -> Result<Report, Vec<String>> {
        let target = Target::open().map_err(reasons)?;
        update::refuse_pending(&target).map_err(reasons)?;
        let (record, _) = read_record(&target)?;
        self.inspect(&target, &record, preview)
    }

    fn inspect(
        &self,
        target: &Target,
        record: &Record,
        preview: bool,
    ) -> Result<Report, Vec<String>> {
        let mut problems = Vec::new();
        record.validate(&mut problems);
        if !problems.is_empty() {
            return Err(problems);
        }

        let mut payload_present = Vec::new();
        let mut payload_missing = Vec::new();
        for (name, expected) in &record.payload {
            match record::present(target, name, expected) {
                Ok(true) => payload_present.push(name.clone()),
                Ok(false) => payload_missing.push(name.clone()),
                Err(error) => problems.push(error.to_string()),
            }
        }
        units::installed_directories(target, record, &mut problems);
        let units = collect(units::scan(target, record, &mut problems), &mut problems);
        let keep = matches!(self.ols_parent, OlsParent::Keep);
        let ols = collect(
            ols::inspect(
                target,
                record,
                keep,
                self.leave_managed_sites,
                self.unserve_sites,
                &mut problems,
            ),
            &mut problems,
        );
        let unsettled_operations = checks::journal(
            target,
            payload_present.iter().any(|name| name == checks::EXECUTOR),
        );
        if !self.accept_unresolved && !unsettled_operations.is_empty() {
            problems.push(format!(
                "unresolved operations: {}. Settle them first (docs/operator/11-AFTER-POWER-LOSS.md), or pass --accept-unresolved to archive them unresolved",
                unsettled_operations.join(", "),
            ));
        }
        let selinux = collect(checks::selinux(record, keep, &mut problems), &mut problems);
        let evidence = units.as_ref().and_then(|units| {
            collect(
                checks::evidence(target, units, keep, self.destroy_evidence, &mut problems),
                &mut problems,
            )
        });
        if !problems.is_empty() {
            return Err(problems);
        }
        let (Some(units), Some(selinux), Some(evidence), Some(ols)) =
            (units, selinux, evidence, ols)
        else {
            return Err(vec!["missing removal facts".into()]);
        };
        let (sites_mount_kept, serving_kept) = record.serving_flags();
        let mut report = Report {
            payload_present,
            payload_missing,
            units,
            unsettled_operations,
            selinux,
            evidence,
            ols,
            sites_mount_kept,
            serving_kept,
            actions: None,
        };
        if preview {
            report.actions = Some(plan::build(target, record, &report, keep).map_err(reasons)?);
        }
        Ok(report)
    }
}

fn read_record(target: &Target) -> Result<(Record, serde_json::Value), Vec<String>> {
    Record::read(target).map_err(|error| vec![format!("unreadable install record: {error}")])
}

fn refused(problems: Vec<String>) -> ExitCode {
    for problem in problems {
        eprintln!("REFUSED {problem}");
    }
    ExitCode::FAILURE
}

fn reasons(error: io::Error) -> Vec<String> {
    vec![error.to_string()]
}

fn collect<T>(result: io::Result<T>, problems: &mut Vec<String>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(error) => {
            problems.push(error.to_string());
            None
        }
    }
}
