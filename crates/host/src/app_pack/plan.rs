//! Emit release metadata and offline deployment arguments from the written artifact digests.

use std::{io, path::Path};

use rustiron_contracts::{
    Id,
    approval::{AppDatabase, AppRuntime, AppTopology},
};
use serde::Serialize;

use crate::{command::shell_quote, update::hash_bytes};

use super::{Release, nonempty};

#[derive(Serialize)]
pub(crate) struct Bundle {
    pub(super) artifact_sha256: String,
    pub(crate) manifest_sha256: String,
    pub(super) file_count: usize,
    pub(super) total_bytes: u64,
}

#[derive(Serialize)]
pub(super) struct Metadata<'a> {
    schema: &'static str,
    preset: Option<&'a str>,
    site_id: &'a str,
    release_id: &'a str,
    topology: AppTopology,
    runtime: AppRuntime,
    database: AppDatabase,
    frontend_dir: Option<&'a str>,
    entrypoint: &'a str,
    frontend_runtime: Option<AppRuntime>,
    frontend_entrypoint: Option<&'a str>,
    worker_entrypoint: Option<&'a str>,
    migration_entrypoint: Option<&'a str>,
    capture_operation_id: Option<&'a str>,
    health_path: &'a str,
    blue_green_cutover: bool,
    #[serde(flatten)]
    bundle: Bundle,
    intake_dir: String,
    scp_command: String,
    deploy_plan_argv: Vec<String>,
    deploy_plan_command: String,
}

impl<'a> Metadata<'a> {
    pub(super) fn build(release: &Release<'a>, bundle: Bundle) -> io::Result<Self> {
        let args = release.args;
        let intake_dir = format!(
            "/var/lib/rustiron/app-intake/{}/{}",
            args.site_id, args.release_id
        );
        let scp_command = format!(
            "ssh root@<HOST> {} && scp {} {} root@<HOST>:{intake_dir}/",
            shell_quote(&format!("install -d -m 0700 {intake_dir}")),
            quoted_artifact(&args.out, "bundle.tar.gz")?,
            quoted_artifact(&args.out, "manifest.sha256")?
        );
        let deploy_plan_argv = deploy_arguments(release, &bundle);
        let deploy_plan_command = deploy_plan_argv
            .iter()
            .map(|part| shell_quote(part))
            .collect::<Vec<_>>()
            .join(" ");
        let static_assets = matches!(
            release.topology,
            AppTopology::StaticSpa | AppTopology::FullstackSplit
        );
        let dual_ssr = release.topology == AppTopology::FullstackDualSsr;
        Ok(Self {
            schema: "rustiron-app-pack/1",
            preset: args.preset.map(|preset| preset.name),
            site_id: &args.site_id,
            release_id: &args.release_id,
            topology: release.topology,
            runtime: release.runtime,
            database: release.database,
            frontend_dir: release.frontend_dir.filter(|_| static_assets),
            entrypoint: release.entrypoint,
            frontend_runtime: release.frontend_runtime.filter(|_| dual_ssr),
            frontend_entrypoint: release.frontend_entrypoint.filter(|_| dual_ssr),
            worker_entrypoint: args.worker_entrypoint.as_deref(),
            migration_entrypoint: args.migration_entrypoint.as_deref(),
            capture_operation_id: args.capture_operation_id.as_deref(),
            health_path: release.health_path,
            blue_green_cutover: release.blue_green,
            bundle,
            intake_dir,
            scp_command,
            deploy_plan_argv,
            deploy_plan_command,
        })
    }

    pub(super) fn json(&self) -> io::Result<String> {
        let value = serde_json::to_value(self).map_err(io::Error::other)?;
        serde_json::to_string_pretty(&value).map_err(io::Error::other)
    }

    pub(super) fn print(&self, json: bool) -> io::Result<()> {
        if json {
            println!("{}", self.json()?);
        } else {
            println!(
                "Packed {} release {} ({}, {})",
                self.site_id,
                self.release_id,
                self.topology.as_str(),
                self.runtime.as_str()
            );
            println!("  artifact_sha256 : {}", self.bundle.artifact_sha256);
            println!("  manifest_sha256 : {}", self.bundle.manifest_sha256);
            println!(
                "  files / bytes   : {} files / {} bytes",
                self.bundle.file_count, self.bundle.total_bytes
            );
            println!("  stage command   : {}", self.scp_command);
            println!("  plan command    : {}", self.deploy_plan_command);
        }
        Ok(())
    }
}

fn quoted_artifact(out: &Path, name: &str) -> io::Result<String> {
    let path = out.join(name);
    let value = path
        .to_str()
        .ok_or_else(|| io::Error::other("release output path must be UTF-8"))?;
    if value.starts_with('-')
        || value
            .split('/')
            .next()
            .is_some_and(|part| part.contains(':'))
    {
        return Ok(shell_quote(&format!("./{value}")));
    }
    Ok(shell_quote(value))
}

fn deploy_arguments(release: &Release<'_>, bundle: &Bundle) -> Vec<String> {
    let args = release.args;
    let plan_id = plan_id(&args.site_id, &args.release_id);
    let count = bundle.file_count.to_string();
    let bytes = bundle.total_bytes.to_string();
    let mut argv: Vec<_> = [
        "rustiron",
        "plan",
        "create",
        "app-deploy",
        "--plan-id",
        &plan_id,
        "--host-id",
        "<HOST_ID>",
        "--host-epoch",
        "<HOST_EPOCH>",
        "--profile-digest",
        "<PROFILE_DIGEST_SHA256>",
        "--requester",
        "rustiron_coordinator",
        "--site-id",
        &args.site_id,
        "--release-id",
        &args.release_id,
        "--runtime",
        release.runtime.as_str(),
        "--artifact-sha256",
        &bundle.artifact_sha256,
        "--manifest-sha256",
        &bundle.manifest_sha256,
        "--file-count",
        &count,
        "--total-bytes",
        &bytes,
        "--health-path",
        release.health_path,
        "--valid-from",
        "1700000000",
        "--expires-at",
        "1700003600",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    if release.blue_green {
        argv.push("--blue-green-cutover".to_owned());
    }
    for (flag, value) in [
        (
            "--migration-entrypoint",
            args.migration_entrypoint.as_deref(),
        ),
        (
            "--capture-operation-id",
            args.capture_operation_id.as_deref(),
        ),
    ] {
        if let Some(value) = nonempty(value) {
            argv.extend([flag.to_owned(), value.to_owned()]);
        }
    }
    argv
}

fn plan_id(site: &str, release: &str) -> String {
    let id = format!("plan_deploy_{site}_{}", release.replace(['.', '-'], "_"));
    if Id::try_from(id.clone()).is_ok() {
        id
    } else {
        let digest = hash_bytes(release.as_bytes());
        format!("plan_deploy_{site}_{}", &digest[..24])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_relative_scp_sources_as_local_paths() {
        assert_eq!(
            quoted_artifact(Path::new("stage:release"), "bundle.tar.gz").unwrap(),
            "./stage:release/bundle.tar.gz"
        );
        assert_eq!(
            quoted_artifact(Path::new("-stage output"), "manifest.sha256").unwrap(),
            "'./-stage output/manifest.sha256'"
        );
        assert_eq!(
            quoted_artifact(Path::new("/var/tmp/stage:release"), "release-meta.json").unwrap(),
            "/var/tmp/stage:release/release-meta.json"
        );
    }
}
