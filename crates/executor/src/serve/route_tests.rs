//! W881 (item 120): the routing tests of `serve`.

use super::{Route, route};
use rustiron_contracts::approval::{
    AppDeployPlan, AppLifecyclePlan, AppProvisionPlan, CapturePlan, CertificatePlan,
    CloneScrubPlan, CredentialRotatePlan, DeletePlan, DnsChangePlan, DnsImportPlan, EjectPlan,
    ImportPlan, OlsPlan, ProbePlan, ProductBackupPlan, ProductBackupTarget, ProxyPlan, QuotaPlan,
    ReadoptPlan, RestorePlan, RetirePlan, ScrubPlan, SiteClonePlan, SitePlan, SiteUpdatePlan,
    StandingCapturePlan,
};
use std::path::{Path, PathBuf};

/// One decoder of the old chain and the route it chose.
type Accepts = (fn(&[u8]) -> bool, Route);

/// The W686 trial-decode order, kept as the characterization oracle.
fn trial_route(plan: &[u8]) -> Route {
    let product = cfg!(rustiron_profile = "product");
    if SiteClonePlan::decode(plan).is_ok() {
        return Route::SiteClone;
    }
    if product && StandingCapturePlan::decode(plan).is_ok() {
        return Route::StandingCapture;
    }
    if product && let Ok(plan) = ProductBackupPlan::decode(plan) {
        return match plan.target() {
            ProductBackupTarget::BackupCapture { .. } => Route::ProductCapture,
            ProductBackupTarget::RestoreProbe { .. } => Route::ProductProbe,
        };
    }
    let checks: [Accepts; 22] = [
        (|p| ProbePlan::decode(p).is_ok(), Route::Probe),
        (|p| CapturePlan::decode(p).is_ok(), Route::Capture),
        (|p| ReadoptPlan::decode(p).is_ok(), Route::Readopt),
        (|p| EjectPlan::decode(p).is_ok(), Route::Eject),
        (|p| OlsPlan::decode(p).is_ok(), Route::Ols),
        (|p| CertificatePlan::decode(p).is_ok(), Route::Certificate),
        (|p| SiteUpdatePlan::decode(p).is_ok(), Route::SiteUpdate),
        (|p| RetirePlan::decode(p).is_ok(), Route::Retire),
        (|p| QuotaPlan::decode(p).is_ok(), Route::Quota),
        (
            |p| CredentialRotatePlan::decode(p).is_ok(),
            Route::CredentialRotate,
        ),
        (|p| RestorePlan::decode(p).is_ok(), Route::Restore),
        (|p| DnsChangePlan::decode(p).is_ok(), Route::DnsChange),
        (|p| DnsImportPlan::decode(p).is_ok(), Route::DnsImport),
        (|p| CloneScrubPlan::decode(p).is_ok(), Route::CloneScrub),
        (|p| DeletePlan::decode(p).is_ok(), Route::Delete),
        (|p| ScrubPlan::decode(p).is_ok(), Route::Scrub),
        (|p| ProxyPlan::decode(p).is_ok(), Route::Proxy),
        (|p| AppProvisionPlan::decode(p).is_ok(), Route::AppProvision),
        (|p| AppDeployPlan::decode(p).is_ok(), Route::AppDeploy),
        (|p| AppLifecyclePlan::decode(p).is_ok(), Route::AppLifecycle),
        (|p| ImportPlan::decode(p).is_ok(), Route::Import),
        (|p| SitePlan::decode(p).is_ok(), Route::Provision),
    ];
    checks
        .iter()
        .find(|(accepts, _)| accepts(plan))
        .map_or(Route::Generic, |&(_, route)| route)
}

fn json_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            json_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "json") {
            out.push(path);
        }
    }
}

/// W688: routing by the validated kind sends every recorded plan where the
/// old trial chain did.
#[test]
fn kind_routing_matches_the_trial_chain_for_every_fixture_plan() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    for dir in ["docs/validation", "crates", "fuzz"] {
        json_files(&root.join(dir), &mut files);
    }
    let mut routed = 0;
    for file in &files {
        let bytes = std::fs::read(file).unwrap();
        let expected = trial_route(&bytes);
        assert_eq!(route(&bytes), expected, "{}", file.display());
        if expected != Route::Generic {
            routed += 1;
        }
    }
    assert!(routed >= 18, "only {routed} fixture plans were routed");
}
