//! W866 (item 108): the blast-radius envelope of each closed plan type.

use super::*;

pub(super) fn envelope_ols(
    plan: OlsPlan,
    time_window_seconds: Option<u64>,
) -> Option<BlastRadiusEnvelope> {
    let sites_named = plan.site_ids().len() as u64;
    Some(BlastRadiusEnvelope {
        verb: "config_activate".to_owned(),
        scope: ImpactScope::AllServedSitesOlsReload,
        sites_named,
        all_served_sites: true,
        ols_reloads: 1,
        compensation_reloads: 1,
        max_changes: 1,
        max_operations: 1,
        time_window_seconds,
        resource_budget: format!(
            "1 listener generation covering {sites_named} named managed site(s) plus adopted/ejected sites"
        ),
        privilege_boundary:
            "executor + admin_helper (root OLS config generation, reload, and all-site probes)"
                .to_owned(),
        all_site_ols_impact: Some(ALL_SITE_OLS_IMPACT_EXPLANATION.to_owned()),
    })
}
pub(super) fn envelope_eject(
    plan: EjectPlan,
    time_window_seconds: Option<u64>,
) -> Option<BlastRadiusEnvelope> {
    let kind = if plan.static_hostname().is_some() {
        "standalone single-name static vhost (script disabled)"
    } else if plan.names().is_some() {
        "standalone certified static alias vhost (script disabled)"
    } else {
        "standalone unmanaged WordPress vhost"
    };
    Some(BlastRadiusEnvelope {
        verb: PlanKind::SiteEject.as_str().to_owned(),
        scope: ImpactScope::AllServedSitesOlsReload,
        sites_named: 1,
        all_served_sites: true,
        ols_reloads: 1,
        compensation_reloads: 1,
        max_changes: 1,
        max_operations: 1,
        time_window_seconds,
        resource_budget: format!("1 site handover ({kind}); preserves all site data"),
        privilege_boundary:
            "executor + admin_helper (root OLS standalone handover, reload, and PHP unit stop)"
                .to_owned(),
        all_site_ols_impact: Some(ALL_SITE_OLS_IMPACT_EXPLANATION.to_owned()),
    })
}
pub(super) fn envelope_site(
    plan: SitePlan,
    time_window_seconds: Option<u64>,
) -> Option<BlastRadiusEnvelope> {
    let quota = plan.quota_limits().map_or_else(
        || "enrolled policy quota".to_owned(),
        |q| format!("{} KiB / {} inodes", q.block_hard_kib(), q.inode_hard()),
    );
    Some(BlastRadiusEnvelope {
        verb: PlanKind::SiteProvision.as_str().to_owned(),
        scope: ImpactScope::SingleSite,
        sites_named: 1,
        all_served_sites: false,
        ols_reloads: 0,
        compensation_reloads: 0,
        max_changes: 1,
        max_operations: 1,
        time_window_seconds,
        resource_budget: format!("1 site account/DB/pool; quota {quota}"),
        privilege_boundary: "executor + admin_helper (account/DB/unit) + confined site unpack job"
            .to_owned(),
        all_site_ols_impact: None,
    })
}
pub(super) fn envelope_import(
    plan: ImportPlan,
    time_window_seconds: Option<u64>,
) -> Option<BlastRadiusEnvelope> {
    let q = plan.quota_limits();
    Some(BlastRadiusEnvelope {
        verb: PlanKind::SiteImport.as_str().to_owned(),
        scope: ImpactScope::SingleSite,
        sites_named: 1,
        all_served_sites: false,
        ols_reloads: 0,
        compensation_reloads: 0,
        max_changes: 1,
        max_operations: 1,
        time_window_seconds,
        resource_budget: format!(
            "{} files ({} bytes), {} dump bytes; quota {} KiB / {} inodes",
            plan.file_entries(),
            plan.file_bytes(),
            plan.dump_bytes(),
            q.block_hard_kib(),
            q.inode_hard()
        ),
        privilege_boundary: "executor + admin_helper + confined site unpack/inventory/DB jobs"
            .to_owned(),
        all_site_ols_impact: None,
    })
}
pub(super) fn envelope_site_clone(
    _plan: SiteClonePlan,
    time_window_seconds: Option<u64>,
) -> Option<BlastRadiusEnvelope> {
    Some(BlastRadiusEnvelope {
        verb: PlanKind::SiteClone.as_str().to_owned(),
        scope: ImpactScope::SingleSite,
        sites_named: 1,
        all_served_sites: false,
        ols_reloads: 0,
        compensation_reloads: 0,
        max_changes: 1,
        max_operations: 1,
        time_window_seconds,
        resource_budget: "1 new staging site within enrolled quota cap".to_owned(),
        privilege_boundary: "executor + admin_helper + confined clone fetch/unpack/DB jobs"
            .to_owned(),
        all_site_ols_impact: None,
    })
}
pub(super) fn envelope_proxy(
    plan: ProxyPlan,
    time_window_seconds: Option<u64>,
) -> Option<BlastRadiusEnvelope> {
    Some(BlastRadiusEnvelope {
        verb: PlanKind::ProxySiteProvision.as_str().to_owned(),
        scope: ImpactScope::SingleSite,
        sites_named: 1,
        all_served_sites: false,
        ols_reloads: 0,
        compensation_reloads: 0,
        max_changes: (plan.routes().len() + plan.websockets().len()) as u64,
        max_operations: 1,
        time_window_seconds,
        resource_budget: format!(
            "{} HTTP route(s), {} WebSocket route(s); loopback only; no PHP or DB",
            plan.routes().len(),
            plan.websockets().len()
        ),
        privilege_boundary: "executor + admin_helper (account/skeleton/ACME webroot only)"
            .to_owned(),
        all_site_ols_impact: None,
    })
}
pub(super) fn envelope_certificate(
    plan: CertificatePlan,
    time_window_seconds: Option<u64>,
) -> Option<BlastRadiusEnvelope> {
    let names = if plan.alias_hostname().is_some() {
        2
    } else {
        1
    };
    Some(BlastRadiusEnvelope {
        verb: PlanKind::CertificateIssue.as_str().to_owned(),
        scope: ImpactScope::SingleSite,
        sites_named: 1,
        all_served_sites: false,
        ols_reloads: 0,
        compensation_reloads: 0,
        max_changes: names,
        max_operations: 1,
        time_window_seconds,
        resource_budget: format!("{names} DNS name(s) via HTTP-01; enrolled CA only"),
        privilege_boundary: "executor + confined rustiron-acme HTTP-01 job".to_owned(),
        all_site_ols_impact: None,
    })
}
pub(super) fn envelope_site_update(
    plan: SiteUpdatePlan,
    time_window_seconds: Option<u64>,
) -> Option<BlastRadiusEnvelope> {
    let count = plan.components().len() as u64;
    Some(BlastRadiusEnvelope {
        verb: PlanKind::SiteUpdate.as_str().to_owned(),
        scope: ImpactScope::SingleSite,
        sites_named: 1,
        all_served_sites: false,
        ols_reloads: 0,
        compensation_reloads: 0,
        max_changes: count,
        max_operations: 1,
        time_window_seconds,
        resource_budget: format!("{count} pinned component(s) within site quota"),
        privilege_boundary: "executor + admin_helper + confined site swap/health/rollback jobs"
            .to_owned(),
        all_site_ols_impact: None,
    })
}
pub(super) fn envelope_quota(
    plan: QuotaPlan,
    time_window_seconds: Option<u64>,
) -> Option<BlastRadiusEnvelope> {
    let q = plan.quota_limits();
    Some(BlastRadiusEnvelope {
        verb: PlanKind::SiteQuota.as_str().to_owned(),
        scope: ImpactScope::SingleSite,
        sites_named: 1,
        all_served_sites: false,
        ols_reloads: 0,
        compensation_reloads: 0,
        max_changes: 1,
        max_operations: 1,
        time_window_seconds,
        resource_budget: format!(
            "hard {} KiB / {} inodes (capped by enrolled policy)",
            q.block_hard_kib(),
            q.inode_hard()
        ),
        privilege_boundary: "executor + admin_helper (filesystem quota set/readback)".to_owned(),
        all_site_ols_impact: None,
    })
}
pub(super) fn envelope_restore(
    plan: RestorePlan,
    time_window_seconds: Option<u64>,
) -> Option<BlastRadiusEnvelope> {
    let scope_label = match plan.scope() {
        RestoreScope::Database => "database only",
        RestoreScope::FilesAndDatabase => "files and database",
    };
    Some(BlastRadiusEnvelope {
        verb: PlanKind::SiteRestore.as_str().to_owned(),
        scope: ImpactScope::SingleSite,
        sites_named: 1,
        all_served_sites: false,
        ols_reloads: 0,
        compensation_reloads: 0,
        max_changes: 1,
        max_operations: 1,
        time_window_seconds,
        resource_budget: format!("restore {scope_label} behind a fresh safety capture"),
        privilege_boundary: "executor + admin_helper + confined site fetch/DB/exchange jobs"
            .to_owned(),
        all_site_ols_impact: None,
    })
}
pub(super) fn envelope_delete(
    _plan: DeletePlan,
    time_window_seconds: Option<u64>,
) -> Option<BlastRadiusEnvelope> {
    Some(BlastRadiusEnvelope {
        verb: PlanKind::SiteDelete.as_str().to_owned(),
        scope: ImpactScope::SingleSite,
        sites_named: 1,
        all_served_sites: false,
        ols_reloads: 0,
        compensation_reloads: 0,
        max_changes: 1,
        max_operations: 1,
        time_window_seconds,
        resource_budget: "removes 1 offline site; retains backups and store credentials".to_owned(),
        privilege_boundary: "executor + admin_helper (root site resource removal)".to_owned(),
        all_site_ols_impact: None,
    })
}
pub(super) fn envelope_retire(
    _plan: RetirePlan,
    time_window_seconds: Option<u64>,
) -> Option<BlastRadiusEnvelope> {
    Some(BlastRadiusEnvelope {
        verb: PlanKind::SiteRetire.as_str().to_owned(),
        scope: ImpactScope::SingleSite,
        sites_named: 1,
        all_served_sites: false,
        ols_reloads: 0,
        compensation_reloads: 0,
        max_changes: 1,
        max_operations: 1,
        time_window_seconds,
        resource_budget: "removes 1 quarantined unserved site".to_owned(),
        privilege_boundary: "executor + admin_helper (root quarantined-site cleanup)".to_owned(),
        all_site_ols_impact: None,
    })
}
pub(super) fn envelope_scrub(
    _plan: ScrubPlan,
    time_window_seconds: Option<u64>,
) -> Option<BlastRadiusEnvelope> {
    Some(BlastRadiusEnvelope {
        verb: PlanKind::ImportScrub.as_str().to_owned(),
        scope: ImpactScope::SingleSite,
        sites_named: 1,
        all_served_sites: false,
        ols_reloads: 0,
        compensation_reloads: 0,
        max_changes: 1,
        max_operations: 1,
        time_window_seconds,
        resource_budget: "removes 1 import's intake archive and tmp/import staging".to_owned(),
        privilege_boundary: "executor + confined site unpack cleanup".to_owned(),
        all_site_ols_impact: None,
    })
}
pub(super) fn envelope_clone_scrub(
    _plan: CloneScrubPlan,
    time_window_seconds: Option<u64>,
) -> Option<BlastRadiusEnvelope> {
    Some(BlastRadiusEnvelope {
        verb: PlanKind::CloneScrub.as_str().to_owned(),
        scope: ImpactScope::SingleSite,
        sites_named: 1,
        all_served_sites: false,
        ols_reloads: 0,
        compensation_reloads: 0,
        max_changes: 1,
        max_operations: 1,
        time_window_seconds,
        resource_budget: "removes 1 quarantined clone's staged artifacts".to_owned(),
        privilege_boundary: "executor + confined site unpack cleanup".to_owned(),
        all_site_ols_impact: None,
    })
}
pub(super) fn envelope_dns_import(
    plan: DnsImportPlan,
    time_window_seconds: Option<u64>,
) -> Option<BlastRadiusEnvelope> {
    Some(BlastRadiusEnvelope {
        verb: PlanKind::DnsZoneImport.as_str().to_owned(),
        scope: ImpactScope::SingleZoneDns,
        sites_named: 0,
        all_served_sites: false,
        ols_reloads: 0,
        compensation_reloads: 0,
        max_changes: u64::from(plan.record_sets()),
        max_operations: 1,
        time_window_seconds,
        resource_budget: format!(
            "1 new authoritative zone ({} record sets)",
            plan.record_sets()
        ),
        privilege_boundary: "executor + admin_helper (PowerDNS SQLite zone import)".to_owned(),
        all_site_ols_impact: None,
    })
}
pub(super) fn envelope_dns_change(
    plan: DnsChangePlan,
    time_window_seconds: Option<u64>,
) -> Option<BlastRadiusEnvelope> {
    let ops = plan.operations().len() as u64;
    Some(BlastRadiusEnvelope {
        verb: PlanKind::DnsChange.as_str().to_owned(),
        scope: ImpactScope::SingleZoneDns,
        sites_named: 0,
        all_served_sites: false,
        ols_reloads: 0,
        compensation_reloads: 0,
        max_changes: ops,
        max_operations: 1,
        time_window_seconds,
        resource_budget: format!("compare-and-set on {ops} record set(s) in 1 owned zone"),
        privilege_boundary: "executor + admin_helper (PowerDNS SQLite CAS + cache purge)"
            .to_owned(),
        all_site_ols_impact: None,
    })
}
pub(super) fn envelope_readopt(
    plan: ReadoptPlan,
    time_window_seconds: Option<u64>,
) -> Option<BlastRadiusEnvelope> {
    let sites_named = if plan.site().is_some() {
        1
    } else {
        plan.generation()
            .map_or(0, |(_, _, sites)| sites.len() as u64)
    };
    Some(BlastRadiusEnvelope {
        verb: PlanKind::SiteReadopt.as_str().to_owned(),
        scope: ImpactScope::HostReadopt,
        sites_named,
        all_served_sites: false,
        ols_reloads: 0,
        compensation_reloads: 0,
        max_changes: 0,
        max_operations: 1,
        time_window_seconds,
        resource_budget: "read-only host verification; zero host mutations".to_owned(),
        privilege_boundary: "executor + admin_helper (read-only ownership verification)".to_owned(),
        all_site_ols_impact: None,
    })
}
pub(super) fn envelope_capture(
    _plan: CapturePlan,
    time_window_seconds: Option<u64>,
) -> Option<BlastRadiusEnvelope> {
    Some(BlastRadiusEnvelope {
        verb: PlanKind::BackupCapture.as_str().to_owned(),
        scope: ImpactScope::SingleSite,
        sites_named: 1,
        all_served_sites: false,
        ols_reloads: 0,
        compensation_reloads: 0,
        max_changes: 1,
        max_operations: 1,
        time_window_seconds,
        resource_budget: "1 append-only encrypted snapshot; no delete or prune".to_owned(),
        privilege_boundary: "executor + confined per-site capture worker (append-only key)"
            .to_owned(),
        all_site_ols_impact: None,
    })
}
pub(super) fn envelope_probe(
    _plan: ProbePlan,
    time_window_seconds: Option<u64>,
) -> Option<BlastRadiusEnvelope> {
    Some(BlastRadiusEnvelope {
        verb: PlanKind::RestoreProbe.as_str().to_owned(),
        scope: ImpactScope::SingleSite,
        sites_named: 1,
        all_served_sites: false,
        ols_reloads: 0,
        compensation_reloads: 0,
        max_changes: 0,
        max_operations: 1,
        time_window_seconds,
        resource_budget: "throwaway sandbox restore; source site untouched".to_owned(),
        privilege_boundary: "executor + confined ephemeral probe account (read-only store key)"
            .to_owned(),
        all_site_ols_impact: None,
    })
}
pub(super) fn envelope_product_backup(
    plan: ProductBackupPlan,
    time_window_seconds: Option<u64>,
) -> Option<BlastRadiusEnvelope> {
    let (verb, changes, resources, privs) = match plan.target() {
        ProductBackupTarget::BackupCapture { .. } => (
            PlanKind::BackupCapture.as_str(),
            1,
            "1 append-only encrypted product snapshot; no delete or prune",
            "executor + confined per-site capture worker (append-only HTTPS store key)",
        ),
        ProductBackupTarget::RestoreProbe { .. } => (
            PlanKind::RestoreProbe.as_str(),
            0,
            "throwaway sandbox restore; source site untouched",
            "executor + confined ephemeral probe account (read-only store key)",
        ),
    };
    Some(BlastRadiusEnvelope {
        verb: verb.to_owned(),
        scope: ImpactScope::SingleSite,
        sites_named: 1,
        all_served_sites: false,
        ols_reloads: 0,
        compensation_reloads: 0,
        max_changes: changes,
        max_operations: 1,
        time_window_seconds,
        resource_budget: resources.to_owned(),
        privilege_boundary: privs.to_owned(),
        all_site_ols_impact: None,
    })
}
pub(super) fn envelope_standing_capture(
    plan: StandingCapturePlan,
    time_window_seconds: Option<u64>,
) -> Option<BlastRadiusEnvelope> {
    let sites = plan.site_ids().len() as u64;
    let max_runs = plan.schedule().max_runs;
    let total = sites.saturating_mul(max_runs);
    Some(BlastRadiusEnvelope {
        verb: PlanKind::BackupCapture.as_str().to_owned(),
        scope: ImpactScope::SingleSite,
        sites_named: sites,
        all_served_sites: false,
        ols_reloads: 0,
        compensation_reloads: 0,
        max_changes: total,
        max_operations: total,
        time_window_seconds,
        resource_budget: format!(
            "up to {total} append-only snapshots ({sites} site(s) x {max_runs} window(s)); no delete or prune"
        ),
        privilege_boundary:
            "executor + confined per-site capture worker (standing append-only schedule)".to_owned(),
        all_site_ols_impact: None,
    })
}
pub(super) fn envelope_app_provision(
    plan: AppProvisionPlan,
    time_window_seconds: Option<u64>,
) -> Option<BlastRadiusEnvelope> {
    let worker = if plan.worker_entrypoint().is_some() {
        " + companion worker"
    } else {
        ""
    };
    let extra_v2 = if plan.schema_version() == 2 {
        let bg = if plan.blue_green() {
            ", blue/green"
        } else {
            ""
        };
        format!(
            ", ingress {}, topology {}, db {}{bg}",
            plan.ingress().as_str(),
            plan.topology().as_str(),
            plan.database().as_str(),
        )
    } else {
        String::new()
    };
    let port_text = if plan.port() == 0 {
        "static (no loopback port)".to_owned()
    } else if let Some(fp) = plan.frontend_port() {
        format!(
            "loopback 127.0.0.1:{} + frontend 127.0.0.1:{fp}",
            plan.port()
        )
    } else {
        format!("loopback 127.0.0.1:{}", plan.port())
    };
    Some(BlastRadiusEnvelope {
        verb: PlanKind::AppProvision.as_str().to_owned(),
        scope: ImpactScope::SingleSite,
        sites_named: 1,
        all_served_sites: false,
        ols_reloads: 0,
        compensation_reloads: 0,
        max_changes: 1,
        max_operations: 1,
        time_window_seconds,
        resource_budget: format!(
            "{}, {port_text}, {} MiB RAM, {} tasks, {} MiB quota, {} route(s), {} websocket(s){worker}{extra_v2}",
            plan.runtime().as_str(),
            plan.memory_max_mib(),
            plan.tasks_max(),
            plan.quota_mib(),
            plan.routes().len(),
            plan.websockets().len(),
        ),
        privilege_boundary: if plan.database().provisions_server_db() {
            format!(
                "executor + admin_helper (site account, SELinux MCS, confined systemd unit, per-site {} database; no ingress reload, no root package scripts)",
                plan.database().as_str()
            )
        } else {
            "executor + admin_helper (site account, SELinux MCS, confined systemd unit; no OLS reload, no root package scripts)"
                .to_owned()
        },
        all_site_ols_impact: None,
    })
}
pub(super) fn envelope_app_deploy(
    plan: AppDeployPlan,
    time_window_seconds: Option<u64>,
) -> Option<BlastRadiusEnvelope> {
    let migration = if plan.migration_entrypoint().is_some() {
        ", bounded unprivileged migration with capture rollback"
    } else {
        ""
    };
    let bg = if plan.blue_green_cutover() {
        ", blue/green Caddy cutover"
    } else {
        ""
    };
    Some(BlastRadiusEnvelope {
        verb: PlanKind::AppDeploy.as_str().to_owned(),
        scope: ImpactScope::SingleSite,
        sites_named: 1,
        all_served_sites: false,
        ols_reloads: 0,
        compensation_reloads: 0,
        max_changes: 1,
        max_operations: 1,
        time_window_seconds,
        resource_budget: format!(
            "{} release {}: {} file(s), {} bytes{migration}{bg}, bounded health probe + auto-rollback",
            plan.runtime().as_str(),
            plan.release_id(),
            plan.file_count(),
            plan.total_bytes(),
        ),
        privilege_boundary: if plan.blue_green_cutover() {
            "executor + unprivileged site unpack/migration + blue/green standby start + atomic Caddy reload (no OLS reload, no root package scripts)"
                .to_owned()
        } else {
            "executor + unprivileged site unpack/migration + systemd unit restart (no OLS reload, no root package scripts)"
                .to_owned()
        },
        all_site_ols_impact: None,
    })
}
pub(super) fn envelope_app_lifecycle(
    plan: AppLifecyclePlan,
    time_window_seconds: Option<u64>,
) -> Option<BlastRadiusEnvelope> {
    Some(BlastRadiusEnvelope {
        verb: PlanKind::AppLifecycle.as_str().to_owned(),
        scope: ImpactScope::SingleSite,
        sites_named: 1,
        all_served_sites: false,
        ols_reloads: 0,
        compensation_reloads: 0,
        max_changes: 1,
        max_operations: 1,
        time_window_seconds,
        resource_budget: format!(
            "systemd unit {} for site {}",
            plan.action().as_str(),
            plan.site_id().as_str()
        ),
        privilege_boundary:
            "executor + admin_helper (systemd unit state change only; no file or OLS change)"
                .to_owned(),
        all_site_ols_impact: None,
    })
}
pub(super) fn envelope_credential_rotate(
    plan: CredentialRotatePlan,
    time_window_seconds: Option<u64>,
) -> Option<BlastRadiusEnvelope> {
    Some(BlastRadiusEnvelope {
        verb: PlanKind::SiteCredentialRotate.as_str().to_owned(),
        scope: ImpactScope::SingleSite,
        sites_named: 1,
        all_served_sites: false,
        ols_reloads: 0,
        compensation_reloads: 0,
        max_changes: 1,
        max_operations: 1,
        time_window_seconds,
        resource_budget: format!(
            "rotates {} for site {} ({}); zero secrets in plan; bounded 1-attempt compensation",
            plan.target().as_str(),
            plan.site_id().as_str(),
            plan.hostname().as_str(),
        ),
        privilege_boundary:
            "executor + admin_helper (MariaDB ALTER USER + atomic 0600 private/db.cnf + site PHP pool restart; no OLS reload, no arbitrary SQL)"
                .to_owned(),
        all_site_ols_impact: None,
    })
}
pub(super) fn envelope_fixture(
    _plan: FixturePlan,
    time_window_seconds: Option<u64>,
) -> Option<BlastRadiusEnvelope> {
    Some(BlastRadiusEnvelope {
        verb: "config_activate".to_owned(),
        scope: ImpactScope::FixtureResource,
        sites_named: 0,
        all_served_sites: false,
        ols_reloads: 0,
        compensation_reloads: 0,
        max_changes: 1,
        max_operations: 1,
        time_window_seconds,
        resource_budget: "1 fixture resource generation (lab only)".to_owned(),
        privilege_boundary: "executor fixture registry only".to_owned(),
        all_site_ols_impact: None,
    })
}
