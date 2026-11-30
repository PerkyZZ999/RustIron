//! W883 (item 122): the admission checks of site, proxy, app, and import plans.

use crate::*;

/// A verified `site_provision`: the journal intent, the enrolled provisioning
/// policy, the recipe and the signed v2 quota limits (`None` for a v1 plan).
pub(crate) struct VerifiedSite {
    pub intent: ProvisionIntent,
    pub enrolled: policy::ProvisioningPolicy,
    pub recipe: SiteRecipe,
    pub quota_limits: Option<quota::QuotaLimits>,
}

/// Every `site_provision` admission check: enrolled policy and peer, closed
/// plan/grant binding (including the enrolled recipe digest and, for a v2
/// plan, signed quota limits at most the enrolled quota), time and SSHSIG.
/// The product profile requires a v2 plan (W341) and the install recipe (W399).
pub(crate) fn verified_site(
    anchor: &TrustAnchor,
    request: &AdmissionRequest<'_>,
) -> Result<VerifiedSite, ExecutorError> {
    let loaded = open_signed(anchor, request)?;
    let enrolled = &loaded.policy;
    let provisioning = enrolled
        .provisioning
        .clone()
        .ok_or(ExecutorError::Unavailable)?;
    let plan = SitePlan::decode(request.plan)?;
    let grant = SiteGrant::decode(request.grant)?;
    // The product profile enrolls a quota (policy::ProvisioningPolicy::valid)
    // and takes the limits only from the signed plan.
    if cfg!(rustiron_profile = "product") && plan.quota_limits().is_none() {
        return Err(ExecutorError::BindingDenied);
    }
    // W399 (D-047): the product profile admits only the install recipe. The
    // unpack-only recipe leaves the site at the WordPress installer, where
    // the first visitor would set the administrator login.
    if cfg!(rustiron_profile = "product") && plan.recipe().0 != SiteRecipe::Wordpress713InstallV1 {
        return Err(ExecutorError::BindingDenied);
    }
    let quota_cap = match provisioning.quota {
        Some(limits) => Some(limits.cap().ok_or(ExecutorError::Unavailable)?),
        None => None,
    };
    check_site_binding(
        &plan,
        &grant,
        &SiteBindingContext {
            host_id: &enrolled.host_id,
            host_epoch: &enrolled.host_epoch,
            profile_digest: &enrolled.profile_digest,
            requester: &enrolled.requester,
            issuer: &enrolled.issuer,
            signer_policy_epoch: &enrolled.signer_policy_epoch,
            wordpress_713_digest: &provisioning.wordpress_713_sha256,
            now: request.now,
            quota_cap,
        },
    )?;
    verify_grant(anchor, &loaded, grant.as_bytes(), request.signature)?;
    Ok(VerifiedSite {
        intent: ProvisionIntent {
            operation_id: request.operation_id.clone(),
            idempotency_key: request.idempotency_key.clone(),
            grant_id: grant.grant_id().clone(),
            nonce: grant.nonce().clone(),
            plan_digest: plan.digest(),
            grant_digest: Sha256Digest::from_bytes(Sha256::digest(grant.as_bytes()).into()),
            host_id: enrolled.host_id.clone(),
            host_epoch: enrolled.host_epoch.clone(),
            site_id: plan.site_id().clone(),
            hostname: plan.hostname().clone(),
            expires_at: grant.expires_at(),
        },
        enrolled: provisioning,
        recipe: plan.recipe().0,
        quota_limits: plan.quota_limits().map(quota::QuotaLimits::from),
    })
}

/// W572 (D-095): a verified `proxy_site_provision`: the journal intent,
/// the enrolled provisioning policy, and the signed routes.
pub(crate) struct VerifiedProxy {
    pub intent: ProvisionIntent,
    pub enrolled: policy::ProvisioningPolicy,
    pub facts: rustiron_journal::ProxyFacts,
}

/// Every `proxy_site_provision` admission check: enrolled policy and peer,
/// the provisioning and OLS enrollments, closed plan/grant binding, no
/// route to a port the host serves or reserves (the enrolled OLS listener,
/// TLS listener and WebAdmin ports, and the enrolled SSH port), time and
/// SSHSIG. Nothing is read from a port here.
pub(crate) fn verified_proxy(
    anchor: &TrustAnchor,
    request: &AdmissionRequest<'_>,
) -> Result<VerifiedProxy, ExecutorError> {
    let loaded = open_signed(anchor, request)?;
    let enrolled = &loaded.policy;
    let provisioning = enrolled
        .provisioning
        .clone()
        .ok_or(ExecutorError::Unavailable)?;
    let ols = enrolled.ols.as_ref().ok_or(ExecutorError::Unavailable)?;
    let plan = rustiron_contracts::approval::ProxyPlan::decode(request.plan)?;
    let grant = rustiron_contracts::approval::ProxyGrant::decode(request.grant)?;
    rustiron_contracts::approval::check_proxy_binding(
        &plan,
        &grant,
        &rustiron_contracts::approval::ProxyBindingContext {
            host_id: &enrolled.host_id,
            host_epoch: &enrolled.host_epoch,
            profile_digest: &enrolled.profile_digest,
            requester: &enrolled.requester,
            issuer: &enrolled.issuer,
            signer_policy_epoch: &enrolled.signer_policy_epoch,
            now: request.now,
        },
    )?;
    let mut reserved = ols.reserved_ports()?;
    reserved.extend(enrolled.firewall.as_ref().map(|firewall| firewall.ssh_port));
    if !proxy_site::ports_free(&reserved, &plan.ports()) {
        return Err(ExecutorError::BindingDenied);
    }
    verify_grant(anchor, &loaded, grant.as_bytes(), request.signature)?;
    Ok(VerifiedProxy {
        intent: ProvisionIntent {
            operation_id: request.operation_id.clone(),
            idempotency_key: request.idempotency_key.clone(),
            grant_id: grant.grant_id().clone(),
            nonce: grant.nonce().clone(),
            plan_digest: plan.digest(),
            grant_digest: Sha256Digest::from_bytes(Sha256::digest(grant.as_bytes()).into()),
            host_id: enrolled.host_id.clone(),
            host_epoch: enrolled.host_epoch.clone(),
            site_id: plan.site_id().clone(),
            hostname: plan.hostname().clone(),
            expires_at: grant.expires_at(),
        },
        enrolled: provisioning,
        facts: rustiron_journal::ProxyFacts {
            routes: plan.routes().to_vec(),
            websockets: plan.websockets().to_vec(),
        },
    })
}

/// W598 (D-099) & W659 (D-102): a verified `app_provision`.
pub(crate) struct VerifiedAppProvision {
    pub intent: ProvisionIntent,
    pub enrolled: policy::ProvisioningPolicy,
    pub facts: rustiron_journal::AppFacts,
    pub fullstack: Option<rustiron_journal::AppFullstackSpec>,
}

/// W659 (D-102): a verified `app_deploy` (v1 or v2 with optional blue/green cutover).
pub(crate) struct VerifiedAppDeploy {
    pub intent: rustiron_journal::AppReleaseIntent,
    pub blue_green_cutover: bool,
}

/// Every `app_provision` admission check: enrolled policy, peer, provisioning
/// and ingress enrollments, closed plan/grant binding, reserved ports, time, and SSHSIG.
pub(crate) fn verified_app_provision(
    anchor: &TrustAnchor,
    request: &AdmissionRequest<'_>,
) -> Result<VerifiedAppProvision, ExecutorError> {
    let loaded = open_signed(anchor, request)?;
    let enrolled = &loaded.policy;
    let provisioning = enrolled
        .provisioning
        .clone()
        .ok_or(ExecutorError::Unavailable)?;
    let ols = enrolled.ols.as_ref().ok_or(ExecutorError::Unavailable)?;
    let plan = rustiron_contracts::approval::AppProvisionPlan::decode(request.plan)?;
    if plan.ingress() == rustiron_contracts::approval::IngressEngine::Caddy
        && enrolled.caddy.is_none()
    {
        return Err(ExecutorError::Unavailable);
    }
    let grant = rustiron_contracts::approval::AppProvisionGrant::decode(request.grant)?;
    rustiron_contracts::approval::check_app_provision_binding(
        &plan,
        &grant,
        &rustiron_contracts::approval::AppBindingContext {
            host_id: &enrolled.host_id,
            host_epoch: &enrolled.host_epoch,
            profile_digest: &enrolled.profile_digest,
            requester: &enrolled.requester,
            issuer: &enrolled.issuer,
            signer_policy_epoch: &enrolled.signer_policy_epoch,
            now: request.now,
        },
    )?;
    let mut reserved = ols.reserved_ports()?;
    reserved.extend(enrolled.firewall.as_ref().map(|firewall| firewall.ssh_port));
    if let Some(caddy) = &enrolled.caddy {
        reserved.push(caddy::CADDY_ADMIN_PORT);
        // W672: the policy's own port reader; an unparsable address fails closed.
        reserved.extend(caddy.reserved_ports()?);
        if let Some(ols_up) = &caddy.ols_upstream
            && let Ok(addr) = ols_up.parse::<std::net::SocketAddr>()
        {
            reserved.push(addr.port());
        }
    }
    let plan_ports = plan.all_ports();
    if !plan_ports.is_empty() && !proxy_site::ports_free(&reserved, &plan_ports) {
        return Err(ExecutorError::BindingDenied);
    }
    // W664 (W662-F5): an app domain binds only unreserved_port_t; refuse before intent.
    if plan_ports
        .iter()
        .any(|port| rustiron_contracts::approval::app_port_selinux_conflict(*port).is_some())
    {
        return Err(ExecutorError::BindingDenied);
    }
    verify_grant(anchor, &loaded, grant.as_bytes(), request.signature)?;
    let fullstack = (plan.schema_version() == 2).then(|| rustiron_journal::AppFullstackSpec {
        ingress: plan.ingress(),
        topology: plan.topology(),
        database: plan.database(),
        blue_green: plan.blue_green(),
        active_slot: rustiron_journal::AppSlot::A,
        standby_port: plan.standby_port(),
        spa_fallback: plan.spa_fallback(),
        frontend_dir: plan.frontend_dir().map(str::to_owned),
        frontend_runtime: plan.frontend_runtime(),
        frontend_entrypoint: plan.frontend_entrypoint().map(str::to_owned),
        frontend_port: plan.frontend_port(),
        frontend_standby_port: plan.frontend_standby_port(),
        sse_prefixes: plan.sse_prefixes().to_vec(),
        strip_api_prefixes: plan.strip_api_prefixes().to_vec(),
    });
    Ok(VerifiedAppProvision {
        intent: ProvisionIntent {
            operation_id: request.operation_id.clone(),
            idempotency_key: request.idempotency_key.clone(),
            grant_id: grant.grant_id().clone(),
            nonce: grant.nonce().clone(),
            plan_digest: plan.digest(),
            grant_digest: Sha256Digest::from_bytes(Sha256::digest(grant.as_bytes()).into()),
            host_id: enrolled.host_id.clone(),
            host_epoch: enrolled.host_epoch.clone(),
            site_id: plan.site_id().clone(),
            hostname: plan.hostname().clone(),
            expires_at: grant.expires_at(),
        },
        enrolled: provisioning,
        facts: rustiron_journal::AppFacts {
            runtime: plan.runtime(),
            port: plan.port(),
            entrypoint: plan.entrypoint().to_owned(),
            worker_entrypoint: plan.worker_entrypoint().map(str::to_owned),
            health_path: plan.health_path().to_owned(),
            env_keys: plan.env_keys().to_vec(),
            memory_max_mib: plan.memory_max_mib(),
            tasks_max: plan.tasks_max(),
            quota_mib: plan.quota_mib(),
            routes: rustiron_journal::ProxyFacts {
                routes: plan.routes().to_vec(),
                websockets: plan.websockets().to_vec(),
            },
        },
        fullstack,
    })
}

/// Every `app_deploy` admission check: enrolled policy, peer, closed plan/grant
/// binding, time, and SSHSIG.
pub(crate) fn verified_app_deploy(
    anchor: &TrustAnchor,
    request: &AdmissionRequest<'_>,
) -> Result<VerifiedAppDeploy, ExecutorError> {
    let loaded = open_signed(anchor, request)?;
    let enrolled = &loaded.policy;
    let plan = rustiron_contracts::approval::AppDeployPlan::decode(request.plan)?;
    let grant = rustiron_contracts::approval::AppDeployGrant::decode(request.grant)?;
    rustiron_contracts::approval::check_app_deploy_binding(
        &plan,
        &grant,
        &rustiron_contracts::approval::AppBindingContext {
            host_id: &enrolled.host_id,
            host_epoch: &enrolled.host_epoch,
            profile_digest: &enrolled.profile_digest,
            requester: &enrolled.requester,
            issuer: &enrolled.issuer,
            signer_policy_epoch: &enrolled.signer_policy_epoch,
            now: request.now,
        },
    )?;
    verify_grant(anchor, &loaded, grant.as_bytes(), request.signature)?;
    Ok(VerifiedAppDeploy {
        intent: rustiron_journal::AppReleaseIntent {
            operation_id: request.operation_id.clone(),
            idempotency_key: request.idempotency_key.clone(),
            grant_id: grant.grant_id().clone(),
            nonce: grant.nonce().clone(),
            plan_digest: plan.digest(),
            grant_digest: Sha256Digest::from_bytes(Sha256::digest(grant.as_bytes()).into()),
            host_id: enrolled.host_id.clone(),
            host_epoch: enrolled.host_epoch.clone(),
            site_id: plan.site_id().clone(),
            release_id: plan.release_id().to_owned(),
            runtime: plan.runtime(),
            artifact_sha256: plan.artifact_sha256().clone(),
            manifest_sha256: plan.manifest_sha256().clone(),
            file_count: plan.file_count(),
            total_bytes: plan.total_bytes(),
            migration_entrypoint: plan.migration_entrypoint().map(str::to_owned),
            capture_operation_id: plan.capture_operation_id().cloned(),
            health_path: plan.health_path().to_owned(),
            expires_at: grant.expires_at(),
        },
        blue_green_cutover: plan.blue_green_cutover(),
    })
}

/// Every `app_lifecycle` admission check: enrolled policy, peer, closed
/// plan/grant binding, time, and SSHSIG.
pub(crate) fn verified_app_lifecycle(
    anchor: &TrustAnchor,
    request: &AdmissionRequest<'_>,
) -> Result<rustiron_journal::AppLifecycleIntent, ExecutorError> {
    let loaded = open_signed(anchor, request)?;
    let enrolled = &loaded.policy;
    let plan = rustiron_contracts::approval::AppLifecyclePlan::decode(request.plan)?;
    let grant = rustiron_contracts::approval::AppLifecycleGrant::decode(request.grant)?;
    rustiron_contracts::approval::check_app_lifecycle_binding(
        &plan,
        &grant,
        &rustiron_contracts::approval::AppBindingContext {
            host_id: &enrolled.host_id,
            host_epoch: &enrolled.host_epoch,
            profile_digest: &enrolled.profile_digest,
            requester: &enrolled.requester,
            issuer: &enrolled.issuer,
            signer_policy_epoch: &enrolled.signer_policy_epoch,
            now: request.now,
        },
    )?;
    verify_grant(anchor, &loaded, grant.as_bytes(), request.signature)?;
    Ok(rustiron_journal::AppLifecycleIntent {
        operation_id: request.operation_id.clone(),
        idempotency_key: request.idempotency_key.clone(),
        grant_id: grant.grant_id().clone(),
        nonce: grant.nonce().clone(),
        plan_digest: plan.digest(),
        grant_digest: Sha256Digest::from_bytes(Sha256::digest(grant.as_bytes()).into()),
        host_id: enrolled.host_id.clone(),
        host_epoch: enrolled.host_epoch.clone(),
        site_id: plan.site_id().clone(),
        action: plan.action(),
        expires_at: grant.expires_at(),
    })
}

/// W441 (D-053): a verified `site_import`. The intent is the provisioning
/// intent of its first step; the other fields are the signed dry-run facts
/// that the import steps recheck against what they observe.
pub(crate) struct VerifiedImport {
    pub intent: ProvisionIntent,
    pub enrolled: policy::ProvisioningPolicy,
    pub quota_limits: quota::QuotaLimits,
    pub archive_sha256: Sha256Digest,
    pub manifest_sha256: Sha256Digest,
    pub file_entries: u64,
    pub file_bytes: u64,
    pub dump_bytes: u64,
    pub target_php: rustiron_contracts::migration::PhpVersion,
    /// D-070: the signed source hostname of a renamed import.
    pub source_hostname: Option<rustiron_contracts::approval::Hostname>,
    pub alias_hostname: Option<rustiron_contracts::approval::Hostname>,
}

/// Every `site_import` admission check: enrolled policy and peer, both the
/// provisioning and the migration enrollment, closed plan/grant binding
/// (signed limits at most the enrolled quota, an enrolled LSPHP version),
/// time and SSHSIG. Nothing is read from the intake or the host here.
pub(crate) fn verified_import(
    anchor: &TrustAnchor,
    request: &AdmissionRequest<'_>,
) -> Result<VerifiedImport, ExecutorError> {
    let loaded = open_signed(anchor, request)?;
    let enrolled = &loaded.policy;
    let (Some(provisioning), Some(migration)) =
        (enrolled.provisioning.clone(), enrolled.migration.as_ref())
    else {
        return Err(ExecutorError::Unavailable);
    };
    let plan = ImportPlan::decode(request.plan)?;
    let grant = ImportGrant::decode(request.grant)?;
    let quota_cap = match provisioning.quota {
        Some(limits) => Some(limits.cap().ok_or(ExecutorError::Unavailable)?),
        None => None,
    };
    check_import_binding(
        &plan,
        &grant,
        &ImportBindingContext {
            host_id: &enrolled.host_id,
            host_epoch: &enrolled.host_epoch,
            profile_digest: &enrolled.profile_digest,
            requester: &enrolled.requester,
            issuer: &enrolled.issuer,
            signer_policy_epoch: &enrolled.signer_policy_epoch,
            php_versions: &migration.php_versions,
            now: request.now,
            quota_cap,
        },
    )?;
    verify_grant(anchor, &loaded, grant.as_bytes(), request.signature)?;
    if let Some(alias) = plan.alias_hostname() {
        let ols = enrolled
            .ols
            .as_ref()
            .filter(|ols| migration.static_alias_http && ols.http_is_loopback())
            .ok_or(ExecutorError::Unavailable)?;
        if ols
            .adopted
            .iter()
            .any(|site| &site.hostname == alias || &site.hostname == plan.hostname())
        {
            return Err(ExecutorError::PreconditionChanged);
        }
    }
    Ok(VerifiedImport {
        intent: ProvisionIntent {
            operation_id: request.operation_id.clone(),
            idempotency_key: request.idempotency_key.clone(),
            grant_id: grant.grant_id().clone(),
            nonce: grant.nonce().clone(),
            plan_digest: plan.digest(),
            grant_digest: Sha256Digest::from_bytes(Sha256::digest(grant.as_bytes()).into()),
            host_id: enrolled.host_id.clone(),
            host_epoch: enrolled.host_epoch.clone(),
            site_id: plan.site_id().clone(),
            hostname: plan.hostname().clone(),
            expires_at: grant.expires_at(),
        },
        enrolled: provisioning,
        quota_limits: plan.quota_limits().into(),
        archive_sha256: plan.archive_sha256().clone(),
        manifest_sha256: plan.manifest_sha256().clone(),
        file_entries: plan.file_entries(),
        file_bytes: plan.file_bytes(),
        dump_bytes: plan.dump_bytes(),
        target_php: plan.target_php().clone(),
        source_hostname: plan.source_hostname().cloned(),
        alias_hostname: plan.alias_hostname().cloned(),
    })
}
