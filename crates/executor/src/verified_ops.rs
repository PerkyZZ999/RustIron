//! W883 (item 122): the admission checks of DNS, update, OLS, capture, probe, eject, and re-adoption plans.

use crate::*;

/// W563 (D-091): the verified signed zone import, with the enrolled `dns`
/// section it runs under.
pub(crate) fn verified_dns_import(
    anchor: &TrustAnchor,
    request: &AdmissionRequest<'_>,
) -> Result<(rustiron_journal::DnsImportIntent, dns::DnsPolicy), ExecutorError> {
    let loaded = open_signed(anchor, request)?;
    let enrolled = &loaded.policy;
    let dns = enrolled.dns.clone().ok_or(ExecutorError::Unavailable)?;
    let plan = rustiron_contracts::approval::DnsImportPlan::decode(request.plan)?;
    let grant = rustiron_contracts::approval::DnsImportGrant::decode(request.grant)?;
    rustiron_contracts::approval::check_dns_import_binding(
        &plan,
        &grant,
        &rustiron_contracts::approval::DnsBindingContext {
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
    Ok((
        rustiron_journal::DnsImportIntent {
            operation_id: request.operation_id.clone(),
            idempotency_key: request.idempotency_key.clone(),
            grant_id: grant.grant_id().clone(),
            nonce: grant.nonce().clone(),
            plan_digest: plan.digest(),
            grant_digest: Sha256Digest::from_bytes(Sha256::digest(grant.as_bytes()).into()),
            host_id: enrolled.host_id.clone(),
            host_epoch: enrolled.host_epoch.clone(),
            zone: plan.zone().clone(),
            zone_sha256: plan.zone_sha256().clone(),
            record_sets: plan.record_sets(),
            expires_at: grant.expires_at(),
        },
        dns,
    ))
}

/// W565 (D-091): the verified signed record change: its plan, and its
/// intent without the sets read before intent.
pub(crate) fn verified_dns_change(
    anchor: &TrustAnchor,
    request: &AdmissionRequest<'_>,
) -> Result<
    (
        rustiron_contracts::approval::DnsChangePlan,
        rustiron_journal::DnsChangeIntent,
    ),
    ExecutorError,
> {
    let loaded = open_signed(anchor, request)?;
    let enrolled = &loaded.policy;
    if enrolled.dns.is_none() {
        return Err(ExecutorError::Unavailable);
    }
    let plan = rustiron_contracts::approval::DnsChangePlan::decode(request.plan)?;
    let grant = rustiron_contracts::approval::DnsChangeGrant::decode(request.grant)?;
    rustiron_contracts::approval::check_dns_change_binding(
        &plan,
        &grant,
        &rustiron_contracts::approval::DnsBindingContext {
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
    let intent = rustiron_journal::DnsChangeIntent {
        operation_id: request.operation_id.clone(),
        idempotency_key: request.idempotency_key.clone(),
        grant_id: grant.grant_id().clone(),
        nonce: grant.nonce().clone(),
        plan_digest: plan.digest(),
        grant_digest: Sha256Digest::from_bytes(Sha256::digest(grant.as_bytes()).into()),
        host_id: enrolled.host_id.clone(),
        host_epoch: enrolled.host_epoch.clone(),
        zone: plan.zone().clone(),
        sets: Vec::new(),
        expires_at: grant.expires_at(),
    };
    Ok((plan, intent))
}

/// W515 (D-084): the verified signed WordPress plugin and theme update.
pub(crate) fn verified_update(
    anchor: &TrustAnchor,
    request: &AdmissionRequest<'_>,
) -> Result<rustiron_journal::UpdateIntent, ExecutorError> {
    let loaded = open_signed(anchor, request)?;
    let enrolled = &loaded.policy;
    if enrolled.provisioning.is_none() {
        return Err(ExecutorError::Unavailable);
    }
    let plan = rustiron_contracts::approval::SiteUpdatePlan::decode(request.plan)?;
    let grant = rustiron_contracts::approval::SiteUpdateGrant::decode(request.grant)?;
    rustiron_contracts::approval::check_update_binding(
        &plan,
        &grant,
        &rustiron_contracts::approval::UpdateBindingContext {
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
    Ok(rustiron_journal::UpdateIntent {
        operation_id: request.operation_id.clone(),
        idempotency_key: request.idempotency_key.clone(),
        grant_id: grant.grant_id().clone(),
        nonce: grant.nonce().clone(),
        plan_digest: plan.digest(),
        grant_digest: Sha256Digest::from_bytes(Sha256::digest(grant.as_bytes()).into()),
        host_id: enrolled.host_id.clone(),
        host_epoch: enrolled.host_epoch.clone(),
        site_id: plan.site_id().clone(),
        capture_operation_id: plan.capture_operation_id().clone(),
        recipe_digest: plan.recipe_digest().clone(),
        components: plan.components().to_vec(),
        expires_at: grant.expires_at(),
    })
}

/// Admission for the lab OLS `config_activate`: enrolled policy and peer,
/// closed plan/grant binding, time and SSHSIG. Returns the plan, the grant
/// digests/ids and the enrolled listener policy; no host state is read here.
pub(crate) fn verified_ols(
    anchor: &TrustAnchor,
    request: &AdmissionRequest<'_>,
) -> Result<(OlsPlan, OlsGrant, policy::Policy), ExecutorError> {
    let loaded = open_signed(anchor, request)?;
    let enrolled = &loaded.policy;
    if enrolled.ols.is_none() {
        return Err(ExecutorError::Unavailable);
    }
    let plan = OlsPlan::decode(request.plan)?;
    let grant = OlsGrant::decode(request.grant)?;
    // W368: a page-cache opt-in names the executor's own recipe pin.
    if plan
        .page_cache()
        .is_some_and(|opt_in| opt_in.recipe_digest() != &page_cache::recipe_digest(opt_in.recipe()))
    {
        return Err(ExecutorError::BindingDenied);
    }
    check_ols_binding(
        &plan,
        &grant,
        &OlsBindingContext {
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
    Ok((plan, grant, loaded.policy))
}

/// Admission for the lab `backup_capture`: enrolled policy and peer, the
/// enrolled destination, closed binding, time and SSHSIG.
pub(crate) fn verified_capture(
    anchor: &TrustAnchor,
    request: &AdmissionRequest<'_>,
) -> Result<(CapturePlan, CaptureGrant, policy::Policy), ExecutorError> {
    policy::require_lab_backup()?;
    let loaded = open_signed(anchor, request)?;
    let enrolled = &loaded.policy;
    if enrolled.backup.is_none() || enrolled.provisioning.is_none() {
        return Err(ExecutorError::Unavailable);
    }
    let plan = CapturePlan::decode(request.plan)?;
    let grant = CaptureGrant::decode(request.grant)?;
    check_capture_binding(
        &plan,
        &grant,
        &CaptureBindingContext {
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
    Ok((plan, grant, loaded.policy))
}

/// Admission for the lab `restore_probe`: enrolled policy and peer, the
/// enrolled destination, closed binding, time and SSHSIG.
pub(crate) fn verified_probe(
    anchor: &TrustAnchor,
    request: &AdmissionRequest<'_>,
) -> Result<(ProbePlan, ProbeGrant, policy::Policy), ExecutorError> {
    policy::require_lab_backup()?;
    let loaded = open_signed(anchor, request)?;
    let enrolled = &loaded.policy;
    if enrolled.backup.is_none() || enrolled.provisioning.is_none() {
        return Err(ExecutorError::Unavailable);
    }
    let plan = ProbePlan::decode(request.plan)?;
    let grant = ProbeGrant::decode(request.grant)?;
    check_probe_binding(
        &plan,
        &grant,
        &ProbeBindingContext {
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
    Ok((plan, grant, loaded.policy))
}

/// Admission for the lab `site_eject`: the same enrolled policy, peer, closed
/// binding, time and SSHSIG checks as `config_activate`.
pub(crate) fn verified_eject(
    anchor: &TrustAnchor,
    request: &AdmissionRequest<'_>,
) -> Result<(EjectPlan, EjectGrant, policy::Policy), ExecutorError> {
    let loaded = open_signed(anchor, request)?;
    let enrolled = &loaded.policy;
    if enrolled.ols.is_none() || enrolled.provisioning.is_none() {
        return Err(ExecutorError::Unavailable);
    }
    let plan = EjectPlan::decode(request.plan)?;
    let grant = EjectGrant::decode(request.grant)?;
    check_eject_binding(
        &plan,
        &grant,
        &EjectBindingContext {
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
    Ok((plan, grant, loaded.policy))
}

/// Admission for `site_readopt` (W372, D-030): enrolled policy and peer,
/// enrolled provisioning (and OLS for the generation form), closed binding
/// (a site form's signed limits at most the enrolled quota), time and
/// SSHSIG. Reads no host state.
pub(crate) fn verified_readopt(
    anchor: &TrustAnchor,
    request: &AdmissionRequest<'_>,
) -> Result<(ReadoptPlan, ReadoptGrant, policy::Policy), ExecutorError> {
    let loaded = open_signed(anchor, request)?;
    let enrolled = &loaded.policy;
    let provisioning = enrolled
        .provisioning
        .as_ref()
        .ok_or(ExecutorError::Unavailable)?;
    let plan = ReadoptPlan::decode(request.plan)?;
    let grant = ReadoptGrant::decode(request.grant)?;
    if plan.generation().is_some() && enrolled.ols.is_none() {
        return Err(ExecutorError::Unavailable);
    }
    let quota_cap = match provisioning.quota {
        Some(limits) => Some(limits.cap().ok_or(ExecutorError::Unavailable)?),
        None => None,
    };
    check_readopt_binding(
        &plan,
        &grant,
        &ReadoptBindingContext {
            host_id: &enrolled.host_id,
            host_epoch: &enrolled.host_epoch,
            profile_digest: &enrolled.profile_digest,
            requester: &enrolled.requester,
            issuer: &enrolled.issuer,
            signer_policy_epoch: &enrolled.signer_policy_epoch,
            quota_cap,
            now: request.now,
        },
    )?;
    verify_grant(anchor, &loaded, grant.as_bytes(), request.signature)?;
    Ok((plan, grant, loaded.policy))
}
