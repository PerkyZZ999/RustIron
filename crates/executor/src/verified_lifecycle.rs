//! W883 (item 122): the admission checks of certificate, scrub, retire, delete, clone scrub, restore, quota, and credential rotation plans, and the DNS enrollment read.

use crate::*;

/// W462 (D-059): every signed `certificate_issue` admission check: enrolled
/// policy and peer, the ACME and OLS TLS enrollment, closed plan/grant
/// binding, time and SSHSIG. The journal then checks the site and hostname.
pub(crate) fn verified_certificate(
    anchor: &TrustAnchor,
    request: &AdmissionRequest<'_>,
) -> Result<rustiron_journal::CertificateIntent, ExecutorError> {
    let loaded = open_signed(anchor, request)?;
    let enrolled = &loaded.policy;
    let tls_enrolled = enrolled
        .ols
        .as_ref()
        .is_some_and(|ols| ols.tls_address.is_some());
    if enrolled.acme.is_none() || !tls_enrolled {
        return Err(ExecutorError::Unavailable);
    }
    let plan = CertificatePlan::decode(request.plan)?;
    let grant = CertificateGrant::decode(request.grant)?;
    check_certificate_binding(
        &plan,
        &grant,
        &CertificateBindingContext {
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
    if plan.alias_hostname().is_some() && !enrolled.alias_certificate_enabled() {
        return Err(ExecutorError::Unavailable);
    }
    Ok(rustiron_journal::CertificateIntent {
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
        alias_hostname: plan.alias_hostname().cloned(),
        expires_at: grant.expires_at(),
        renew_until: plan.renew_until(),
    })
}

/// W459 (D-057): every signed `import_scrub` admission check: enrolled
/// policy and peer, the migration enrollment, closed plan/grant binding,
/// time and SSHSIG. The journal then checks the import itself.
pub(crate) fn verified_scrub(
    anchor: &TrustAnchor,
    request: &AdmissionRequest<'_>,
) -> Result<rustiron_journal::ScrubIntent, ExecutorError> {
    let loaded = open_signed(anchor, request)?;
    let enrolled = &loaded.policy;
    if enrolled.migration.is_none() {
        return Err(ExecutorError::Unavailable);
    }
    let plan = ScrubPlan::decode(request.plan)?;
    let grant = ScrubGrant::decode(request.grant)?;
    check_scrub_binding(
        &plan,
        &grant,
        &ScrubBindingContext {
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
    Ok(rustiron_journal::ScrubIntent {
        operation_id: request.operation_id.clone(),
        idempotency_key: request.idempotency_key.clone(),
        grant_id: grant.grant_id().clone(),
        nonce: grant.nonce().clone(),
        plan_digest: plan.digest(),
        grant_digest: Sha256Digest::from_bytes(Sha256::digest(grant.as_bytes()).into()),
        host_id: enrolled.host_id.clone(),
        host_epoch: enrolled.host_epoch.clone(),
        import_operation_id: plan.import_operation_id().clone(),
        site_id: plan.site_id().clone(),
        archive_sha256: plan.archive_sha256().clone(),
        expires_at: grant.expires_at(),
    })
}

/// W508 (D-080): the verified signed retirement of a quarantined site.
pub(crate) fn verified_retire(
    anchor: &TrustAnchor,
    request: &AdmissionRequest<'_>,
) -> Result<rustiron_journal::RetireIntent, ExecutorError> {
    let loaded = open_signed(anchor, request)?;
    let enrolled = &loaded.policy;
    if enrolled.provisioning.is_none() {
        return Err(ExecutorError::Unavailable);
    }
    let plan = rustiron_contracts::approval::RetirePlan::decode(request.plan)?;
    let grant = rustiron_contracts::approval::RetireGrant::decode(request.grant)?;
    rustiron_contracts::approval::check_retire_binding(
        &plan,
        &grant,
        &rustiron_contracts::approval::RetireBindingContext {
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
    Ok(rustiron_journal::RetireIntent {
        operation_id: request.operation_id.clone(),
        idempotency_key: request.idempotency_key.clone(),
        grant_id: grant.grant_id().clone(),
        nonce: grant.nonce().clone(),
        plan_digest: plan.digest(),
        grant_digest: Sha256Digest::from_bytes(Sha256::digest(grant.as_bytes()).into()),
        host_id: enrolled.host_id.clone(),
        host_epoch: enrolled.host_epoch.clone(),
        provision_operation_id: plan.provision_operation_id().clone(),
        site_id: plan.site_id().clone(),
        expires_at: grant.expires_at(),
    })
}

/// W522 (D-085): the verified signed deletion of a live site.
pub(crate) fn verified_delete(
    anchor: &TrustAnchor,
    request: &AdmissionRequest<'_>,
) -> Result<rustiron_journal::DeleteIntent, ExecutorError> {
    let loaded = open_signed(anchor, request)?;
    let enrolled = &loaded.policy;
    if enrolled.provisioning.is_none() {
        return Err(ExecutorError::Unavailable);
    }
    let plan = rustiron_contracts::approval::DeletePlan::decode(request.plan)?;
    let grant = rustiron_contracts::approval::DeleteGrant::decode(request.grant)?;
    rustiron_contracts::approval::check_delete_binding(
        &plan,
        &grant,
        &rustiron_contracts::approval::DeleteBindingContext {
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
    Ok(rustiron_journal::DeleteIntent {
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
        capture_operation_id: plan.capture_operation_id().cloned(),
        expires_at: grant.expires_at(),
    })
}

/// W550 (D-091): the `pdns.conf` rendered from the enrolled `dns`
/// section, for the operator's review. Read only; a host without the
/// section is not enrolled for DNS.
pub fn dns_config(anchor: &TrustAnchor) -> Result<String, ExecutorError> {
    let owner = anchor.owner_uid;
    let loaded = policy::load(
        &files::open_trusted_directory(&anchor.policy_dir, owner)?,
        owner,
    )?;
    loaded
        .policy
        .dns
        .as_ref()
        .map(dns::DnsPolicy::render)
        .ok_or(ExecutorError::NotEnrolled)
}

/// W538 (D-078): the verified signed scrub of a quarantined clone.
pub(crate) fn verified_clone_scrub(
    anchor: &TrustAnchor,
    request: &AdmissionRequest<'_>,
) -> Result<rustiron_journal::CloneScrubIntent, ExecutorError> {
    let loaded = open_signed(anchor, request)?;
    let enrolled = &loaded.policy;
    if enrolled.provisioning.is_none() {
        return Err(ExecutorError::Unavailable);
    }
    let plan = rustiron_contracts::approval::CloneScrubPlan::decode(request.plan)?;
    let grant = rustiron_contracts::approval::CloneScrubGrant::decode(request.grant)?;
    rustiron_contracts::approval::check_clone_scrub_binding(
        &plan,
        &grant,
        &rustiron_contracts::approval::CloneScrubBindingContext {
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
    Ok(rustiron_journal::CloneScrubIntent {
        operation_id: request.operation_id.clone(),
        idempotency_key: request.idempotency_key.clone(),
        grant_id: grant.grant_id().clone(),
        nonce: grant.nonce().clone(),
        plan_digest: plan.digest(),
        grant_digest: Sha256Digest::from_bytes(Sha256::digest(grant.as_bytes()).into()),
        host_id: enrolled.host_id.clone(),
        host_epoch: enrolled.host_epoch.clone(),
        site_id: plan.site_id().clone(),
        clone_operation_id: plan.clone_operation_id().clone(),
        expires_at: grant.expires_at(),
    })
}

/// W543 (D-089): the verified signed restore of a live site, with the
/// digest of the enrolled destination that its pins name.
pub(crate) fn verified_restore(
    anchor: &TrustAnchor,
    request: &AdmissionRequest<'_>,
) -> Result<(rustiron_journal::RestoreIntent, Sha256Digest), ExecutorError> {
    let loaded = open_signed(anchor, request)?;
    let enrolled = &loaded.policy;
    if enrolled.provisioning.is_none() {
        return Err(ExecutorError::Unavailable);
    }
    let plan = rustiron_contracts::approval::RestorePlan::decode(request.plan)?;
    let grant = rustiron_contracts::approval::RestoreGrant::decode(request.grant)?;
    rustiron_contracts::approval::check_restore_binding(
        &plan,
        &grant,
        &rustiron_contracts::approval::ProductBackupBindingContext {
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
    // The pins name the destination as it is enrolled now.
    let source = plan.source();
    let destination = loaded
        .product_backup
        .as_ref()
        .ok_or(ExecutorError::Unavailable)?;
    if destination.destination_id() != &source.destination_id
        || destination.digest() != source.destination_policy_digest
        || destination.repository_id(plan.site_id()) != Some(&source.repository_id)
    {
        return Err(ExecutorError::PreconditionChanged);
    }
    Ok((
        rustiron_journal::RestoreIntent {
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
            scope: plan.scope(),
            capture_operation_id: source.capture_operation_id.clone(),
            snapshot_id: source.snapshot_id.clone(),
            manifest_sha256: source.manifest_sha256.clone(),
            safety_capture_operation_id: plan.safety_capture_operation_id().clone(),
            expires_at: grant.expires_at(),
        },
        destination.digest(),
    ))
}

/// W535 (D-088): the verified signed change of a site's quota.
pub(crate) fn verified_quota(
    anchor: &TrustAnchor,
    request: &AdmissionRequest<'_>,
) -> Result<rustiron_journal::QuotaChangeIntent, ExecutorError> {
    let loaded = open_signed(anchor, request)?;
    let enrolled = &loaded.policy;
    if enrolled.provisioning.is_none() {
        return Err(ExecutorError::Unavailable);
    }
    let plan = rustiron_contracts::approval::QuotaPlan::decode(request.plan)?;
    let grant = rustiron_contracts::approval::QuotaGrant::decode(request.grant)?;
    rustiron_contracts::approval::check_quota_binding(
        &plan,
        &grant,
        &rustiron_contracts::approval::QuotaBindingContext {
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
    Ok(rustiron_journal::QuotaChangeIntent {
        operation_id: request.operation_id.clone(),
        idempotency_key: request.idempotency_key.clone(),
        grant_id: grant.grant_id().clone(),
        nonce: grant.nonce().clone(),
        plan_digest: plan.digest(),
        grant_digest: Sha256Digest::from_bytes(Sha256::digest(grant.as_bytes()).into()),
        host_id: enrolled.host_id.clone(),
        host_epoch: enrolled.host_epoch.clone(),
        site_id: plan.site_id().clone(),
        block_hard_kib: plan.quota_limits().block_hard_kib(),
        inode_hard: plan.quota_limits().inode_hard(),
        expires_at: grant.expires_at(),
    })
}

/// W609 (D-100): verifies peer identity, closed `site_credential_rotate`
/// plan/grant binding, validity window, and SSHSIG grant signature.
pub(crate) fn verified_credential_rotate(
    anchor: &TrustAnchor,
    request: &AdmissionRequest<'_>,
) -> Result<rustiron_journal::CredentialRotateIntent, ExecutorError> {
    let loaded = open_signed(anchor, request)?;
    let enrolled = &loaded.policy;
    let plan = rustiron_contracts::approval::CredentialRotatePlan::decode(request.plan)?;
    let grant = rustiron_contracts::approval::CredentialRotateGrant::decode(request.grant)?;
    rustiron_contracts::approval::check_credential_rotate_binding(
        &plan,
        &grant,
        &rustiron_contracts::approval::CredentialRotateBindingContext {
            host_id: &enrolled.host_id,
            host_epoch: &enrolled.host_epoch,
            profile_digest: &enrolled.profile_digest,
            expected_requester: &enrolled.requester,
            expected_issuer: &enrolled.issuer,
            expected_signer_policy_epoch: &enrolled.signer_policy_epoch,
            now: request.now,
        },
    )?;
    verify_grant(anchor, &loaded, grant.as_bytes(), request.signature)?;
    Ok(rustiron_journal::CredentialRotateIntent {
        operation_id: request.operation_id.clone(),
        idempotency_key: request.idempotency_key.clone(),
        grant_id: grant.grant_id().clone(),
        nonce: grant.nonce().clone(),
        plan_digest: plan.digest(),
        grant_digest: grant.digest(),
        host_id: enrolled.host_id.clone(),
        host_epoch: enrolled.host_epoch.clone(),
        site_id: plan.site_id().clone(),
        hostname: plan.hostname().clone(),
        target: plan.target(),
        expires_at: grant.expires_at(),
    })
}
