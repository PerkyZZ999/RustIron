//! W846 (item 79): certificate issuance, renewal, and their status reads.

use super::*;

impl Executor {
    /// W462 (D-059): admits one signed `certificate_issue` and asks the
    /// admin helper to run it. A readable result is recorded: `installed`
    /// with the chain's SHA-256 and expiry, or `failed`. A lost or
    /// unreadable reply leaves the row `intent`, an unknown outcome that
    /// blocks other admissions until `fail-certificate` settles it. An exact
    /// repeat returns the stored row and runs nothing.
    pub fn certificate(
        &mut self,
        request: &AdmissionRequest<'_>,
    ) -> Result<Admitted<rustiron_journal::Certificate>, ExecutorError> {
        let intent = crate::verified_certificate(&self.anchor, request)?;
        self.check_identity(&intent.host_id, &intent.host_epoch)?;
        let now = request.now.ok_or(ExecutorError::TimeDenied)?;
        // W480 (W479-F2): a site that cannot take this certificate is a
        // precondition, not a replay. An exact repeat still answers from
        // the journal, which repeats every check in its transaction.
        if self
            .journal
            .certificate_status(&intent.operation_id)?
            .is_none()
        {
            let provision = self.journal.provision_for_site(&intent.site_id)?;
            certificate_precondition(provision.as_ref(), &self.journal.ejected_sites()?, &intent)?;
            if let Some(alias) = &intent.alias_hostname {
                let provision = provision.ok_or(ExecutorError::PreconditionChanged)?;
                if self
                    .journal
                    .import_alias(&provision.intent.operation_id)?
                    .as_ref()
                    != Some(alias)
                {
                    return Err(ExecutorError::PreconditionChanged);
                }
                let generation = crate::certificate::require_pair_mapping(
                    &provision::SiteLayout::derive(&intent.site_id).account,
                    &intent.hostname,
                    alias,
                    false,
                )?;
                if Some(generation) != self.ols_established()? {
                    return Err(ExecutorError::Drift);
                }
            }
        }
        let row = match self.admit(signed_inputs(request)?, |journal| {
            journal.record_certificate(&intent, now)
        })? {
            rustiron_journal::Admitted::Existing(existing) => {
                return Ok(rustiron_journal::Admitted::Existing(existing));
            }
            rustiron_journal::Admitted::New(row) => row,
        };
        let socket = self
            .anchor
            .admin_socket
            .clone()
            .ok_or(ExecutorError::Unavailable)?;
        let reply = admin_helper::request(
            &socket,
            &AdminRequest {
                operation_id: row.intent.operation_id.clone(),
                step: AdminStep::CertificateIssue,
            },
        )?;
        let installed = match reply {
            admin_helper::Reply::Done(Some(payload)) => {
                Some(parse_installed(&payload).ok_or(ExecutorError::Unavailable)?)
            }
            admin_helper::Reply::Done(None) => return Err(ExecutorError::Unavailable),
            admin_helper::Reply::Refused(ExecutorError::Drift)
                if row.intent.alias_hostname.is_some() =>
            {
                return Err(ExecutorError::Drift);
            }
            // W674: the previous certificate could not be restored, so
            // `failed` ("nothing new is served") would be unproven; the row
            // stays `intent` for reconciliation.
            admin_helper::Reply::Refused(ExecutorError::RollbackFailed) => {
                return Err(ExecutorError::RollbackFailed);
            }
            admin_helper::Reply::Refused(error) => {
                self.journal
                    .finish_certificate(&row.intent.operation_id, None)?;
                return Err(error);
            }
        };
        let finished = self.journal.finish_certificate(
            &row.intent.operation_id,
            installed.as_ref().map(|(sha, not_after)| (sha, *not_after)),
        )?;
        Ok(rustiron_journal::Admitted::New(finished))
    }

    /// W464 (D-060): renews every due site under its issuance's standing
    /// grant, one at a time. Each renewal's intent is journaled before the
    /// helper runs it; a readable outcome is recorded, and a lost reply
    /// leaves it `intent` and stops this round. Returns how many renewals
    /// were installed.
    pub fn renew_due(&mut self) -> Result<usize, ExecutorError> {
        let Some(socket) = self.anchor.admin_socket.clone() else {
            return Ok(0);
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|elapsed| Timestamp::try_from(elapsed.as_secs()).ok())
            .ok_or(ExecutorError::TimeDenied)?;
        let mut installed = 0;
        for target in self.journal.due_renewals(now)? {
            if let Some(alias) = &target.alias_hostname {
                if !load_state_policy(&self.anchor)?
                    .policy
                    .alias_certificate_enabled()
                {
                    continue;
                }
                match crate::certificate::require_pair_mapping(
                    &provision::SiteLayout::derive(&target.site_id).account,
                    &target.hostname,
                    alias,
                    true,
                ) {
                    Ok(generation) if Some(generation.clone()) == self.ols_established()? => {}
                    Ok(_) => return Err(ExecutorError::Drift),
                    Err(ExecutorError::PreconditionChanged) => continue,
                    Err(error) => return Err(error),
                }
            }
            let renewal_id = Id::try_from(format!("rn_{}", crate::ols::stage::random_hex()?))
                .map_err(|_| ExecutorError::Unavailable)?;
            let renewal = self.journal.begin_renewal(&target, &renewal_id, now)?;
            let reply = admin_helper::request(
                &socket,
                &AdminRequest {
                    operation_id: renewal.renewal_id.clone(),
                    step: AdminStep::CertificateRenew,
                },
            )?;
            let outcome = match reply {
                admin_helper::Reply::Done(Some(payload)) => {
                    Some(parse_installed(&payload).ok_or(ExecutorError::Unavailable)?)
                }
                admin_helper::Reply::Done(None) => return Err(ExecutorError::Unavailable),
                admin_helper::Reply::Refused(ExecutorError::Drift)
                    if target.alias_hostname.is_some() =>
                {
                    return Err(ExecutorError::Drift);
                }
                admin_helper::Reply::Refused(_) => None,
            };
            self.journal.finish_renewal(
                &renewal.renewal_id,
                outcome.as_ref().map(|(sha, not_after)| (sha, *not_after)),
            )?;
            eprintln!(
                "{}",
                serde_json::json!({
                    "scope": "certificate_renew",
                    "site": target.site_id.as_str(),
                    "renewal": renewal.renewal_id.as_str(),
                    "state": if outcome.is_some() { "installed" } else { "failed" },
                })
            );
            installed += usize::from(outcome.is_some());
        }
        Ok(installed)
    }

    /// W464: the stored renewal, for status.
    pub fn renewal_status(
        &self,
        renewal_id: &Id,
    ) -> Result<Option<rustiron_journal::Renewal>, ExecutorError> {
        Ok(self.journal.renewal_status(renewal_id)?)
    }

    /// W462: the stored issuance, for status and replies.
    pub fn certificate_status(
        &self,
        operation_id: &Id,
    ) -> Result<Option<rustiron_journal::Certificate>, ExecutorError> {
        Ok(self.journal.certificate_status(operation_id)?)
    }

    /// W462: the operator's settlement of an issuance left `intent` by a
    /// lost reply, after checking the host. It records `failed`; nothing is
    /// served from it, and a new issuance installs a fresh chain.
    pub fn fail_certificate(
        &mut self,
        operation_id: &Id,
    ) -> Result<rustiron_journal::Certificate, ExecutorError> {
        Ok(self.journal.finish_certificate(operation_id, None)?)
    }
}

/// W480 (W479-F2): a certificate needs a served site of exactly the signed
/// hostname: a succeeded or adopted provision that is not ejected.
pub(super) fn certificate_precondition(
    provision: Option<&rustiron_journal::Provision>,
    ejected: &[rustiron_contracts::approval::SiteId],
    intent: &rustiron_journal::CertificateIntent,
) -> Result<(), ExecutorError> {
    let served = provision.is_some_and(|provision| {
        provision.intent.hostname == intent.hostname
            && matches!(
                provision.state,
                rustiron_journal::ProvisionState::Succeeded
                    | rustiron_journal::ProvisionState::Adopted
            )
    });
    if served && !ejected.contains(&intent.site_id) {
        Ok(())
    } else {
        Err(ExecutorError::PreconditionChanged)
    }
}

/// W462: the helper's `<sha256> <not_after>` certificate reply.
pub(super) fn parse_installed(payload: &str) -> Option<(Sha256Digest, Timestamp)> {
    let (sha, not_after) = payload.split_once(' ')?;
    Some((
        Sha256Digest::try_from(sha.to_owned()).ok()?,
        Timestamp::try_from(not_after.parse::<u64>().ok()?).ok()?,
    ))
}

/// W464 (D-060): fewer than this many seconds before expiry is a finding.
pub(super) const EXPIRY_WARNING_SECONDS: u64 = 14 * 24 * 3600;

/// W464: `expired`, `expires_soon` (under 14 days), `renewal_failed`, or
/// `None` for a healthy served certificate. An unknown clock (0) reports
/// nothing rather than a false finding.
pub(crate) fn certificate_finding_str(
    served: &rustiron_journal::ObservedCertificate,
    now: u64,
) -> Option<&'static str> {
    if now == 0 {
        return None;
    }
    if served.not_after <= now {
        Some("expired")
    } else if served.not_after - now < EXPIRY_WARNING_SECONDS {
        Some("expires_soon")
    } else if served.last_renewal_failed {
        Some("renewal_failed")
    } else {
        None
    }
}

/// W464: [`certificate_finding_str`] rendered as JSON (`null` when healthy).
pub(super) fn certificate_finding(
    served: &rustiron_journal::ObservedCertificate,
    now: u64,
) -> serde_json::Value {
    certificate_finding_str(served, now).map_or(serde_json::Value::Null, Into::into)
}

#[cfg(test)]
mod certificate_precondition_tests {
    use super::{ExecutorError, certificate_precondition};
    use rustiron_contracts::approval::{Hostname, Sha256Digest, SiteId};
    use rustiron_contracts::{Id, Timestamp};
    use rustiron_journal::{CertificateIntent, Provision, ProvisionIntent, ProvisionState};

    fn id(text: &str) -> Id {
        Id::try_from(text.to_owned()).unwrap()
    }

    fn host(text: &str) -> Hostname {
        Hostname::try_from(text.to_owned()).unwrap()
    }

    fn site() -> SiteId {
        SiteId::try_from("acamt".to_owned()).unwrap()
    }

    fn provision(hostname: &str, state: ProvisionState) -> Provision {
        Provision {
            intent: ProvisionIntent {
                operation_id: id("op_imp"),
                idempotency_key: id("idem_imp"),
                grant_id: id("grant_imp"),
                nonce: id("nonce_imp"),
                plan_digest: Sha256Digest::try_from("a".repeat(64)).unwrap(),
                grant_digest: Sha256Digest::try_from("b".repeat(64)).unwrap(),
                host_id: id("host"),
                host_epoch: id("epoch"),
                site_id: site(),
                hostname: host(hostname),
                expires_at: Timestamp::try_from(10_000).unwrap(),
            },
            state,
            steps: Vec::new(),
        }
    }

    fn intent(hostname: &str) -> CertificateIntent {
        CertificateIntent {
            operation_id: id("op_cert"),
            idempotency_key: id("idem_cert"),
            grant_id: id("grant_cert"),
            nonce: id("nonce_cert"),
            plan_digest: Sha256Digest::try_from("c".repeat(64)).unwrap(),
            grant_digest: Sha256Digest::try_from("d".repeat(64)).unwrap(),
            host_id: id("host"),
            host_epoch: id("epoch"),
            site_id: site(),
            hostname: host(hostname),
            alias_hostname: None,
            expires_at: Timestamp::try_from(10_000).unwrap(),
            renew_until: None,
        }
    }

    /// W479-F2: each reason a site cannot take the certificate is
    /// `PRECONDITION_CHANGED`, never a replay.
    #[test]
    fn only_a_served_site_of_the_signed_hostname_takes_a_certificate() {
        let name = "testwp.example.test";
        let ok = |p: Option<&Provision>, ejected: &[SiteId], h: &str| {
            certificate_precondition(p, ejected, &intent(h))
        };
        for state in [ProvisionState::Succeeded, ProvisionState::Adopted] {
            assert_eq!(ok(Some(&provision(name, state)), &[], name), Ok(()));
        }
        let refused = Err(ExecutorError::PreconditionChanged);
        let served = provision(name, ProvisionState::Succeeded);
        assert_eq!(
            ok(Some(&served), &[], "acamt.example.test"),
            refused,
            "other hostname"
        );
        assert_eq!(ok(None, &[], name), refused, "no site");
        assert_eq!(ok(Some(&served), &[site()], name), refused, "ejected");
        for state in [ProvisionState::Running, ProvisionState::Quarantined] {
            assert_eq!(ok(Some(&provision(name, state)), &[], name), refused);
        }
    }
}

#[cfg(test)]
mod certificate_finding_tests {
    use super::certificate_finding;

    fn served(not_after: u64, failed: bool) -> rustiron_journal::ObservedCertificate {
        rustiron_journal::ObservedCertificate {
            site_id: "blog1".to_owned(),
            hostname: "blog1.example.test".to_owned(),
            certificate_sha256: "a".repeat(64),
            not_after,
            last_renewal_failed: failed,
            ejected: false,
        }
    }

    #[test]
    fn a_restore_probes_only_the_sites_its_generation_names() {
        // W519-F1: an offline site is not probed; an ejected one always is.
        let site = |account: &str, ejected: bool| crate::ols::ServedSite {
            account: account.to_owned(),
            hostname: format!("{}.example.test", &account[3..])
                .try_into()
                .unwrap(),
            alias_hostname: None,
            ejected,
            static_ejected: false,
            lscache: false,
            tls: None,
            tls_alias: None,
            acme: false,
            proxy: None,
        };
        let registered = vec![
            site("rs_blog1", false),
            site("rs_blog2", false),
            site("rs_gone", true),
        ];
        let probed: Vec<_> =
            crate::durable::ols_reconcile::generation_sites(registered, &["rs_blog1".to_owned()])
                .into_iter()
                .map(|site| site.account)
                .collect();
        assert_eq!(probed, ["rs_blog1", "rs_gone"]);
    }

    #[test]
    fn expiry_and_failed_renewal_are_findings() {
        let day = 24 * 3600;
        let now = 1_000 * day;
        assert_eq!(certificate_finding(&served(now, false), now), "expired");
        assert_eq!(
            certificate_finding(&served(now + 13 * day, false), now),
            "expires_soon"
        );
        assert_eq!(
            certificate_finding(&served(now + 60 * day, true), now),
            "renewal_failed"
        );
        assert!(certificate_finding(&served(now + 60 * day, false), now).is_null());
        assert!(
            certificate_finding(&served(1, false), 0).is_null(),
            "unknown clock"
        );
    }
}
