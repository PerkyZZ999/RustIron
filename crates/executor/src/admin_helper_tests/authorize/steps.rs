//! Provision, restore, DNS, and scrub steps follow the journal.

use super::*;

#[test]
fn provision_step_targets_come_from_the_journal() {
    let record = provision(ProvisionStep::Account, StepState::Intent);
    let action = authorize(
        EXECUTOR,
        EXECUTOR,
        &ask(AdminStep::ProvisionStep),
        Record::Provision(&record),
    );
    assert_eq!(
        action,
        Ok(AdminAction {
            step: AdminStep::ProvisionStep,
            account: "rs_blog1".to_owned(),
            root: PathBuf::from("/srv/sites/rs_blog1"),
        })
    );
}

#[test]
fn wrong_peer_is_refused_first() {
    let record = provision(ProvisionStep::Account, StepState::Intent);
    assert_eq!(
        authorize(
            1000,
            EXECUTOR,
            &ask(AdminStep::ProvisionStep),
            Record::Provision(&record)
        ),
        Err(ExecutorError::PeerDenied)
    );
}

#[test]
fn only_the_current_provision_step_is_authorized() {
    let deny = Err(ExecutorError::BindingDenied);
    let run = AdminStep::ProvisionStep;
    let cases = [
        // Step already done, not in intent.
        (provision(ProvisionStep::Account, StepState::Done), run),
        // Failed step.
        (provision(ProvisionStep::Labels, StepState::Failed), run),
        // Steps of other verbs.
        (
            provision(ProvisionStep::Account, StepState::Intent),
            AdminStep::CaptureRun,
        ),
        (
            provision(ProvisionStep::PhpUnits, StepState::Intent),
            AdminStep::ProbeRun,
        ),
    ];
    for (record, step) in cases {
        assert_eq!(
            authorize(EXECUTOR, EXECUTOR, &ask(step), Record::Provision(&record)),
            deny,
            "{step:?}"
        );
    }
    let mut quarantined = provision(ProvisionStep::Account, StepState::Intent);
    quarantined.state = ProvisionState::Quarantined;
    assert_eq!(
        authorize(
            EXECUTOR,
            EXECUTOR,
            &ask(run),
            Record::Provision(&quarantined)
        ),
        deny
    );
    for step in ProvisionStep::ALL {
        let record = provision(step, StepState::Intent);
        assert!(
            authorize(EXECUTOR, EXECUTOR, &ask(run), Record::Provision(&record)).is_ok(),
            "{step:?}"
        );
    }
}

/// W530 (D-087): the read-only inventory, and W535 (D-088) the quota
/// change, are authorized for a site that the journal owns, and for no
/// other provision state; the open change is checked when the step runs.
#[test]
fn the_inventory_is_authorized_only_for_an_owned_site() {
    let mut record = provision(ProvisionStep::PhpUnits, StepState::Done);
    for (state, allowed) in [
        (ProvisionState::Succeeded, true),
        (ProvisionState::Adopted, true),
        (ProvisionState::Running, false),
        (ProvisionState::Quarantined, false),
        (ProvisionState::Deleted, false),
    ] {
        record.state = state;
        for step in [AdminStep::UpdateInventory, AdminStep::SiteQuotaSet] {
            assert_eq!(
                authorize(EXECUTOR, EXECUTOR, &ask(step), Record::Provision(&record)).is_ok(),
                allowed,
                "{step:?} {state:?}"
            );
        }
    }
}

/// W543: only the open step of the open attempt of an open restore is
/// authorized, and only as `restore_step`; its targets are the site's.
#[test]
fn a_restore_step_needs_the_open_step_of_the_open_attempt() {
    use rustiron_journal::{RestoreFrom as F, RestoreState as R, RestoreStep as T};
    let open = restore(
        F::Safety,
        StepState::Intent,
        &[
            (T::Maintenance, StepState::Done),
            (T::Fetch, StepState::Intent),
        ],
        R::Intent,
    );
    let action = authorize(
        EXECUTOR,
        EXECUTOR,
        &ask(AdminStep::RestoreStep),
        Record::Restore(&open),
    )
    .unwrap();
    assert_eq!(action.account, "rs_blog1");
    assert_eq!(action.root, SiteLayout::derive(&site()).root);
    for step in [
        AdminStep::UpdateStep,
        AdminStep::ProvisionStep,
        AdminStep::SiteDelete,
    ] {
        assert_eq!(
            authorize(EXECUTOR, EXECUTOR, &ask(step), Record::Restore(&open)).err(),
            Some(ExecutorError::BindingDenied),
            "{step:?}"
        );
    }
    for closed in [
        // No step open yet, or the last one finished.
        restore(F::Signed, StepState::Intent, &[], R::Intent),
        restore(
            F::Signed,
            StepState::Intent,
            &[(T::Maintenance, StepState::Done)],
            R::Intent,
        ),
        // A failed attempt, or a finished restore.
        restore(
            F::Signed,
            StepState::Failed,
            &[(T::Fetch, StepState::Failed)],
            R::Intent,
        ),
        restore(
            F::Signed,
            StepState::Done,
            &[(T::Health, StepState::Done)],
            R::Done,
        ),
        restore(
            F::Safety,
            StepState::Done,
            &[(T::Health, StepState::Done)],
            R::Reverted,
        ),
    ] {
        assert_eq!(
            authorize(
                EXECUTOR,
                EXECUTOR,
                &ask(AdminStep::RestoreStep),
                Record::Restore(&closed)
            )
            .err(),
            Some(ExecutorError::BindingDenied)
        );
    }
    let other = AdminRequest {
        operation_id: id("op_b"),
        step: AdminStep::RestoreStep,
    };
    assert_eq!(
        authorize(EXECUTOR, EXECUTOR, &other, Record::Restore(&open)).err(),
        Some(ExecutorError::BindingDenied)
    );
    // A restore is one record; with any other it is refused.
    let alone = OperationRecords {
        site_restore: Some(open.clone()),
        ..Default::default()
    };
    assert!(matches!(single_record(&alone), Ok(Record::Restore(_))));
    let mixed = OperationRecords {
        site_restore: Some(open),
        capture: Some(capture(CaptureState::Running)),
        ..Default::default()
    };
    assert_eq!(
        single_record(&mixed).err(),
        Some(ExecutorError::BindingDenied)
    );
}

/// W563 (D-091): a zone import runs only its own step while open; its
/// targets are PowerDNS's, and its operation names no other record.
#[test]
fn a_dns_import_runs_once_while_open_and_alone() {
    let import = |state| rustiron_journal::DnsImport {
        operation_id: id("op_a"),
        zone: rustiron_contracts::approval::ZoneName::try_from("example.test".to_owned()).unwrap(),
        zone_sha256: rustiron_contracts::approval::Sha256Digest::from_bytes([7; 32]),
        record_sets: 3,
        state,
    };
    let open = import(StepState::Intent);
    let action = authorize(
        EXECUTOR,
        EXECUTOR,
        &ask(AdminStep::DnsImport),
        Record::DnsImport(&open),
    )
    .unwrap();
    assert_eq!(action.account, "pdns");
    assert_eq!(action.root, PathBuf::from("/var/lib/pdns"));
    for (step, record) in [
        (AdminStep::RestoreStep, open.clone()),
        (AdminStep::DnsImport, import(StepState::Done)),
        (AdminStep::DnsImport, import(StepState::Failed)),
    ] {
        assert_eq!(
            authorize(EXECUTOR, EXECUTOR, &ask(step), Record::DnsImport(&record)),
            Err(ExecutorError::BindingDenied)
        );
    }
    assert_eq!(
        authorize(
            1,
            EXECUTOR,
            &ask(AdminStep::DnsImport),
            Record::DnsImport(&open)
        ),
        Err(ExecutorError::PeerDenied)
    );
    let alone = OperationRecords {
        dns_import: Some(open.clone()),
        ..Default::default()
    };
    assert!(matches!(single_record(&alone), Ok(Record::DnsImport(_))));
    // W565: the zone read runs only under a done import.
    let done = import(StepState::Done);
    assert!(
        authorize(
            EXECUTOR,
            EXECUTOR,
            &ask(AdminStep::DnsZoneRead),
            Record::DnsImport(&done)
        )
        .is_ok()
    );
    assert_eq!(
        authorize(
            EXECUTOR,
            EXECUTOR,
            &ask(AdminStep::DnsZoneRead),
            Record::DnsImport(&open)
        ),
        Err(ExecutorError::BindingDenied)
    );
    let mixed = OperationRecords {
        dns_import: Some(open),
        capture: Some(capture(CaptureState::Running)),
        ..Default::default()
    };
    assert_eq!(
        single_record(&mixed).err(),
        Some(ExecutorError::BindingDenied)
    );
}

/// W565 (D-091): a record change runs only its own step while open, and
/// needs its stored plan bytes and no other record.
#[test]
fn a_dns_change_runs_once_while_open_with_its_plan() {
    let change = |state| rustiron_journal::DnsChange {
        operation_id: id("op_a"),
        zone: rustiron_contracts::approval::ZoneName::try_from("example.test".to_owned()).unwrap(),
        sets: Vec::new(),
        state,
    };
    let plan: &[u8] = b"{}";
    let open = change(StepState::Intent);
    assert!(
        authorize(
            EXECUTOR,
            EXECUTOR,
            &ask(AdminStep::DnsChange),
            Record::DnsChange(&open, plan)
        )
        .is_ok()
    );
    for (step, record) in [
        (AdminStep::DnsImport, open.clone()),
        (AdminStep::DnsZoneRead, open.clone()),
        (AdminStep::DnsChange, change(StepState::Done)),
        (AdminStep::DnsChange, change(StepState::Failed)),
    ] {
        assert_eq!(
            authorize(
                EXECUTOR,
                EXECUTOR,
                &ask(step),
                Record::DnsChange(&record, plan)
            ),
            Err(ExecutorError::BindingDenied)
        );
    }
    let without_plan = OperationRecords {
        dns_change: Some(open.clone()),
        ..Default::default()
    };
    assert_eq!(
        single_record(&without_plan).err(),
        Some(ExecutorError::BindingDenied)
    );
    let alone = OperationRecords {
        dns_change: Some(open.clone()),
        dns_change_plan: Some(plan.to_vec()),
        ..Default::default()
    };
    assert!(matches!(single_record(&alone), Ok(Record::DnsChange(..))));
    let mixed = OperationRecords {
        dns_change: Some(open),
        dns_change_plan: Some(plan.to_vec()),
        capture: Some(capture(CaptureState::Running)),
        ..Default::default()
    };
    assert_eq!(
        single_record(&mixed).err(),
        Some(ExecutorError::BindingDenied)
    );
}

/// W501 (D-078): a clone scrub is authorized only on a quarantined
/// provision, and runs only for the open scrub after a failed clone step.
#[test]
fn a_clone_scrub_needs_a_failed_clone_with_an_open_scrub() {
    use rustiron_journal::{CloneFacts, CloneStep, CloneStepRecord, SiteClone};
    let scrub = AdminStep::CloneScrub;
    let running = provision(ProvisionStep::Recipe, StepState::Intent);
    assert_eq!(
        authorize(EXECUTOR, EXECUTOR, &ask(scrub), Record::Provision(&running)),
        Err(ExecutorError::BindingDenied)
    );
    let mut quarantined = provision(ProvisionStep::Recipe, StepState::Failed);
    quarantined.state = ProvisionState::Quarantined;
    let action = authorize(
        EXECUTOR,
        EXECUTOR,
        &ask(scrub),
        Record::Provision(&quarantined),
    )
    .unwrap();
    let clone = |last: StepState, scrub: Option<StepState>| SiteClone {
        facts: CloneFacts {
            source_site_id: "blog9".to_owned().try_into().unwrap(),
            source_hostname: "blog9.example.test".to_owned().try_into().unwrap(),
            capture_operation_id: "op_capture".to_owned().try_into().unwrap(),
            snapshot_id: "b".repeat(64).try_into().unwrap(),
            manifest_sha256: "c".repeat(64).try_into().unwrap(),
            destination_policy_digest: "d".repeat(64).try_into().unwrap(),
            repository_id: "e".repeat(64).try_into().unwrap(),
        },
        steps: vec![CloneStepRecord {
            step: CloneStep::Fetch,
            state: last,
        }],
        scrub,
        signed_scrub: None,
    };
    // No clone record, no open scrub, a done scrub, or a step that did
    // not fail without a signed scrub: refused before any effect.
    for refused in [
        None,
        Some(clone(StepState::Failed, None)),
        Some(clone(StepState::Failed, Some(StepState::Done))),
        Some(clone(StepState::Intent, Some(StepState::Intent))),
    ] {
        assert_eq!(
            clone_scrub(&action, &quarantined, refused.as_ref()),
            Err(ExecutorError::BindingDenied)
        );
    }
    // The open scrub of a succeeded provision is refused too.
    let mut succeeded = quarantined.clone();
    succeeded.state = ProvisionState::Succeeded;
    assert_eq!(
        clone_scrub(
            &action,
            &succeeded,
            Some(&clone(StepState::Failed, Some(StepState::Intent)))
        ),
        Err(ExecutorError::BindingDenied)
    );
    // W538: a signed scrub opens an interrupted clone's scrub, but never
    // that of a succeeded provision, and a done or failed signed scrub
    // opens nothing.
    let mut signed = clone(StepState::Intent, Some(StepState::Intent));
    signed.signed_scrub = Some(StepState::Intent);
    assert_eq!(
        clone_scrub(&action, &succeeded, Some(&signed)),
        Err(ExecutorError::BindingDenied)
    );
    for state in [StepState::Done, StepState::Failed] {
        signed.signed_scrub = Some(state);
        assert_eq!(
            clone_scrub(&action, &quarantined, Some(&signed)),
            Err(ExecutorError::BindingDenied),
            "{state:?}"
        );
    }
}

/// W457 (D-057): a scrub is authorized only on a quarantined provision,
/// and runs only for the open automatic scrub that the journal records.
#[test]
fn an_import_scrub_needs_an_ended_import_with_an_open_scrub() {
    use rustiron_journal::{Import, ImportFacts, ImportScrub, ScrubOrigin};
    let scrub = AdminStep::ImportScrub;
    let running = provision(ProvisionStep::Recipe, StepState::Intent);
    assert_eq!(
        authorize(EXECUTOR, EXECUTOR, &ask(scrub), Record::Provision(&running)),
        Err(ExecutorError::BindingDenied)
    );
    let mut quarantined = provision(ProvisionStep::Recipe, StepState::Failed);
    quarantined.state = ProvisionState::Quarantined;
    let action = authorize(
        EXECUTOR,
        EXECUTOR,
        &ask(scrub),
        Record::Provision(&quarantined),
    )
    .unwrap();
    assert_eq!(action.root, PathBuf::from("/srv/sites/rs_blog1"));
    let import = |scrubs: Vec<ImportScrub>| Import {
        facts: ImportFacts {
            archive_sha256: digest(),
            manifest_sha256: digest(),
            file_entries: 1,
            file_bytes: 1,
            dump_bytes: 1,
            target_php: rustiron_contracts::migration::PhpVersion::try_from("8.4".to_owned())
                .unwrap(),
            source_hostname: None,
            alias_hostname: None,
        },
        steps: Vec::new(),
        scrubs,
    };
    let row = |origin, state, operation: &str| ImportScrub {
        operation_id: id(operation),
        origin,
        state,
    };
    for refused in [
        None,
        Some(import(Vec::new())),
        Some(import(vec![row(
            ScrubOrigin::FailedStep,
            StepState::Done,
            "op_a",
        )])),
        Some(import(vec![row(
            ScrubOrigin::FailedStep,
            StepState::Failed,
            "op_a",
        )])),
        Some(import(vec![row(
            ScrubOrigin::FailedStep,
            StepState::Intent,
            "op_b",
        )])),
        Some(import(vec![row(
            ScrubOrigin::Signed,
            StepState::Done,
            "op_s",
        )])),
    ] {
        assert_eq!(
            import_scrub(&action, &quarantined, refused.as_ref()),
            Err(ExecutorError::BindingDenied),
            "{refused:?}"
        );
    }
    // W459: a succeeded import has no automatic scrub; only a signed one.
    let mut succeeded = quarantined;
    succeeded.state = ProvisionState::Succeeded;
    assert!(
        authorize(
            EXECUTOR,
            EXECUTOR,
            &ask(scrub),
            Record::Provision(&succeeded)
        )
        .is_ok()
    );
    let automatic = import(vec![row(
        ScrubOrigin::FailedStep,
        StepState::Intent,
        "op_a",
    )]);
    assert_eq!(
        import_scrub(&action, &succeeded, Some(&automatic)),
        Err(ExecutorError::BindingDenied)
    );
}

#[test]
fn record_of_another_operation_is_refused() {
    let record = provision(ProvisionStep::Account, StepState::Intent);
    let other = AdminRequest {
        operation_id: id("op_b"),
        step: AdminStep::ProvisionStep,
    };
    assert_eq!(
        authorize(EXECUTOR, EXECUTOR, &other, Record::Provision(&record)),
        Err(ExecutorError::BindingDenied)
    );
}
