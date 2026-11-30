//! Static imports, ejection, and aliases.

use super::*;

#[test]
fn static_ejection_requires_the_exact_completed_single_name_import() {
    let state = State::new();
    let mut ledger = state.init();
    let [wordpress, aliased, single] = [site(1), site(2), site(3)];
    let alias = Hostname::try_from("alias.example.test".to_owned()).unwrap();
    let aliased_facts = ImportFacts {
        alias_hostname: Some(alias),
        ..static_facts()
    };
    for (provision, facts) in [(&wordpress, facts()), (&aliased, aliased_facts)] {
        ledger.record_import(provision, &facts, time(1000)).unwrap();
        finish_import(&mut ledger, provision);
    }
    ledger
        .record_import(&single, &static_facts(), time(1000))
        .unwrap();
    let ejection = intent(1);
    let admissions = ledger.admission_count().unwrap();
    for provision in [&wordpress, &aliased, &single] {
        assert_eq!(
            ledger.record_static_ejection_intent(
                &ejection,
                &provision.site_id,
                &provision.hostname,
                time(1001),
            ),
            Err(JournalError::Conflict)
        );
    }
    finish_import(&mut ledger, &single);
    assert_eq!(
        ledger.record_static_ejection_intent(
            &ejection,
            &single.site_id,
            &aliased.hostname,
            time(1001),
        ),
        Err(JournalError::Conflict)
    );
    assert_eq!(ledger.admission_count().unwrap(), admissions);
    assert_eq!(ledger.status(&ejection.operation_id).unwrap(), None);
    assert_eq!(ledger.ejection_site(&ejection.operation_id).unwrap(), None);
    assert!(matches!(
        ledger
            .record_static_ejection_intent(&ejection, &single.site_id, &single.hostname, time(1001))
            .unwrap(),
        Admitted::New(_)
    ));
    drop(ledger);

    let mut ledger = state.open().unwrap();
    assert_eq!(
        ledger
            .static_ejection_hostname(&ejection.operation_id)
            .unwrap(),
        Some(single.hostname.clone())
    );
    assert_eq!(ledger.admission_count().unwrap(), admissions + 1);
    assert!(matches!(
        ledger
            .record_static_ejection_intent(&ejection, &single.site_id, &single.hostname, time(1001))
            .unwrap(),
        Admitted::Existing(_)
    ));
    assert_eq!(
        ledger.record_ejection_intent(&ejection, &single.site_id, time(1001)),
        Err(JournalError::Conflict)
    );
    assert_eq!(
        ledger.record_static_ejection_intent(
            &ejection,
            &aliased.site_id,
            &single.hostname,
            time(1001),
        ),
        Err(JournalError::Conflict)
    );
    drop(ledger);

    state.sql("DELETE FROM import_steps WHERE operation_id='import_op_3' AND position=5");
    assert_eq!(state.open().err(), Some(JournalError::Unavailable));
    state.sql("INSERT INTO import_steps VALUES('import_op_3',5,'done')");
    drop(state.open().unwrap());
    state.sql("UPDATE static_ejections SET hostname='different.example.test'");
    assert_eq!(state.open().err(), Some(JournalError::Unavailable));
}

#[test]
fn v41_migration_keeps_the_existing_ejection_and_admission_count() {
    let state = State::new();
    let mut ledger = state.init();
    let wordpress = site(1);
    ledger
        .record_import(&wordpress, &facts(), time(1000))
        .unwrap();
    finish_import(&mut ledger, &wordpress);
    let ejection = intent(1);
    ledger
        .record_ejection_intent(&ejection, &wordpress.site_id, time(1001))
        .unwrap();
    let recorded = ledger
        .record_observation(
            &ejection.operation_id,
            Some(&ejection.target_generation),
            Some(&ejection.target_digest),
        )
        .unwrap();
    let admissions = ledger.admission_count().unwrap();
    drop(ledger);

    state.sql("DROP TABLE admission_times; DROP TABLE caddy_generations; DROP TABLE app_fullstack_specs; DROP TABLE credential_rotations; DROP TABLE app_lifecycles; DROP TABLE app_release_steps; DROP TABLE app_releases; DROP TABLE apps; DROP TABLE static_ejections; PRAGMA user_version=41;");
    assert_eq!(state.open().err(), Some(JournalError::Unavailable));
    let mut ledger = state.migrate().unwrap();
    assert_eq!(
        ledger.status(&ejection.operation_id).unwrap(),
        Some(recorded)
    );
    assert_eq!(ledger.admission_count().unwrap(), admissions);
    assert_eq!(
        ledger.ejected_sites().unwrap(),
        std::slice::from_ref(&wordpress.site_id)
    );
    assert_eq!(
        ledger
            .static_ejection_hostname(&ejection.operation_id)
            .unwrap(),
        None
    );
    assert!(matches!(
        ledger
            .record_ejection_intent(&ejection, &wordpress.site_id, time(1001))
            .unwrap(),
        Admitted::Existing(_)
    ));
}

/// D-074: a v25 journal migrates to v26 by a rebuild of `imports` that keeps
/// every import and its steps; it then records a static import, never one
/// that is also renamed.
#[test]
fn a_v25_journal_migrates_and_records_a_static_import() {
    let state = State::new();
    let mut ledger = state.init();
    let one = site(1);
    ledger.record_import(&one, &facts(), time(1000)).unwrap();
    reach_recipe(&mut ledger, &one);
    ledger
        .begin_import_step(&one.operation_id, ImportStep::Intake)
        .unwrap();
    let before = ledger.import_status(&one.operation_id).unwrap().unwrap();
    drop(ledger);
    state.sql(&legacy_import_schema(25));
    assert_eq!(state.open().err(), Some(JournalError::Unavailable));
    let ledger = state.migrate().unwrap();
    assert_eq!(
        ledger.import_status(&one.operation_id).unwrap().unwrap(),
        before
    );
    drop(ledger);
    // A migrated journal without a running provision records a static import.
    let empty = State::new();
    drop(empty.init());
    empty.sql(&legacy_import_schema(25));
    drop(empty.migrate().unwrap());
    let state = empty;
    let mut ledger = state.open().unwrap();
    let two = site(2);
    assert!(static_facts().is_static() && !facts().is_static());
    assert_eq!(
        ledger
            .record_import(
                &two,
                &ImportFacts {
                    dump_bytes: 0,
                    ..renamed_facts()
                },
                time(1100)
            )
            .err(),
        Some(JournalError::Conflict)
    );
    ledger
        .record_import(&two, &static_facts(), time(1101))
        .unwrap();
    drop(ledger);
    let ledger = state.open().unwrap();
    assert_eq!(
        ledger
            .import_status(&two.operation_id)
            .unwrap()
            .unwrap()
            .facts,
        static_facts()
    );
}

#[test]
fn a_v26_journal_preserves_existing_static_imports_and_reserves_an_alias() {
    let state = State::new();
    let mut ledger = state.init();
    let first = site(1);
    ledger
        .record_import(&first, &static_facts(), time(1000))
        .unwrap();
    fail_at(&mut ledger, &first, ImportStep::Observe);
    let saved = ledger.import_status(&first.operation_id).unwrap().unwrap();
    drop(ledger);

    state.sql("PRAGMA foreign_keys=OFF; DROP TABLE admission_times; DROP TABLE caddy_generations; DROP TABLE app_fullstack_specs; DROP TABLE credential_rotations; DROP TABLE app_lifecycles; DROP TABLE app_release_steps; DROP TABLE app_releases; DROP TABLE apps; DROP TABLE static_ejections; DROP TABLE proxy_routes; DROP TABLE dns_change_sets; DROP TABLE dns_changes; DROP TABLE dns_imports; DROP TABLE restore_steps; DROP TABLE restore_attempts; DROP TABLE site_restores; DROP TABLE clone_scrub_grants; DROP TABLE quota_changes; DROP TABLE deletions; CREATE TEMP TABLE p32 AS SELECT * FROM provisions; DROP TABLE provisions; CREATE TABLE provisions (operation_id TEXT PRIMARY KEY, idempotency_key TEXT NOT NULL UNIQUE, grant_id TEXT NOT NULL UNIQUE, nonce TEXT NOT NULL UNIQUE, plan_digest TEXT NOT NULL, grant_digest TEXT NOT NULL, host_id TEXT NOT NULL, host_epoch TEXT NOT NULL, site_id TEXT NOT NULL UNIQUE, hostname TEXT NOT NULL UNIQUE, expires_at INTEGER NOT NULL CHECK(expires_at>=0), state TEXT NOT NULL CHECK(state IN ('running','succeeded','quarantined','adopted'))) STRICT; INSERT INTO provisions SELECT * FROM temp.p32; DROP TABLE temp.p32; CREATE UNIQUE INDEX one_running_provision ON provisions((1)) WHERE state='running'; DROP TABLE update_rollbacks; DROP TABLE update_steps; DROP TABLE update_components; DROP INDEX one_open_update; DROP TABLE updates; DROP INDEX one_retirement; DROP TABLE retirements; DROP TABLE clone_scrubs; DROP TABLE clone_steps; DROP TABLE clones; DROP TABLE certificate_aliases; DROP TABLE import_aliases; PRAGMA user_version=26;");
    assert_eq!(state.open().err(), Some(JournalError::Unavailable));
    let mut ledger = state.migrate().unwrap();
    assert_eq!(
        ledger.import_status(&first.operation_id).unwrap(),
        Some(saved)
    );

    let second = site(2);
    let mut alias = ImportFacts {
        alias_hostname: Some(first.hostname.clone()),
        ..static_facts()
    };
    assert_eq!(
        ledger.record_import(&second, &alias, time(1100)).err(),
        Some(JournalError::Consumed)
    );
    let other = site(3);
    alias.alias_hostname = Some(other.hostname.clone());
    ledger.record_import(&second, &alias, time(1101)).unwrap();
    drop(ledger);

    let mut ledger = state.open().unwrap();
    assert_eq!(
        ledger
            .import_status(&second.operation_id)
            .unwrap()
            .unwrap()
            .facts,
        alias
    );
    assert_eq!(
        ledger.record_provision(&other, time(1102)).err(),
        Some(JournalError::Consumed)
    );
    assert_eq!(
        ledger.record_import(&site(4), &alias, time(1103)).err(),
        Some(JournalError::Consumed)
    );
}

#[test]
fn the_alias_stays_reserved_until_a_scrub_succeeds() {
    let state = State::new();
    let mut ledger = state.init();
    let old = site(1);
    let next = site(2);
    let alias = ImportFacts {
        alias_hostname: Some(next.hostname.clone()),
        ..static_facts()
    };
    ledger.record_import(&old, &alias, time(1000)).unwrap();
    fail_at(&mut ledger, &old, ImportStep::Observe);
    ledger.begin_failed_step_scrub(&old.operation_id).unwrap();
    ledger
        .finish_import_scrub(&old.operation_id, false)
        .unwrap();
    assert_eq!(
        ledger.record_provision(&next, time(1100)).err(),
        Some(JournalError::Consumed)
    );

    let scrub = scrub_of(&old, 1);
    ledger.record_scrub(&scrub, time(1101)).unwrap();
    ledger
        .finish_import_scrub(&scrub.operation_id, true)
        .unwrap();
    drop(ledger);

    let mut ledger = state.open().unwrap();
    let same_import = ledger.import_status(&old.operation_id).unwrap().unwrap();
    assert_eq!(same_import.facts, alias);
    ledger.record_provision(&next, time(1102)).unwrap();
}

#[test]
fn a_v27_static_alias_keeps_its_exact_certificate_scope_through_renewal() {
    let state = State::new();
    let mut ledger = state.init();
    let primary = site(1);
    let alias = site(2).hostname;
    ledger
        .record_import(
            &primary,
            &ImportFacts {
                alias_hostname: Some(alias.clone()),
                ..static_facts()
            },
            time(1000),
        )
        .unwrap();
    reach_recipe(&mut ledger, &primary);
    let op = &primary.operation_id;
    for step in ImportStep::ALL {
        ledger.begin_import_step(op, step).unwrap();
        ledger.finish_import_step(op, step, true).unwrap();
    }
    ledger.finish_step(op, ProvisionStep::Recipe, true).unwrap();
    for step in [ProvisionStep::PhpUnits, ProvisionStep::Verify] {
        ledger.begin_step(op, step, "resource").unwrap();
        ledger.finish_step(op, step, true).unwrap();
    }
    drop(ledger);
    state.sql("PRAGMA foreign_keys=OFF; DROP TABLE admission_times; DROP TABLE caddy_generations; DROP TABLE app_fullstack_specs; DROP TABLE credential_rotations; DROP TABLE app_lifecycles; DROP TABLE app_release_steps; DROP TABLE app_releases; DROP TABLE apps; DROP TABLE static_ejections; DROP TABLE proxy_routes; DROP TABLE dns_change_sets; DROP TABLE dns_changes; DROP TABLE dns_imports; DROP TABLE restore_steps; DROP TABLE restore_attempts; DROP TABLE site_restores; DROP TABLE clone_scrub_grants; DROP TABLE quota_changes; DROP TABLE deletions; CREATE TEMP TABLE p32 AS SELECT * FROM provisions; DROP TABLE provisions; CREATE TABLE provisions (operation_id TEXT PRIMARY KEY, idempotency_key TEXT NOT NULL UNIQUE, grant_id TEXT NOT NULL UNIQUE, nonce TEXT NOT NULL UNIQUE, plan_digest TEXT NOT NULL, grant_digest TEXT NOT NULL, host_id TEXT NOT NULL, host_epoch TEXT NOT NULL, site_id TEXT NOT NULL UNIQUE, hostname TEXT NOT NULL UNIQUE, expires_at INTEGER NOT NULL CHECK(expires_at>=0), state TEXT NOT NULL CHECK(state IN ('running','succeeded','quarantined','adopted'))) STRICT; INSERT INTO provisions SELECT * FROM temp.p32; DROP TABLE temp.p32; CREATE UNIQUE INDEX one_running_provision ON provisions((1)) WHERE state='running'; DROP TABLE update_rollbacks; DROP TABLE update_steps; DROP TABLE update_components; DROP INDEX one_open_update; DROP TABLE updates; DROP INDEX one_retirement; DROP TABLE retirements; DROP TABLE clone_scrubs; DROP TABLE clone_steps; DROP TABLE clones; DROP TABLE certificate_aliases; PRAGMA user_version=27;");
    assert_eq!(state.open().err(), Some(JournalError::Unavailable));
    let mut ledger = state.migrate().unwrap();

    let mut intent = CertificateIntent {
        operation_id: id("cert_pair"),
        idempotency_key: id("cert_pair_idem"),
        grant_id: id("cert_pair_grant"),
        nonce: id("cert_pair_nonce"),
        plan_digest: digest('c'),
        grant_digest: digest('d'),
        host_id: primary.host_id,
        host_epoch: primary.host_epoch,
        site_id: primary.site_id,
        hostname: primary.hostname,
        alias_hostname: Some(site(3).hostname),
        expires_at: time(2000),
        renew_until: Some(time(10000)),
    };
    let before = ledger.admission_count().unwrap();
    assert_eq!(
        ledger.record_certificate(&intent, time(1100)).err(),
        Some(JournalError::Consumed)
    );
    assert_eq!(ledger.admission_count().unwrap(), before);
    intent.alias_hostname = Some(alias.clone());
    ledger.record_certificate(&intent, time(1101)).unwrap();
    ledger
        .finish_certificate(&intent.operation_id, Some((&digest('e'), time(9000))))
        .unwrap();
    drop(ledger);
    let mut ledger = state.open().unwrap();
    assert!(matches!(
        ledger.record_certificate(&intent, time(1102)),
        Ok(Admitted::Existing(_))
    ));
    let due = ledger.due_renewals(time(1103)).unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].alias_hostname, Some(alias.clone()));
    let renewal = ledger
        .begin_renewal(&due[0], &id("pair_renewal"), time(1103))
        .unwrap();
    ledger
        .finish_renewal(&renewal.renewal_id, Some((&digest('f'), time(9500))))
        .unwrap();
    assert_eq!(
        ledger.installed_certificate_alias(&intent.site_id).unwrap(),
        Some(alias)
    );

    intent.operation_id = id("cert_single");
    intent.idempotency_key = id("cert_single_idem");
    intent.grant_id = id("cert_single_grant");
    intent.nonce = id("cert_single_nonce");
    intent.alias_hostname = None;
    assert_eq!(
        ledger.record_certificate(&intent, time(1104)).err(),
        Some(JournalError::Consumed)
    );
    assert_eq!(ledger.admission_count().unwrap(), before + 1);
}

#[test]
fn static_ejected_sites_and_operation_records_track_single_name_static_ejections() {
    let state = State::new();
    let mut ledger = state.init();
    let static_site = site(1);
    ledger
        .record_import(&static_site, &static_facts(), time(1000))
        .unwrap();
    reach_recipe(&mut ledger, &static_site);
    for step in ImportStep::ALL {
        ledger
            .begin_import_step(&static_site.operation_id, step)
            .unwrap();
        ledger
            .finish_import_step(&static_site.operation_id, step, true)
            .unwrap();
    }
    ledger
        .finish_step(&static_site.operation_id, ProvisionStep::Recipe, true)
        .unwrap();
    for step in [ProvisionStep::PhpUnits, ProvisionStep::Verify] {
        ledger
            .begin_step(&static_site.operation_id, step, "resource")
            .unwrap();
        ledger
            .finish_step(&static_site.operation_id, step, true)
            .unwrap();
    }

    let intent = rustiron_journal::Intent {
        operation_id: id("op_static_eject_1"),
        idempotency_key: id("key_static_eject_1"),
        grant_id: id("grant_static_eject_1"),
        nonce: id("nonce_static_eject_1"),
        plan_digest: digest('1'),
        grant_digest: digest('2'),
        host_id: id("host_fixture"),
        host_epoch: id("epoch_fixture"),
        resource_id: id("ols_lab_listener"),
        predecessor_generation: id("g1"),
        predecessor_digest: digest('3'),
        target_generation: id("g2"),
        target_digest: digest('4'),
        expires_at: time(2000),
        compensation_valid_until: time(2100),
    };
    ledger
        .record_static_ejection_intent(
            &intent,
            &static_site.site_id,
            &static_site.hostname,
            time(1200),
        )
        .unwrap();
    // Not succeeded yet, so static_ejected_sites is still empty, while
    // records_as_process_owner exposes the open static_ejection hostname.
    assert!(ledger.static_ejected_sites().unwrap().is_empty());
    let open_records = FixtureJournal::records_as_process_owner(
        &state.0,
        &id("host_fixture"),
        &id("epoch_fixture"),
        &intent.operation_id,
        None,
    )
    .unwrap();
    assert_eq!(open_records.ejection, Some(static_site.site_id.clone()));
    assert_eq!(
        open_records.static_ejection,
        Some(static_site.hostname.clone())
    );
    ledger.mark_effect_attempted(&intent.operation_id).unwrap();
    ledger
        .record_observation(
            &intent.operation_id,
            Some(&intent.target_generation),
            Some(&intent.target_digest),
        )
        .unwrap();
    assert_eq!(
        ledger.static_ejected_sites().unwrap(),
        vec![static_site.site_id]
    );
}

#[test]
fn observe_reports_unreleased_import_alias_hostname_and_omits_released() {
    let state = State::new();
    let mut ledger = state.init();
    let plain = site(2);
    ledger
        .record_import(&plain, &static_facts(), time(1000))
        .unwrap();
    finish_import(&mut ledger, &plain);
    let aliased = site(1);
    let alias = Hostname::try_from("www.site1.example.test".to_owned()).unwrap();
    let aliased_facts = ImportFacts {
        alias_hostname: Some(alias.clone()),
        ..static_facts()
    };
    ledger
        .record_import(&aliased, &aliased_facts, time(1001))
        .unwrap();
    let seen =
        FixtureJournal::observe(&state.0, &id("host_fixture"), &id("epoch_fixture")).unwrap();
    assert_eq!(seen.provisions.len(), 2);
    assert_eq!(seen.provisions[0].alias_hostname, None);
    assert_eq!(
        seen.provisions[1].alias_hostname.as_deref(),
        Some(alias.as_str())
    );

    // Scrubbing a failed import releases its alias, so observe no longer reports it.
    fail_at(&mut ledger, &aliased, ImportStep::Observe);
    ledger
        .begin_failed_step_scrub(&aliased.operation_id)
        .unwrap();
    ledger
        .finish_import_scrub(&aliased.operation_id, true)
        .unwrap();
    let after =
        FixtureJournal::observe(&state.0, &id("host_fixture"), &id("epoch_fixture")).unwrap();
    assert_eq!(after.provisions[1].alias_hostname, None);
}
