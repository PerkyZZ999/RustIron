use super::{Checks, Profile, inventory_report, probe_receipt};

fn checks(fetch: bool, integrity: bool, import: Option<bool>, healthy: bool) -> Checks {
    let report = br#"{"schema_version":3,"status":"complete","reason":null,"files":3784,"dump":true,"entries":4257,"max_depth":9,"world_writable":0,"extra_paths":0}"#;
    Checks {
            fetch,
            integrity,
            inventory: fetch.then(|| inventory_report::decode(report).unwrap()),
            import,
            database: None,
            health: (import == Some(true)).then(|| {
                serde_json::json!({"installed": healthy, "home_title": "W373", "admin_exists": true})
            }),
        }
}

fn statuses(receipt: &serde_json::Value) -> Vec<(String, String)> {
    receipt["fields"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(name, field)| (name.clone(), field["status"].as_str().unwrap().to_owned()))
        .collect()
}

#[test]
fn a_passing_product_probe_claims_no_independent_copy() {
    // D-031 (W373): the product receipt, with D-026's not_run copy field.
    let (receipt, passed) = probe_receipt(Profile::Product, &checks(true, true, Some(true), true));
    assert!(passed);
    assert_eq!(receipt["receipt_schema"], "rustiron-restore-probe/2");
    let fields = statuses(&receipt);
    assert_eq!(fields.len(), 7);
    for (name, status) in &fields {
        let expected = if name == "independent_copy_confirmed" {
            "not_run"
        } else {
            "pass"
        };
        assert_eq!(status, expected, "{name}");
    }
    let limitations = receipt["limitations"].as_array().unwrap();
    assert!(
        limitations
            .iter()
            .any(|l| l.as_str().unwrap().contains("D-026"))
    );
    assert!(!receipt.to_string().contains("lab only"));
}

#[test]
fn a_failed_fetch_runs_no_later_check_and_never_passes() {
    let (receipt, passed) = probe_receipt(Profile::Product, &checks(false, false, None, false));
    assert!(!passed);
    let fields: std::collections::BTreeMap<_, _> = statuses(&receipt).into_iter().collect();
    assert_eq!(fields["decryption_tested"], "fail");
    assert_eq!(fields["artifacts_complete"], "fail");
    assert_eq!(fields["application_consistency_assessed"], "not_run");
    assert_eq!(fields["health_checks_passed"], "not_run");
    assert_eq!(fields["independent_copy_confirmed"], "not_run");
    // A failed import, health check or integrity check never passes.
    assert!(!probe_receipt(Profile::Product, &checks(true, true, Some(false), true)).1);
    assert!(!probe_receipt(Profile::Product, &checks(true, true, Some(true), false)).1);
    assert!(!probe_receipt(Profile::Product, &checks(true, false, Some(true), true)).1);
}

#[test]
fn the_receipt_states_extra_snapshot_paths() {
    // W378 (W328 c4b): a snapshot with paths outside the site's html and
    // dump restored inside the sandbox, and the receipt did not say so.
    let report = br#"{"schema_version":3,"status":"complete","reason":null,"files":3784,"dump":true,"entries":4260,"max_depth":9,"world_writable":0,"extra_paths":3}"#;
    let checks = Checks {
        fetch: true,
        integrity: true,
        inventory: Some(inventory_report::decode(report).unwrap()),
        import: None,
        database: None,
        health: None,
    };
    for profile in [Profile::Product, Profile::Lab] {
        let (receipt, _) = probe_receipt(profile, &checks);
        assert_eq!(receipt["inventory"]["extra_paths"], 3);
        let scope = receipt["fields"]["artifacts_complete"]["scope"]
            .as_str()
            .unwrap();
        assert!(
            scope.contains("3 snapshot entries outside the site's html and dump paths"),
            "{scope}"
        );
    }
}

#[test]
fn a_forged_page_with_a_missing_admin_fails_the_probe() {
    // W378 f4 passed: the restored plugin forged the health report. The
    // admin fact now comes from the database reader.
    let mut forged = checks(true, true, Some(true), true);
    forged.health = Some(super::health::judge(
        || super::health::parse_facts(b"3\t1\t0\t999\n"),
        || {
            Some(super::health::parse_render(
                b"<title>W383 Probe Site</title>",
            ))
        },
    ));
    let (receipt, passed) = probe_receipt(Profile::Product, &forged);
    assert!(!passed);
    assert_eq!(receipt["fields"]["health_checks_passed"]["status"], "fail");
    assert_eq!(
        receipt["fields"]["health_checks_passed"]["observed"]["admin_exists"],
        false
    );
    let mut good = forged;
    good.health = Some(super::health::judge(
        || super::health::parse_facts(b"3\t1\t1\t41\n"),
        || {
            Some(super::health::parse_render(
                b"<title>W383 Probe Site</title>",
            ))
        },
    ));
    assert!(probe_receipt(Profile::Product, &good).1);
}

#[test]
fn the_receipt_states_the_database_watch() {
    let mut stopped = checks(true, true, Some(false), true);
    stopped.database = Some(super::database::Watch {
        cap: 67_108_864,
        peak: Some(80_000_000),
        stopped: Some(super::database::Stop::OverCap),
    });
    let (receipt, passed) = probe_receipt(Profile::Product, &stopped);
    assert!(!passed);
    let field = &receipt["fields"]["application_consistency_assessed"];
    assert_eq!(field["status"], "fail");
    assert_eq!(field["observed"]["stopped"], "over_cap");
    assert_eq!(field["observed"]["database_cap_bytes"], 67_108_864);
    assert!(field["scope"].as_str().unwrap().contains("size cap"));
}

#[test]
fn the_lab_receipt_is_unchanged() {
    let (receipt, passed) = probe_receipt(Profile::Lab, &checks(true, true, Some(true), true));
    assert!(passed);
    assert_eq!(receipt["receipt_schema"], "rustiron-lab-restore-probe/1");
    assert_eq!(
        receipt["fields"]["independent_copy_confirmed"]["status"],
        "fail"
    );
    assert_eq!(receipt["limitations"][0], "lab only, synthetic keys");
}
