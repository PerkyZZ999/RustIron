use super::verify_report_matches;

fn report(others: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "user": "rs_w361a",
        "context": "system_u:system_r:rustiron_php_t:s0:c201",
        "database": "rs_w361a",
        "db_user": "rs_w361a@localhost",
        "wp_config": true,
        "version": true,
        "can_write_html": false,
        "reads_other_sites": others,
        "core": {"checked": 1, "mismatched": 0, "missing": 0},
        "installed": true,
    })
}

/// W361: the first site on a fresh host sees no other site. PHP's
/// `json_encode` writes that empty map as `[]`, and Verify refused the
/// site with "verify report does not match the site".
#[test]
fn the_first_site_with_no_other_site_matches() {
    let report = report(serde_json::from_str("[]").unwrap());
    assert!(verify_report_matches(&report, "rs_w361a", "s0:c201", true));
}

#[test]
fn another_readable_site_or_a_wrong_identity_does_not_match() {
    let ok = |others| verify_report_matches(&report(others), "rs_w361a", "s0:c201", true);
    assert!(ok(serde_json::json!({})));
    assert!(ok(serde_json::json!({"rs_w361b": false})));
    assert!(!ok(serde_json::json!({"rs_w361b": true})));
    assert!(!ok(
        serde_json::json!({"rs_w361b": false, "rs_w361c": true})
    ));
    assert!(!ok(serde_json::json!(["rs_w361b"])));
    assert!(!ok(serde_json::json!({"rs_w361b": "no"})));
    assert!(!ok(serde_json::Value::Null));
    let mut other_user = report(serde_json::json!({}));
    other_user["user"] = "rs_w361b".into();
    assert!(!verify_report_matches(
        &other_user,
        "rs_w361a",
        "s0:c201",
        true
    ));
    let mut writable = report(serde_json::json!({}));
    writable["can_write_html"] = true.into();
    assert!(!verify_report_matches(
        &writable, "rs_w361a", "s0:c201", true
    ));
    assert!(!verify_report_matches(
        &report(serde_json::json!({})),
        "rs_w361a",
        "s0:c202",
        true
    ));
}

/// W399 (D-047): Verify of the install recipe requires an installed
/// WordPress (the `siteurl` option and the `rustiron_admin` login), so a
/// provision never succeeds with a site at its installer. The unpack-only
/// lab recipe requires the opposite: no tables.
#[test]
fn the_install_recipe_needs_an_installed_site_and_the_unpack_recipe_none() {
    let installed = report(serde_json::json!({}));
    assert!(verify_report_matches(
        &installed, "rs_w361a", "s0:c201", true
    ));
    assert!(!verify_report_matches(
        &installed, "rs_w361a", "s0:c201", false
    ));
    let mut empty = report(serde_json::json!({}));
    empty["installed"] = false.into();
    assert!(!verify_report_matches(&empty, "rs_w361a", "s0:c201", true));
    assert!(verify_report_matches(&empty, "rs_w361a", "s0:c201", false));
    let mut silent = report(serde_json::json!({}));
    silent.as_object_mut().unwrap().remove("installed");
    assert!(!verify_report_matches(&silent, "rs_w361a", "s0:c201", true));
    assert!(!verify_report_matches(
        &silent, "rs_w361a", "s0:c201", false
    ));
}
