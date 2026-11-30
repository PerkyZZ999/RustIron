//! Recipe and credential steps.

use super::*;

#[test]
fn recipe_step_without_a_recorded_recipe_is_refused() {
    let mut record = provision(ProvisionStep::Recipe, StepState::Intent);
    record.steps.last_mut().unwrap().resource = "Recipe rs_blog1".to_owned();
    let action = authorize(
        EXECUTOR,
        EXECUTOR,
        &ask(AdminStep::ProvisionStep),
        Record::Provision(&record),
    )
    .unwrap();
    let mut helper = Helper::new(TrustAnchor::lab(), None);
    assert_eq!(
        helper.provision_step(&action, &record, None, None, None, None, false),
        Err(ExecutorError::BindingDenied)
    );
}

/// W572 (D-095): the executor journals a proxy site's Database,
/// Credentials and PhpUnits steps without the helper, so the helper
/// refuses to run one and changes nothing.
#[test]
fn a_proxy_site_step_without_an_effect_is_refused() {
    let mut helper = Helper::new(TrustAnchor::lab(), None);
    for step in [
        ProvisionStep::Database,
        ProvisionStep::Credentials,
        ProvisionStep::PhpUnits,
    ] {
        let record = provision(step, StepState::Intent);
        let action = authorize(
            EXECUTOR,
            EXECUTOR,
            &ask(AdminStep::ProvisionStep),
            Record::Provision(&record),
        )
        .unwrap();
        assert_eq!(
            helper.provision_step(&action, &record, None, None, None, None, true),
            Err(ExecutorError::BindingDenied),
            "{step:?}"
        );
        assert!(helper.password.is_none());
    }
}

/// W399: the Verify step runs with the recipe that the Recipe step
/// journaled. The first W399 VM run read it from the Verify record, which
/// names no recipe, so the helper verified an installed site against the
/// unpack-only recipe and quarantined it.
#[test]
fn verify_runs_with_the_recipe_that_the_recipe_step_journaled() {
    use rustiron_contracts::approval::SiteRecipe;
    let mut record = provision(ProvisionStep::Verify, StepState::Intent);
    let recipe = ProvisionStep::ALL
        .iter()
        .position(|step| *step == ProvisionStep::Recipe)
        .unwrap();
    record.steps[recipe].resource = "Recipe rs_blog1 recipe=wordpress713_install_v1".to_owned();
    assert_eq!(
        step_recipe(&record, ProvisionStep::Verify),
        Ok(SiteRecipe::Wordpress713InstallV1)
    );
    assert_eq!(
        step_recipe(&record, ProvisionStep::Recipe),
        Ok(SiteRecipe::Wordpress713InstallV1)
    );
    record.steps[recipe].resource = "Recipe rs_blog1".to_owned();
    assert_eq!(
        step_recipe(&record, ProvisionStep::Verify),
        Err(ExecutorError::BindingDenied)
    );
    let early = provision(ProvisionStep::Database, StepState::Intent);
    assert_eq!(
        step_recipe(&early, ProvisionStep::Database),
        Ok(SiteRecipe::Wordpress713V1),
        "steps before the Recipe step do not read the recipe"
    );
}

#[test]
fn recipe_names_round_trip() {
    use rustiron_contracts::approval::SiteRecipe;
    for recipe in [
        SiteRecipe::Wordpress713V1,
        SiteRecipe::Wordpress713InstallV1,
    ] {
        assert_eq!(
            crate::durable::recipe_from_name(crate::durable::recipe_name(recipe)),
            Some(recipe)
        );
    }
    assert_eq!(crate::durable::recipe_from_name("wordpress"), None);
}

#[test]
fn credentials_without_the_database_password_fail_closed() {
    let layout = SiteLayout::derive(&site());
    let pinned = digest();
    let host =
        rustiron_contracts::approval::Hostname::try_from("blog1.example".to_owned()).unwrap();
    let step = crate::durable::SiteStep {
        layout: &layout,
        allocated: 0,
        recipe: rustiron_contracts::approval::SiteRecipe::Wordpress713V1,
        hostname: &host,
        wordpress: &pinned,
        recipes_dir: std::path::Path::new("/nonexistent"),
        quota: crate::quota::QuotaPlan::NotEnforced,
        site_uid: None,
    };
    assert_eq!(
        crate::durable::run_site_step(ProvisionStep::Credentials, &step, &mut None),
        Err(ExecutorError::StepFailed)
    );
}
