use std::{io, path::Path};

use serde::Deserialize;
use serde_json::{Value, json};

use super::super::require;
use super::{PLAN_DOMAIN, external, has_keys, in_case, oracle, read_json, sorted_site_ids};

const CACHE_RECIPE: &str = "litespeed_cache_793_cache_on_v1";
const CACHE_DIGEST: &str = "3665c57f288174dddba0be23a5b43a554c11a226ec681171f79334e5c1dad767";

#[derive(Deserialize)]
pub(super) struct Pair {
    pub(super) name: String,
    plan_input: String,
    plan_canonical: String,
    grant_input: String,
    pub(super) grant_canonical: String,
    plan_digest: String,
}

impl Pair {
    pub(super) fn verify(&self, flat: bool) -> io::Result<(Value, Value)> {
        let plan = compare(&self.plan_input, &self.plan_canonical, "plan", flat)?;
        let grant = compare(&self.grant_input, &self.grant_canonical, "grant", flat)?;
        let digest = external::sha256(&[PLAN_DOMAIN, self.plan_canonical.as_bytes()])?;
        require(
            digest == self.plan_digest && grant["plan_digest"] == digest,
            || "plan digest does not bind the grant".into(),
        )?;
        Ok((plan, grant))
    }
}

pub(super) struct Counts {
    pub(super) product: usize,
    pub(super) site_v2: usize,
    pub(super) ols_v2: usize,
    pub(super) ols_v3: usize,
    pub(super) ols_cache_on: usize,
    pub(super) readopt: usize,
}

pub(super) fn check(root: &Path) -> io::Result<Counts> {
    let product: Vec<Pair> = read_json(&root.join("product-backup-vectors.json"))?;
    let mut names: Vec<_> = product.iter().map(|pair| pair.name.as_str()).collect();
    names.sort_unstable();
    require(names == ["capture", "probe"], || {
        "unexpected product fixture names".into()
    })?;
    for pair in &product {
        in_case(&pair.name, || pair.verify(true).map(|_| ()))?;
    }
    let site_v2 = pairs(
        root,
        "site-plan-v2-vectors.json",
        &["default", "minimum"],
        |_, plan, _| {
            require(
                plan["schema_version"] == 2
                    && plan["expected_effects"]["sets_quota"] == true
                    && has_keys(&plan["quota_limits"], &["block_hard_kib", "inode_hard"]),
                || "site quota shape or effect mismatch".into(),
            )
        },
    )?;
    let ols_v2 = pairs(
        root,
        "ols-plan-v2-vectors.json",
        &["page_cache", "single_site"],
        |_, plan, _| {
            let cache = &plan["page_cache"];
            require(
                plan["schema_version"] == 2
                    && plan["verb"] == "config_activate"
                    && has_keys(cache, &["site_id", "recipe_id", "recipe_digest"])
                    && contains_site(plan, &cache["site_id"]),
                || "OLS v2 opt-in shape or scope mismatch".into(),
            )
        },
    )?;
    let ols_v3 = pairs(
        root,
        "ols-plan-v3-vectors.json",
        &["page_cache_opt_out", "single_site_opt_out"],
        |_, plan, _| {
            let cache = &plan["page_cache_opt_out"];
            require(
                plan["schema_version"] == 3
                    && plan["verb"] == "config_activate"
                    && has_keys(cache, &["site_id", "recipe_id"])
                    && contains_site(plan, &cache["site_id"]),
                || "OLS v3 opt-out shape or scope mismatch".into(),
            )
        },
    )?;
    let ols_cache_on = pairs(
        root,
        "ols-plan-cache-on-vectors.json",
        &["cache_on_opt_in", "cache_on_opt_out"],
        check_cache,
    )?;
    let readopt = pairs(
        root,
        "readopt-plan-vectors.json",
        &["site", "generation"],
        check_readopt,
    )?;
    Ok(Counts {
        product: product.len(),
        site_v2,
        ols_v2,
        ols_v3,
        ols_cache_on,
        readopt,
    })
}

fn compare(source: &str, expected: &str, kind: &str, flat: bool) -> io::Result<Value> {
    in_case(kind, || {
        let value = oracle::parse(source)?;
        if flat {
            let fields = value.as_object().expect("fixture parser returns an object");
            require(
                fields.values().all(|field| {
                    field.is_string()
                        || field.is_number()
                        || field.is_boolean()
                        || field
                            .as_array()
                            .is_some_and(|items| items.iter().all(Value::is_string))
                }),
                || "product fixture requires flat values or string arrays".into(),
            )?;
        }
        require(oracle::compact(&value, false)? == expected, || {
            "canonical fixture bytes mismatch".into()
        })?;
        Ok(value)
    })
}

fn pairs(
    root: &Path,
    filename: &str,
    expected_names: &[&str],
    check: impl Fn(&str, &Value, &Value) -> io::Result<()>,
) -> io::Result<usize> {
    in_case(filename, || {
        let pairs: Vec<Pair> = read_json(&root.join(filename))?;
        require(
            pairs
                .iter()
                .map(|pair| pair.name.as_str())
                .eq(expected_names.iter().copied()),
            || "unexpected fixture names or order".into(),
        )?;
        for pair in &pairs {
            in_case(&pair.name, || {
                let (plan, grant) = pair.verify(false)?;
                check(&pair.name, &plan, &grant)
            })?;
        }
        Ok(pairs.len())
    })
}

fn contains_site(plan: &Value, id: &Value) -> bool {
    plan["site_ids"]
        .as_array()
        .is_some_and(|sites| sites.contains(id))
}

fn check_cache(name: &str, plan: &Value, _: &Value) -> io::Result<()> {
    require(plan["verb"] == "config_activate", || {
        "cache-on fixture verb mismatch".into()
    })?;
    if name == "cache_on_opt_in" {
        let expected =
            json!({"site_id": "blog5", "recipe_id": CACHE_RECIPE, "recipe_digest": CACHE_DIGEST});
        require(
            plan["schema_version"] == 2
                && plan.get("page_cache_opt_out").is_none()
                && plan["page_cache"] == expected,
            || "cache-on opt-in mismatch".into(),
        )
    } else {
        let expected = json!({"site_id": "blog5", "recipe_id": CACHE_RECIPE});
        require(
            plan["schema_version"] == 3
                && plan.get("page_cache_opt_out").is_some()
                && plan["page_cache_opt_out"] == expected,
            || "cache-on opt-out mismatch".into(),
        )
    }
}

fn check_readopt(name: &str, plan: &Value, grant: &Value) -> io::Result<()> {
    require(
        plan["verb"] == "site_readopt"
            && plan["form"] == name
            && plan["previous_epoch"].is_string()
            && plan["host_epoch"].is_string()
            && plan["previous_epoch"] != plan["host_epoch"],
        || "re-adoption verb, form, or epoch mismatch".into(),
    )?;
    let effects = &plan["expected_effects"];
    require(
        [
            "creates_account",
            "creates_database",
            "traffic_activation",
            "network_access",
            "sets_quota",
        ]
        .into_iter()
        .all(|name| effects[name] == false),
        || "re-adoption fixture gained an undeclared effect".into(),
    )?;
    if name == "site" {
        require(
            effects["records_ownership"] == true
                && effects.get("records_generation").is_none()
                && plan["site_id"].is_string()
                && grant["site_ids"] == json!([plan["site_id"]])
                && grant.get("targets").is_none(),
            || "site re-adoption ownership or grant scope mismatch".into(),
        )?;
    } else {
        require(
            effects["records_generation"] == true
                && effects.get("records_ownership").is_none()
                && sorted_site_ids(&plan["site_ids"])
                && grant["site_ids"] == plan["site_ids"]
                && grant["targets"] == json!(["ols_lab_listener"]),
            || "generation re-adoption effects or grant scope mismatch".into(),
        )?;
    }
    require(
        grant["verbs"] == json!(["site_readopt"]) && grant.get("compensation").is_none(),
        || "re-adoption grant verb or compensation mismatch".into(),
    )
}
