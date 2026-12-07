//! W878 (item 117): plan creation for site verbs: provision, eject, config activation, re-adoption, credential rotation, quota, certificate, and update.

use super::*;

pub(crate) struct SiteProvision {
    pub header: PlanHeader,
    pub site_id: String,
    pub hostname: String,
    pub recipe: String,
    pub recipe_digest: String,
    pub observed_at: u64,
    pub valid_from: u64,
    pub expires_at: u64,
    pub limitations: Vec<String>,
    /// W341: signed hard limits (KiB, inodes). Present: plan schema v2.
    /// Absent: schema v1, whose limits are the executor's enrolled policy.
    pub quota: Option<(u64, u64)>,
}

pub(crate) fn site_provision(request: SiteProvision) -> ExitCode {
    let limitations = if request.limitations.is_empty() {
        vec![ASSERTED_ABSENCE.to_owned()]
    } else {
        request.limitations
    };
    let mut draft = request.header.draft(
        1,
        serde_json::json!({
            "verb": "site_provision",
            "site_id": request.site_id,
            "hostname": request.hostname,
            "recipe_id": request.recipe,
            "recipe_digest": request.recipe_digest,
            "observations": [{
                "state": "absent",
                "site_id": request.site_id,
                "hostname": request.hostname,
                "observed_at": request.observed_at,
                "source": "reported_registry",
            }],
            "expected_effects": {
                "creates_account": true,
                "creates_database": true,
                "traffic_activation": false,
                "network_access": false,
            },
            "risk_class": "lab_only",
            "valid_from": request.valid_from,
            "expires_at": request.expires_at,
            "limitations": limitations,
        }),
    );
    if let Some((block_hard_kib, inode_hard)) = request.quota {
        draft["schema_version"] = 2.into();
        draft["expected_effects"]["sets_quota"] = true.into();
        draft["quota_limits"] = serde_json::json!({
            "block_hard_kib": block_hard_kib,
            "inode_hard": inode_hard,
        });
    }
    emit_canonical(&draft)
}

pub(crate) struct SiteEject {
    pub header: PlanHeader,
    pub site_id: String,
    pub hostname: Option<String>,
    pub alias_hostname: Option<String>,
    pub expected_generation: String,
    pub expected_digest: String,
    pub observed_at: u64,
    pub valid_from: u64,
    pub expires_at: u64,
    pub compensation_until: u64,
    pub limitations: Vec<String>,
}

pub(crate) fn site_eject(request: SiteEject) -> ExitCode {
    let limitations = if request.limitations.is_empty() {
        vec![ASSERTED_GENERATION.to_owned()]
    } else {
        request.limitations
    };
    let generation = request.expected_generation;
    let digest = request.expected_digest;
    let mut draft = request.header.draft(
        1,
        serde_json::json!({
            "verb": "site_eject",
            "target": "ols_lab_listener",
            "site_id": request.site_id,
            "expected_generation": generation,
            "expected_digest": digest,
            "observations": [{
                "state": "observed",
                "generation": generation,
                "content_digest": digest,
                "observed_at": request.observed_at,
                "source": "reported_registry",
            }],
            "risk_class": "lab_only",
            "valid_from": request.valid_from,
            "expires_at": request.expires_at,
            "compensation": {
                "recipe": "ols_restore_lkg_v1",
                "max_attempts": 1,
                "valid_until": request.compensation_until,
            },
            "limitations": limitations,
        }),
    );
    match (request.hostname, request.alias_hostname) {
        (Some(hostname), Some(alias)) => {
            draft["schema_version"] = 2.into();
            draft["hostname"] = hostname.into();
            draft["alias_hostname"] = alias.into();
        }
        (Some(hostname), None) => {
            draft["schema_version"] = 3.into();
            draft["hostname"] = hostname.into();
        }
        (None, None) => {}
        (None, Some(_)) => unreachable!("clap requires --hostname with --alias-hostname"),
    }
    emit_canonical(&draft)
}

pub(crate) struct ConfigActivate {
    pub header: PlanHeader,
    pub site_ids: Vec<String>,
    pub expected_generation: String,
    pub expected_digest: String,
    pub observed_at: u64,
    pub valid_from: u64,
    pub expires_at: u64,
    pub compensation_until: u64,
    pub limitations: Vec<String>,
    pub page_cache: Option<PageCacheChange>,
}

/// Item 181: the page-cache change a `config_activate` plan may carry
/// (schema 2 opt-in, schema 3 opt-out), as in the page-cache runbook.
#[derive(clap::Args)]
pub(crate) struct PageCacheArgs {
    /// Turn the page cache on for this served site (plan schema 2).
    #[arg(
        long,
        conflicts_with = "page_cache_off",
        requires = "page_cache_recipe_digest"
    )]
    page_cache_on: Option<String>,
    /// Turn the page cache off for this served site (plan schema 3).
    #[arg(long)]
    page_cache_off: Option<String>,
    /// The recipe of the opt-in.
    #[arg(long, default_value = "litespeed_cache_793_cache_on_v1")]
    page_cache_recipe: String,
    /// SHA-256 of the executor's recipe manifest; needed to turn the cache on.
    #[arg(long, requires = "page_cache_on")]
    page_cache_recipe_digest: Option<String>,
}

pub(crate) enum PageCacheChange {
    On {
        site_id: String,
        recipe_id: String,
        recipe_digest: String,
    },
    Off {
        site_id: String,
        recipe_id: String,
    },
}

impl PageCacheArgs {
    pub(crate) fn change(self) -> Option<PageCacheChange> {
        match (
            self.page_cache_on,
            self.page_cache_off,
            self.page_cache_recipe_digest,
        ) {
            (Some(site_id), None, Some(recipe_digest)) => Some(PageCacheChange::On {
                site_id,
                recipe_id: self.page_cache_recipe,
                recipe_digest,
            }),
            (None, Some(site_id), None) => Some(PageCacheChange::Off {
                site_id,
                recipe_id: self.page_cache_recipe,
            }),
            _ => None,
        }
    }
}

pub(crate) fn config_activate(request: ConfigActivate) -> ExitCode {
    let limitations = if request.limitations.is_empty() {
        vec![ASSERTED_GENERATION.to_owned()]
    } else {
        request.limitations
    };
    let generation = request.expected_generation;
    let digest = request.expected_digest;
    let draft = request.header.draft(
        1,
        serde_json::json!({
            "verb": "config_activate",
            "target": "ols_lab_listener",
            "site_ids": request.site_ids,
            "expected_generation": generation,
            "expected_digest": digest,
            "observations": [{
                "state": "observed",
                "generation": generation,
                "content_digest": digest,
                "observed_at": request.observed_at,
                "source": "reported_registry",
            }],
            "risk_class": "lab_only",
            "valid_from": request.valid_from,
            "expires_at": request.expires_at,
            "compensation": {
                "recipe": "ols_restore_lkg_v1",
                "max_attempts": 1,
                "valid_until": request.compensation_until,
            },
            "limitations": limitations,
        }),
    );
    let mut draft = draft;
    match request.page_cache {
        Some(PageCacheChange::On {
            site_id,
            recipe_id,
            recipe_digest,
        }) => {
            draft["schema_version"] = 2.into();
            draft["page_cache"] = serde_json::json!({
                "site_id": site_id,
                "recipe_id": recipe_id,
                "recipe_digest": recipe_digest,
            });
        }
        Some(PageCacheChange::Off { site_id, recipe_id }) => {
            draft["schema_version"] = 3.into();
            draft["page_cache_opt_out"] = serde_json::json!({
                "site_id": site_id,
                "recipe_id": recipe_id,
            });
        }
        None => {}
    }
    emit_canonical(&draft)
}

pub(super) const ASSERTED_READOPT: &str =
    "operator-supplied facts from the pre-rotation export; the executor verifies the host";

/// W372: the fields both `site_readopt` forms share. `--host-epoch` is the
/// current (new) epoch.
#[derive(clap::Args)]
pub(crate) struct Readopt {
    #[command(flatten)]
    header: PlanHeader,
    /// The archived journal's epoch (evidence for the review only).
    #[arg(long)]
    previous_epoch: String,
    /// SHA-256 of the pre-rotation `export` (site form) or `ols-status`
    /// (generation form) output.
    #[arg(long)]
    evidence_sha256: String,
    /// Optional signed allocation floor: the highest UID the previous epoch
    /// recorded; requires `--floor-category`.
    #[arg(long, requires = "floor_category")]
    floor_uid: Option<u32>,
    /// The highest category the previous epoch recorded.
    #[arg(long, requires = "floor_uid")]
    floor_category: Option<u32>,
    #[arg(long)]
    observed_at: u64,
    #[arg(long)]
    valid_from: u64,
    #[arg(long)]
    expires_at: u64,
    #[arg(long)]
    limitation: Vec<String>,
}

/// W372: which form, with its own fields.
pub(crate) enum ReadoptTarget {
    Site {
        site_id: String,
        hostname: String,
        quota: (u64, u64),
    },
    Generation {
        site_ids: Vec<String>,
        expected_generation: String,
        expected_digest: String,
    },
}

/// W372: one `site_readopt` plan. Every effect is fixed `false`; the
/// executor records ownership only after it verifies the host.
pub(crate) fn site_readopt(request: Readopt, target: ReadoptTarget) -> ExitCode {
    let limitations = if request.limitation.is_empty() {
        vec![ASSERTED_READOPT.to_owned()]
    } else {
        request.limitation
    };
    let effects = |record: &str| {
        let mut effects = serde_json::json!({
            "creates_account": false,
            "creates_database": false,
            "traffic_activation": false,
            "network_access": false,
            "sets_quota": false,
        });
        effects[record] = true.into();
        effects
    };
    let mut draft = request.header.draft(
        1,
        serde_json::json!({
            "verb": "site_readopt",
            "previous_epoch": request.previous_epoch,
            "evidence_sha256": request.evidence_sha256,
            "risk_class": "lab_only",
            "valid_from": request.valid_from,
            "expires_at": request.expires_at,
            "limitations": limitations,
        }),
    );
    if let Some((uid, category)) = request.floor_uid.zip(request.floor_category) {
        draft["allocation_floor"] = serde_json::json!({"uid": uid, "category": category});
    }
    match target {
        ReadoptTarget::Site {
            site_id,
            hostname,
            quota: (block_hard_kib, inode_hard),
        } => {
            draft["form"] = "site".into();
            draft["observations"] = serde_json::json!([{
                "state": "present_unowned",
                "site_id": site_id,
                "hostname": hostname,
                "observed_at": request.observed_at,
                "source": "reported_registry",
            }]);
            draft["site_id"] = site_id.into();
            draft["hostname"] = hostname.into();
            draft["quota_limits"] = serde_json::json!({
                "block_hard_kib": block_hard_kib,
                "inode_hard": inode_hard,
            });
            draft["expected_effects"] = effects("records_ownership");
        }
        ReadoptTarget::Generation {
            mut site_ids,
            expected_generation,
            expected_digest,
        } => {
            site_ids.sort();
            draft["form"] = "generation".into();
            draft["target"] = "ols_lab_listener".into();
            draft["observations"] = serde_json::json!([{
                "state": "observed",
                "generation": expected_generation,
                "content_digest": expected_digest,
                "observed_at": request.observed_at,
                "source": "reported_registry",
            }]);
            draft["site_ids"] = site_ids.into();
            draft["expected_generation"] = expected_generation.into();
            draft["expected_digest"] = expected_digest.into();
            draft["expected_effects"] = effects("records_generation");
        }
    }
    emit_canonical(&draft)
}

/// Build an offline `site_credential_rotate` plan (D-100, P13).
#[derive(clap::Args)]
pub(crate) struct SiteCredentialRotateArgs {
    #[command(flatten)]
    common: AppCommon,
    #[arg(long)]
    hostname: String,
    #[arg(long, default_value = "mariadb_user_password")]
    target: String,
}

pub(crate) fn site_credential_rotate(request: SiteCredentialRotateArgs) -> ExitCode {
    let is_app_target = matches!(
        request.target.as_str(),
        "app_mariadb_password" | "app_postgresql_18_password"
    );
    let limitations = if request.common.limitation.is_empty() {
        vec![if is_app_target {
            "host generates fresh random app DB password locally; no secret enters the plan"
                .to_owned()
        } else {
            "host generates fresh 32-byte random MariaDB password locally; no secret enters the plan"
                .to_owned()
        }]
    } else {
        request.common.limitation
    };
    let draft = if is_app_target {
        request.common.header.draft(
            2,
            serde_json::json!({
                "verb": "site_credential_rotate",
                "site_id": request.common.site_id,
                "hostname": request.hostname,
                "target": request.target,
                "expected_effects": {
                    "rotates_db_password": true,
                    "updates_db_cnf": false,
                    "restarts_site_php": false,
                    "updates_app_env": true,
                    "restarts_app_unit": true,
                    "traffic_activation": false,
                    "network_access": false,
                    "secret_in_plan": false,
                },
                "risk_class": "lab_only",
                "valid_from": request.common.valid_from,
                "expires_at": request.common.expires_at,
                "limitations": limitations,
            }),
        )
    } else {
        request.common.header.draft(
            1,
            serde_json::json!({
                "verb": "site_credential_rotate",
                "site_id": request.common.site_id,
                "hostname": request.hostname,
                "target": request.target,
                "expected_effects": {
                    "rotates_db_password": true,
                    "updates_db_cnf": true,
                    "restarts_site_php": true,
                    "traffic_activation": false,
                    "network_access": false,
                    "secret_in_plan": false,
                },
                "risk_class": "lab_only",
                "valid_from": request.common.valid_from,
                "expires_at": request.common.expires_at,
                "limitations": limitations,
            }),
        )
    };
    emit_canonical(&draft)
}

/// Build an offline `site_quota` plan (D-088).
#[derive(clap::Args)]
pub(crate) struct SiteQuotaArgs {
    #[command(flatten)]
    common: AppCommon,
    #[arg(long)]
    block_hard_kib: u64,
    #[arg(long)]
    inode_hard: u64,
}

pub(crate) fn site_quota(request: SiteQuotaArgs) -> ExitCode {
    let draft = request.common.header.draft(1, serde_json::json!({
        "verb": "site_quota",
        "site_id": request.common.site_id,
        "quota_limits": {"block_hard_kib": request.block_hard_kib, "inode_hard": request.inode_hard},
        "expected_effects": {"sets_quota": true, "changes_files": false,
                             "traffic_activation": false, "network_access": false},
        "risk_class": "lab_only",
        "valid_from": request.common.valid_from,
        "expires_at": request.common.expires_at,
        "limitations": limitations_or(request.common.limitation, "operator-requested quota change"),
    }));
    emit_canonical(&draft)
}

/// Build an offline `certificate_issue` plan (P02).
#[derive(clap::Args)]
pub(crate) struct CertificateIssueArgs {
    #[command(flatten)]
    common: AppCommon,
    #[arg(long)]
    hostname: String,
}

pub(crate) fn certificate_issue(request: CertificateIssueArgs) -> ExitCode {
    let draft = request.common.header.draft(1, serde_json::json!({
        "verb": "certificate_issue",
        "site_id": request.common.site_id,
        "hostname": request.hostname,
        "expected_effects": {"creates_challenge_webroot": true, "contacts_enrolled_ca": true,
                             "installs_certificate": true, "traffic_activation": false,
                             "dns_change": false},
        "risk_class": "lab_only",
        "valid_from": request.common.valid_from,
        "expires_at": request.common.expires_at,
        "limitations": limitations_or(request.common.limitation, "operator-requested certificate issue"),
    }));
    emit_canonical(&draft)
}

/// Build an offline `site_update` plan (D-084 plugins and themes, D-086 core).
#[derive(clap::Args)]
pub(crate) struct SiteUpdateArgs {
    #[command(flatten)]
    common: AppCommon,
    #[arg(long)]
    recipe_digest: String,
    /// The verified capture taken before the update (its database is the rollback).
    #[arg(long)]
    capture_operation_id: String,
    /// One `KIND:SLUG:FROM:TO` per component (KIND is `core`, `plugin`, or `theme`).
    #[arg(long, required = true)]
    component: Vec<String>,
}

pub(crate) fn site_update(request: SiteUpdateArgs) -> ExitCode {
    let mut components = Vec::new();
    for spec in &request.component {
        let [kind, slug, from, to] = spec.split(':').collect::<Vec<_>>()[..] else {
            return fail(ErrorCode::InvalidRequest.exit_code(), "INVALID_COMPONENT");
        };
        components.push(serde_json::json!(
            {"kind": kind, "slug": slug, "from_version": from, "to_version": to}));
    }
    let draft = request.common.header.draft(1, serde_json::json!({
        "verb": "site_update",
        "site_id": request.common.site_id,
        "recipe_digest": request.recipe_digest,
        "capture_operation_id": request.capture_operation_id,
        "components": components,
        "expected_effects": {"changes_site_code": true, "restores_site_database_on_failure": true,
                             "deletes_backups": false, "traffic_activation": false,
                             "network_access": false},
        "risk_class": "lab_only",
        "valid_from": request.common.valid_from,
        "expires_at": request.common.expires_at,
        "limitations": limitations_or(request.common.limitation, "operator-requested WordPress update"),
    }));
    emit_canonical(&draft)
}
