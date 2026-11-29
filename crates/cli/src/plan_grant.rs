//! `rustiron plan grant` (W827, D-109 point 5): the unsigned grant for one
//! closed plan, made on the signer's own computer. It reads only the plan
//! file, signs nothing, and checks its output with the same closed decoder
//! and plan/grant binding check the executor runs. Header facts the executor
//! takes from its enrolled policy (recipe digest, quota cap) are checked
//! against the plan's own values here, and against the policy on the host.

use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Args;
use rustiron_contracts::approval::{self as closed, PreparedPlan, Sha256Digest, SiteQuotaLimits};
use rustiron_contracts::{ErrorCode, Id, MAX_REQUEST_BYTES, Timestamp};
use serde_json::{Map, Value, json};

use crate::file_input;

#[derive(Args)]
pub(crate) struct GrantArgs {
    /// The closed plan file (`rustiron plan create` output).
    plan: PathBuf,
    /// Your signer principal, as enrolled on the server (`issuer`).
    #[arg(long)]
    issuer: String,
    /// The enrolled signer policy epoch.
    #[arg(long)]
    signer_policy_epoch: String,
    /// Minutes the grant stays valid; at most what is left of the plan's window.
    #[arg(long)]
    expires_in: Option<u64>,
    /// Single-use nonce; a random one by default.
    #[arg(long)]
    nonce: Option<String>,
}

/// The signer's part of a grant.
pub(crate) struct Signer<'a> {
    pub issuer: &'a str,
    pub signer_policy_epoch: &'a str,
    pub nonce: &'a str,
}

pub(crate) fn run(args: &GrantArgs) -> ExitCode {
    let Ok(plan) = file_input::read(&args.plan, MAX_REQUEST_BYTES) else {
        return fail(ErrorCode::InvalidRequest.exit_code(), "PLAN_UNREADABLE");
    };
    let nonce = match &args.nonce {
        Some(nonce) => nonce.clone(),
        None => match random_hex() {
            Some(hex) => format!("n{hex}"),
            None => {
                return fail(
                    ErrorCode::DependencyUnavailable.exit_code(),
                    "NO_RANDOMNESS",
                );
            }
        },
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let signer = Signer {
        issuer: &args.issuer,
        signer_policy_epoch: &args.signer_policy_epoch,
        nonce: &nonce,
    };
    match build(&plan, &signer, now, args.expires_in) {
        Ok(grant) if io::stdout().lock().write_all(&grant).is_ok() => ExitCode::SUCCESS,
        Ok(_) => ExitCode::from(ErrorCode::DependencyUnavailable.exit_code()),
        Err(name) => fail(ErrorCode::InvalidRequest.exit_code(), name),
    }
}

fn fail(status: u8, name: &str) -> ExitCode {
    eprintln!("{{\"scope\":\"plan_grant\",\"error\":\"{name}\",\"authority\":\"none\"}}");
    ExitCode::from(status)
}

fn random_hex() -> Option<String> {
    let mut bytes = [0_u8; 12];
    std::fs::File::open("/dev/urandom")
        .ok()?
        .read_exact(&mut bytes)
        .ok()?;
    Some(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// The canonical unsigned grant for `plan`, valid from `now` for
/// `expires_in` minutes (or to the plan's end), checked like the executor.
pub(crate) fn build(
    plan_bytes: &[u8],
    signer: &Signer<'_>,
    now: u64,
    expires_in: Option<u64>,
) -> Result<Vec<u8>, &'static str> {
    let prepared = PreparedPlan::decode(plan_bytes).map_err(|_| "INVALID_PLAN")?;
    let plan: Value = serde_json::from_slice(prepared.as_bytes()).map_err(|_| "INVALID_PLAN")?;
    let field = |name: &str| plan.get(name).cloned().ok_or("INVALID_PLAN");
    let number = |name: &str| plan.get(name).and_then(Value::as_u64).ok_or("INVALID_PLAN");
    let (plan_from, plan_until) = (number("valid_from")?, number("expires_at")?);
    let valid_from = now.max(plan_from);
    let expires_at = match expires_in {
        Some(minutes) => valid_from.saturating_add(minutes.saturating_mul(60)),
        None => plan_until,
    };
    if expires_at > plan_until {
        return Err("GRANT_WINDOW_EXCEEDS_PLAN");
    }
    if expires_at <= valid_from {
        return Err("PLAN_EXPIRED");
    }
    let verb = plan
        .get("verb")
        .and_then(Value::as_str)
        .ok_or("INVALID_PLAN")?;
    let schema = number("schema_version")?;

    let mut grant = Map::new();
    for name in [
        "plan_id",
        "host_id",
        "host_epoch",
        "profile_digest",
        "requester",
        "risk_class",
    ] {
        grant.insert(name.to_owned(), field(name)?);
    }
    grant.insert("schema_version".into(), json!(1));
    grant.insert("grant_id".into(), json!(format!("grant_{}", signer.nonce)));
    grant.insert("nonce".into(), json!(signer.nonce));
    grant.insert("plan_digest".into(), json!(prepared.digest().as_str()));
    grant.insert("issuer".into(), json!(signer.issuer));
    grant.insert(
        "signer_policy_epoch".into(),
        json!(signer.signer_policy_epoch),
    );
    grant.insert("verbs".into(), json!([verb]));
    grant.insert("valid_from".into(), json!(valid_from));
    grant.insert("expires_at".into(), json!(expires_at));
    grant.insert("max_operations".into(), json!(1));
    let one_site = || field("site_id").map(|site| json!([site]));

    match (verb, schema) {
        (
            "site_quota"
            | "certificate_issue"
            | "site_credential_rotate"
            | "site_update"
            | "site_provision"
            | "app_provision"
            | "app_deploy"
            | "app_lifecycle",
            _,
        ) => {
            grant.insert("site_ids".into(), one_site()?);
        }
        ("site_restore", _) => {
            grant.insert("site_ids".into(), one_site()?);
            grant.insert("snapshot_id".into(), plan["source"]["snapshot_id"].clone());
        }
        ("site_clone", _) => {
            grant.insert("source_site_id".into(), plan["source"]["site_id"].clone());
            grant.insert("target_site_id".into(), plan["target"]["site_id"].clone());
            grant.insert(
                "destination_id".into(),
                plan["source"]["destination_id"].clone(),
            );
            grant.insert("snapshot_id".into(), plan["source"]["snapshot_id"].clone());
        }
        ("backup_capture" | "restore_probe", 2) => {
            grant.insert("schema_version".into(), json!(2));
            grant.insert("site_ids".into(), one_site()?);
            grant.insert("destinations".into(), json!([field("destination_id")?]));
            if verb == "restore_probe" {
                grant.insert("snapshot_ids".into(), json!([field("snapshot_id")?]));
            }
        }
        ("backup_capture", 3) => {
            grant.insert("schema_version".into(), json!(3));
            grant.remove("max_operations");
            grant.insert("site_ids".into(), field("site_ids")?);
            grant.insert("destinations".into(), json!([field("destination_id")?]));
            for name in [
                "first_window_start",
                "period_seconds",
                "window_seconds",
                "max_runs",
            ] {
                grant.insert(name.to_owned(), field(name)?);
            }
        }
        ("config_activate", _) => {
            grant.insert("site_ids".into(), field("site_ids")?);
            grant.insert("targets".into(), json!([field("target")?]));
            grant.insert("compensation".into(), field("compensation")?);
        }
        ("site_eject", _) => {
            grant.insert("site_ids".into(), one_site()?);
            grant.insert("targets".into(), json!([field("target")?]));
            grant.insert("compensation".into(), field("compensation")?);
        }
        _ => return Err("GRANT_NOT_SUPPORTED_USE_RUNBOOK"),
    }
    let grant = serde_json::to_vec(&Value::Object(grant)).map_err(|_| "INVALID_GRANT")?;
    check(
        verb,
        schema,
        prepared.as_bytes(),
        &grant,
        &plan,
        signer,
        valid_from,
    )
}

/// The executor's closed decode and binding check, with the plan's own
/// header and the signer's values as the enrolled context.
fn check(
    verb: &str,
    schema: u64,
    plan_bytes: &[u8],
    grant_bytes: &[u8],
    plan: &Value,
    signer: &Signer<'_>,
    now: u64,
) -> Result<Vec<u8>, &'static str> {
    let id = |value: &str| Id::try_from(value.to_owned()).map_err(|_| "INVALID_SIGNER");
    let text = |name: &str| plan.get(name).and_then(Value::as_str).ok_or("INVALID_PLAN");
    let host_id = id(text("host_id")?)?;
    let host_epoch = id(text("host_epoch")?)?;
    let requester = id(text("requester")?)?;
    let issuer = id(signer.issuer)?;
    let signer_policy_epoch = id(signer.signer_policy_epoch)?;
    let profile_digest =
        Sha256Digest::try_from(text("profile_digest")?.to_owned()).map_err(|_| "INVALID_PLAN")?;
    let now = Some(Timestamp::try_from(now).map_err(|_| "INVALID_PLAN")?);

    macro_rules! bind {
        ($plan:ty, $grant:ty, $check:path, $context:ident { $($extra:tt)* }) => {{
            let plan = <$plan>::decode(plan_bytes).map_err(|_| "INVALID_PLAN")?;
            let grant = <$grant>::decode(grant_bytes).map_err(|_| "INVALID_GRANT")?;
            $check(
                &plan,
                &grant,
                &closed::$context {
                    host_id: &host_id,
                    host_epoch: &host_epoch,
                    profile_digest: &profile_digest,
                    now,
                    $($extra)*
                },
            )
            .map_err(|_| "GRANT_BINDING_MISMATCH")?;
            Ok(grant.as_bytes().to_vec())
        }};
    }
    macro_rules! plain {
        ($plan:ty, $grant:ty, $check:path, $context:ident) => {
            bind!(
                $plan,
                $grant,
                $check,
                $context {
                    requester: &requester,
                    issuer: &issuer,
                    signer_policy_epoch: &signer_policy_epoch,
                }
            )
        };
    }

    match (verb, schema) {
        ("site_quota", _) => plain!(
            closed::QuotaPlan,
            closed::QuotaGrant,
            closed::check_quota_binding,
            QuotaBindingContext
        ),
        ("certificate_issue", _) => plain!(
            closed::CertificatePlan,
            closed::CertificateGrant,
            closed::check_certificate_binding,
            CertificateBindingContext
        ),
        ("site_update", _) => plain!(
            closed::SiteUpdatePlan,
            closed::SiteUpdateGrant,
            closed::check_update_binding,
            UpdateBindingContext
        ),
        ("app_provision", _) => plain!(
            closed::AppProvisionPlan,
            closed::AppProvisionGrant,
            closed::check_app_provision_binding,
            AppBindingContext
        ),
        ("app_deploy", _) => plain!(
            closed::AppDeployPlan,
            closed::AppDeployGrant,
            closed::check_app_deploy_binding,
            AppBindingContext
        ),
        ("app_lifecycle", _) => plain!(
            closed::AppLifecyclePlan,
            closed::AppLifecycleGrant,
            closed::check_app_lifecycle_binding,
            AppBindingContext
        ),
        ("backup_capture" | "restore_probe", 2) => plain!(
            closed::ProductBackupPlan,
            closed::ProductBackupGrant,
            closed::check_product_backup_binding,
            ProductBackupBindingContext
        ),
        ("backup_capture", 3) => plain!(
            closed::StandingCapturePlan,
            closed::StandingCaptureGrant,
            closed::check_standing_capture_binding,
            StandingCaptureBindingContext
        ),
        ("site_restore", _) => plain!(
            closed::RestorePlan,
            closed::RestoreGrant,
            closed::check_restore_binding,
            ProductBackupBindingContext
        ),
        ("site_clone", _) => plain!(
            closed::SiteClonePlan,
            closed::SiteCloneGrant,
            closed::check_site_clone_binding,
            ProductBackupBindingContext
        ),
        ("config_activate", _) => plain!(
            closed::OlsPlan,
            closed::OlsGrant,
            closed::check_ols_binding,
            OlsBindingContext
        ),
        ("site_eject", _) => plain!(
            closed::EjectPlan,
            closed::EjectGrant,
            closed::check_eject_binding,
            EjectBindingContext
        ),
        ("site_credential_rotate", _) => bind!(
            closed::CredentialRotatePlan,
            closed::CredentialRotateGrant,
            closed::check_credential_rotate_binding,
            CredentialRotateBindingContext {
                expected_requester: &requester,
                expected_issuer: &issuer,
                expected_signer_policy_epoch: &signer_policy_epoch,
            }
        ),
        ("site_provision", _) => {
            let recipe = Sha256Digest::try_from(text("recipe_digest")?.to_owned())
                .map_err(|_| "INVALID_PLAN")?;
            let quota_cap = plan.get("quota_limits").and_then(|q| {
                SiteQuotaLimits::new(q["block_hard_kib"].as_u64()?, q["inode_hard"].as_u64()?).ok()
            });
            bind!(
                closed::SitePlan,
                closed::SiteGrant,
                closed::check_site_binding,
                SiteBindingContext {
                    requester: &requester,
                    issuer: &issuer,
                    signer_policy_epoch: &signer_policy_epoch,
                    wordpress_713_digest: &recipe,
                    quota_cap,
                }
            )
        }
        _ => Err("GRANT_NOT_SUPPORTED_USE_RUNBOOK"),
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use serde_json::Value;

    use super::{Signer, build};
    use crate::plan_create::{self, CreateCommand};

    #[derive(Parser)]
    struct Create {
        #[command(subcommand)]
        command: CreateCommand,
    }

    const SIGNER: Signer<'static> = Signer {
        issuer: "owner_key",
        signer_policy_epoch: "policy_1",
        nonce: "n_test_1",
    };

    fn plan(verb: &str, extra: &str) -> Vec<u8> {
        let a = "a".repeat(64);
        let header = format!(
            "x {verb} --plan-id plan_g1 --host-id host_lab --host-epoch epoch_1 \
             --profile-digest {a} --requester operator --valid-from 1000 --expires-at 4000 {extra}"
        );
        let parsed = Create::try_parse_from(header.split_whitespace())
            .unwrap_or_else(|error| panic!("{verb}: {error}"));
        let captured = plan_create::capture(parsed.command);
        captured
            .plan
            .unwrap_or_else(|| panic!("{verb}: {:?}", captured.diagnostic))
    }

    #[test]
    fn every_supported_plan_type_gets_a_grant_the_executor_binds() {
        // W827 (D-109 point 5): `build` runs the executor's binding check, so Ok means bound.
        let (b, c) = ("b".repeat(64), "c".repeat(64));
        let source = format!(
            "--capture-operation-id op_cap_1 --snapshot-id {} --manifest-sha256 {} \
             --destination-id store_1 --destination-policy-digest {b} --repository-id {}",
            "1".repeat(64),
            "2".repeat(64),
            "4".repeat(64)
        );
        let cases = [
            (
                "site-quota",
                "--site-id blog7 --block-hard-kib 1048576 --inode-hard 200000".to_owned(),
            ),
            (
                "certificate-issue",
                "--site-id blog7 --hostname blog7.example.test".to_owned(),
            ),
            (
                "site-update",
                format!(
                    "--site-id blog7 --recipe-digest {c} --capture-operation-id op_cap_1 --component plugin:akismet:5.3:5.4"
                ),
            ),
            (
                "site-restore",
                format!(
                    "--site-id blog7 --hostname blog7.example.test --scope database --safety-capture-operation-id op_cap_2 {source}"
                ),
            ),
            (
                "site-clone",
                format!(
                    "--source-site-id blog7 --source-hostname blog7.example.test --target-site-id blog7stage --target-hostname stage.blog7.example.test {source}"
                ),
            ),
            (
                "site-credential-rotate",
                "--site-id blog7 --hostname blog7.example.test".to_owned(),
            ),
            (
                "app-lifecycle",
                "--site-id app7 --action restart".to_owned(),
            ),
            (
                "product-backup-capture",
                format!(
                    "--site-id blog7 --destination-id store_1 --destination-policy-digest {b} --recipe-id site_files_db_v1"
                ),
            ),
            (
                "product-restore-probe",
                format!(
                    "--site-id blog7 --destination-id store_1 --destination-policy-digest {b} --snapshot-id {} --profile-id local_no_egress_v1",
                    "1".repeat(64)
                ),
            ),
            (
                "site-provision",
                format!(
                    "--site-id blog7 --hostname blog7.example.test --recipe wordpress713_v1 --recipe-digest {c} --observed-at 900"
                ),
            ),
        ];
        for (verb, extra) in cases {
            let plan = plan(verb, &extra);
            let grant = build(&plan, &SIGNER, 1200, Some(10))
                .unwrap_or_else(|error| panic!("{verb}: {error}"));
            let value: Value = serde_json::from_slice(&grant).unwrap();
            assert_eq!(value["valid_from"], 1200, "{verb}");
            assert_eq!(value["expires_at"], 1800, "{verb}");
            assert_eq!(value["issuer"], "owner_key", "{verb}");
        }
    }

    #[test]
    fn the_window_stays_inside_the_plan_and_the_same_input_gives_the_same_bytes() {
        let plan = plan(
            "site-quota",
            "--site-id blog7 --block-hard-kib 1048576 --inode-hard 200000",
        );
        assert_eq!(
            build(&plan, &SIGNER, 1200, Some(100)),
            Err("GRANT_WINDOW_EXCEEDS_PLAN")
        );
        assert_eq!(build(&plan, &SIGNER, 6000, None), Err("PLAN_EXPIRED"));
        // Before the plan's window opens, the grant starts with it.
        let early: Value =
            serde_json::from_slice(&build(&plan, &SIGNER, 10, None).unwrap()).unwrap();
        assert_eq!(
            (early["valid_from"].clone(), early["expires_at"].clone()),
            (1000.into(), 4000.into())
        );
        assert_eq!(
            build(&plan, &SIGNER, 1200, None),
            build(&plan, &SIGNER, 1200, None)
        );
        assert_eq!(build(b"{}", &SIGNER, 1200, None), Err("INVALID_PLAN"));
        let bad = Signer {
            issuer: "has space",
            ..SIGNER
        };
        assert_eq!(build(&plan, &bad, 1200, None), Err("INVALID_SIGNER"));
    }
}
