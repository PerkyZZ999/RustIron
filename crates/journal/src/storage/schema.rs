//! W885 (item 123): the journal schema SQL by version, and the table rebuilds its migrations run.

use super::*;

pub(super) const SCHEMA: [(&str, &str); 87] = [
    (
        "metadata",
        "CREATE TABLE metadata (singleton INTEGER PRIMARY KEY CHECK(singleton=1), version INTEGER NOT NULL CHECK(version=1), host_id TEXT NOT NULL, host_epoch TEXT NOT NULL, last_time INTEGER NOT NULL CHECK(last_time>=0)) STRICT",
    ),
    (
        "operations",
        "CREATE TABLE operations (operation_id TEXT PRIMARY KEY, idempotency_key TEXT NOT NULL UNIQUE, grant_id TEXT NOT NULL UNIQUE, nonce TEXT NOT NULL UNIQUE, plan_digest TEXT NOT NULL, grant_digest TEXT NOT NULL, host_id TEXT NOT NULL, host_epoch TEXT NOT NULL, resource_id TEXT NOT NULL, predecessor_generation TEXT NOT NULL, predecessor_digest TEXT NOT NULL, target_generation TEXT NOT NULL, target_digest TEXT NOT NULL, expires_at INTEGER NOT NULL CHECK(expires_at>=0), compensation_valid_until INTEGER NOT NULL CHECK(compensation_valid_until>=expires_at), state TEXT NOT NULL CHECK(state IN ('intent','succeeded','untouched','needs_attention','compensating','failed_compensated')), effect_attempted INTEGER NOT NULL CHECK(effect_attempted IN (0,1)), compensation_attempts INTEGER NOT NULL CHECK(compensation_attempts IN (0,1))) STRICT",
    ),
    (
        "one_unresolved",
        "CREATE UNIQUE INDEX one_unresolved ON operations((1)) WHERE state IN ('intent','needs_attention','compensating')",
    ),
    (
        "provisions",
        "CREATE TABLE provisions (operation_id TEXT PRIMARY KEY, idempotency_key TEXT NOT NULL UNIQUE, grant_id TEXT NOT NULL UNIQUE, nonce TEXT NOT NULL UNIQUE, plan_digest TEXT NOT NULL, grant_digest TEXT NOT NULL, host_id TEXT NOT NULL, host_epoch TEXT NOT NULL, site_id TEXT NOT NULL UNIQUE, hostname TEXT NOT NULL UNIQUE, expires_at INTEGER NOT NULL CHECK(expires_at>=0), state TEXT NOT NULL CHECK(state IN ('running','succeeded','quarantined','adopted','deleted'))) STRICT",
    ),
    (
        "provision_steps",
        "CREATE TABLE provision_steps (operation_id TEXT NOT NULL REFERENCES provisions(operation_id), position INTEGER NOT NULL CHECK(position BETWEEN 0 AND 7), state TEXT NOT NULL CHECK(state IN ('intent','done','failed')), resource TEXT NOT NULL CHECK(length(resource) BETWEEN 1 AND 256), PRIMARY KEY(operation_id, position)) STRICT",
    ),
    (
        "one_running_provision",
        "CREATE UNIQUE INDEX one_running_provision ON provisions((1)) WHERE state='running'",
    ),
    (
        "ejections",
        "CREATE TABLE ejections (operation_id TEXT PRIMARY KEY REFERENCES operations(operation_id), site_id TEXT NOT NULL REFERENCES provisions(site_id)) STRICT",
    ),
    (
        "captures",
        "CREATE TABLE captures (operation_id TEXT PRIMARY KEY, idempotency_key TEXT NOT NULL UNIQUE, grant_id TEXT NOT NULL UNIQUE, nonce TEXT NOT NULL UNIQUE, plan_digest TEXT NOT NULL, grant_digest TEXT NOT NULL, host_id TEXT NOT NULL, host_epoch TEXT NOT NULL, site_id TEXT NOT NULL REFERENCES provisions(site_id), expires_at INTEGER NOT NULL CHECK(expires_at>=0), started_at INTEGER NOT NULL CHECK(started_at>=0), state TEXT NOT NULL CHECK(state IN ('running','succeeded','failed')), snapshot_id TEXT CHECK(snapshot_id IS NULL OR length(snapshot_id)=64), finished_at INTEGER CHECK(finished_at IS NULL OR finished_at>=started_at)) STRICT",
    ),
    (
        "one_running_capture",
        "CREATE UNIQUE INDEX one_running_capture ON captures((1)) WHERE state='running'",
    ),
    (
        "restore_probes",
        "CREATE TABLE restore_probes (operation_id TEXT PRIMARY KEY, idempotency_key TEXT NOT NULL UNIQUE, grant_id TEXT NOT NULL UNIQUE, nonce TEXT NOT NULL UNIQUE, plan_digest TEXT NOT NULL, grant_digest TEXT NOT NULL, host_id TEXT NOT NULL, host_epoch TEXT NOT NULL, site_id TEXT NOT NULL REFERENCES provisions(site_id), snapshot_id TEXT NOT NULL CHECK(length(snapshot_id)=64), probe_account TEXT NOT NULL UNIQUE CHECK(length(probe_account)=9), expires_at INTEGER NOT NULL CHECK(expires_at>=0), started_at INTEGER NOT NULL CHECK(started_at>=0), state TEXT NOT NULL CHECK(state IN ('running','passed','failed','cleanup_incomplete')), receipt TEXT CHECK(receipt IS NULL OR length(receipt)<=16384), finished_at INTEGER CHECK(finished_at IS NULL OR finished_at>=started_at)) STRICT",
    ),
    (
        "one_running_probe",
        "CREATE UNIQUE INDEX one_running_probe ON restore_probes((1)) WHERE state='running'",
    ),
    (
        "capture_methods",
        "CREATE TABLE capture_methods (operation_id TEXT PRIMARY KEY REFERENCES captures(operation_id), method TEXT NOT NULL CHECK(method='site_files_db_v1')) STRICT",
    ),
    (
        "capture_retention",
        "CREATE TABLE capture_retention (operation_id TEXT PRIMARY KEY REFERENCES captures(operation_id), retention_days INTEGER NOT NULL CHECK(retention_days BETWEEN 1 AND 3650)) STRICT",
    ),
    (
        "capture_extent",
        "CREATE TABLE capture_extent (operation_id TEXT PRIMARY KEY REFERENCES captures(operation_id), files INTEGER NOT NULL CHECK(files>=0), bytes INTEGER NOT NULL CHECK(bytes>=0)) STRICT",
    ),
    (
        "capture_manifest",
        "CREATE TABLE capture_manifest (operation_id TEXT PRIMARY KEY REFERENCES captures(operation_id), manifest_sha256 TEXT NOT NULL CHECK(length(manifest_sha256)=64), entries INTEGER NOT NULL CHECK(entries BETWEEN 0 AND 200000), regular_bytes INTEGER NOT NULL CHECK(regular_bytes>=0), truncated INTEGER NOT NULL CHECK(truncated IN (0,1))) STRICT",
    ),
    (
        "capture_consistency",
        "CREATE TABLE capture_consistency (operation_id TEXT PRIMARY KEY REFERENCES captures(operation_id), label TEXT NOT NULL CHECK(label IN ('matched','unmatched')), reason TEXT CHECK((label='matched' AND reason IS NULL) OR (label='unmatched' AND reason IS NOT NULL AND reason IN ('database_changed','marker_unavailable')))) STRICT",
    ),
    (
        "capture_freeze",
        "CREATE TABLE capture_freeze (operation_id TEXT PRIMARY KEY REFERENCES captures(operation_id), held INTEGER CHECK(held IS NULL OR held IN (0,1))) STRICT",
    ),
    (
        "capture_backup_policy",
        "CREATE TABLE capture_backup_policy (operation_id TEXT PRIMARY KEY REFERENCES captures(operation_id), digest TEXT NOT NULL CHECK(length(digest)=64 AND digest NOT GLOB '*[^0-9a-f]*')) STRICT",
    ),
    (
        "probe_backup_policy",
        "CREATE TABLE probe_backup_policy (operation_id TEXT PRIMARY KEY REFERENCES restore_probes(operation_id), digest TEXT NOT NULL CHECK(length(digest)=64 AND digest NOT GLOB '*[^0-9a-f]*')) STRICT",
    ),
    (
        "capture_unclaimed",
        "CREATE TABLE capture_unclaimed (operation_id TEXT PRIMARY KEY REFERENCES captures(operation_id), snapshot_id TEXT NOT NULL CHECK(length(snapshot_id)=64 AND snapshot_id NOT GLOB '*[^0-9a-f]*')) STRICT",
    ),
    (
        "page_cache_optins",
        "CREATE TABLE page_cache_optins (operation_id TEXT PRIMARY KEY REFERENCES operations(operation_id), site_id TEXT NOT NULL REFERENCES provisions(site_id), recipe TEXT NOT NULL CHECK(recipe='litespeed_cache_793_v1')) STRICT",
    ),
    (
        "page_cache_optouts",
        "CREATE TABLE page_cache_optouts (operation_id TEXT PRIMARY KEY REFERENCES operations(operation_id), site_id TEXT NOT NULL REFERENCES provisions(site_id), recipe TEXT NOT NULL CHECK(recipe='litespeed_cache_793_v1')) STRICT",
    ),
    (
        "readoptions",
        "CREATE TABLE readoptions (operation_id TEXT PRIMARY KEY, idempotency_key TEXT NOT NULL UNIQUE, grant_id TEXT NOT NULL UNIQUE, nonce TEXT NOT NULL UNIQUE, plan_digest TEXT NOT NULL CHECK(length(plan_digest)=64), grant_digest TEXT NOT NULL CHECK(length(grant_digest)=64), host_id TEXT NOT NULL, host_epoch TEXT NOT NULL, form TEXT NOT NULL CHECK(form IN ('site','generation')), site_id TEXT, hostname TEXT, previous_epoch TEXT NOT NULL, evidence_sha256 TEXT NOT NULL CHECK(length(evidence_sha256)=64), expires_at INTEGER NOT NULL CHECK(expires_at>=0), state TEXT NOT NULL CHECK(state IN ('verifying','adopted','refused')), facts TEXT CHECK(facts IS NULL OR length(facts) BETWEEN 2 AND 4096), refusal TEXT CHECK(refusal IS NULL OR refusal IN ('READOPT_MISMATCH','OLS_DRIFT')), rule TEXT CHECK(rule IS NULL OR (length(rule) BETWEEN 1 AND 64 AND rule NOT GLOB '*[^a-z_]*')), plan TEXT NOT NULL CHECK(length(plan) BETWEEN 2 AND 65536), CHECK((form='site')=(site_id IS NOT NULL AND hostname IS NOT NULL) AND (form='generation')=(site_id IS NULL AND hostname IS NULL)), CHECK((state='verifying' AND facts IS NULL AND refusal IS NULL AND rule IS NULL) OR (state='adopted' AND facts IS NOT NULL AND refusal IS NULL AND rule IS NULL) OR (state='refused' AND facts IS NOT NULL AND refusal IS NOT NULL AND rule IS NOT NULL))) STRICT",
    ),
    (
        "one_verifying_readoption",
        "CREATE UNIQUE INDEX one_verifying_readoption ON readoptions((1)) WHERE state='verifying'",
    ),
    (
        "provision_adoptions",
        "CREATE TABLE provision_adoptions (operation_id TEXT PRIMARY KEY REFERENCES provisions(operation_id), uid INTEGER NOT NULL CHECK(uid BETWEEN 1 AND 4294967294), category INTEGER NOT NULL CHECK(category BETWEEN 0 AND 1023), quota_kib INTEGER NOT NULL CHECK(quota_kib>0), quota_inodes INTEGER NOT NULL CHECK(quota_inodes>0)) STRICT",
    ),
    (
        "ols_adoptions",
        "CREATE TABLE ols_adoptions (operation_id TEXT PRIMARY KEY REFERENCES readoptions(operation_id), generation TEXT NOT NULL CHECK(length(generation) BETWEEN 1 AND 64), digest TEXT NOT NULL CHECK(length(digest)=64 AND digest NOT GLOB '*[^0-9a-f]*')) STRICT",
    ),
    (
        "one_ols_adoption",
        "CREATE UNIQUE INDEX one_ols_adoption ON ols_adoptions((1))",
    ),
    (
        "allocation_floors",
        "CREATE TABLE allocation_floors (operation_id TEXT PRIMARY KEY REFERENCES readoptions(operation_id), uid INTEGER NOT NULL CHECK(uid BETWEEN 1 AND 4294967294), category INTEGER NOT NULL CHECK(category BETWEEN 0 AND 1023)) STRICT",
    ),
    (
        "capture_refusals",
        "CREATE TABLE capture_refusals (operation_id TEXT PRIMARY KEY REFERENCES captures(operation_id), code TEXT NOT NULL CHECK(length(code) BETWEEN 1 AND 64 AND code NOT GLOB '*[^A-Z0-9_]*')) STRICT",
    ),
    (
        "capture_lock_checks",
        "CREATE TABLE capture_lock_checks (operation_id TEXT PRIMARY KEY REFERENCES captures(operation_id), before_mode TEXT NOT NULL CHECK(before_mode='COMPLIANCE'), before_days INTEGER NOT NULL CHECK(before_days BETWEEN 1 AND 36500), after_mode TEXT NOT NULL CHECK(after_mode='COMPLIANCE'), after_days INTEGER NOT NULL CHECK(after_days BETWEEN 1 AND 36500), objects INTEGER NOT NULL CHECK(objects BETWEEN 1 AND 1024)) STRICT",
    ),
    (
        "capture_object_retention",
        "CREATE TABLE capture_object_retention (operation_id TEXT NOT NULL REFERENCES capture_lock_checks(operation_id), position INTEGER NOT NULL CHECK(position BETWEEN 0 AND 1023), kind TEXT NOT NULL CHECK(kind IN ('snapshot','index','pack')), object_id TEXT NOT NULL CHECK(length(object_id)=64 AND object_id NOT GLOB '*[^0-9a-f]*'), version_id TEXT NOT NULL CHECK(length(version_id) BETWEEN 1 AND 128 AND version_id NOT GLOB '*[^A-Za-z0-9._-]*' AND version_id<>'null'), mode TEXT NOT NULL CHECK(mode='COMPLIANCE'), retain_until INTEGER NOT NULL CHECK(retain_until>=0), PRIMARY KEY(operation_id, position)) STRICT, WITHOUT ROWID",
    ),
    (
        "page_cache_recipes",
        "CREATE TABLE page_cache_recipes (operation_id TEXT PRIMARY KEY REFERENCES operations(operation_id), recipe TEXT NOT NULL CHECK(recipe='litespeed_cache_793_cache_on_v1')) STRICT",
    ),
    (
        "signed_objects",
        "CREATE TABLE signed_objects (sha256 TEXT PRIMARY KEY CHECK(length(sha256)=64 AND sha256 NOT GLOB '*[^0-9a-f]*'), canonical TEXT NOT NULL CHECK(length(CAST(canonical AS BLOB)) BETWEEN 2 AND 8192)) STRICT, WITHOUT ROWID",
    ),
    (
        "admission_signatures",
        "CREATE TABLE admission_signatures (operation_id TEXT PRIMARY KEY, plan_sha256 TEXT NOT NULL CHECK(length(plan_sha256)=64 AND plan_sha256 NOT GLOB '*[^0-9a-f]*'), plan_bytes INTEGER NOT NULL CHECK(plan_bytes BETWEEN 2 AND 262144), grant_sha256 TEXT NOT NULL CHECK(length(grant_sha256)=64 AND grant_sha256 NOT GLOB '*[^0-9a-f]*'), grant_bytes INTEGER NOT NULL CHECK(grant_bytes BETWEEN 2 AND 262144), issuer TEXT NOT NULL CHECK(length(issuer) BETWEEN 1 AND 64), signer_policy_epoch TEXT NOT NULL CHECK(length(signer_policy_epoch) BETWEEN 1 AND 64), verification TEXT NOT NULL CHECK(verification='sshsig_verified')) STRICT",
    ),
    (
        "imports",
        "CREATE TABLE imports (operation_id TEXT PRIMARY KEY REFERENCES provisions(operation_id), archive_sha256 TEXT NOT NULL CHECK(length(archive_sha256)=64 AND archive_sha256 NOT GLOB '*[^0-9a-f]*'), manifest_sha256 TEXT NOT NULL CHECK(length(manifest_sha256)=64 AND manifest_sha256 NOT GLOB '*[^0-9a-f]*'), file_entries INTEGER NOT NULL CHECK(file_entries BETWEEN 1 AND 200000), file_bytes INTEGER NOT NULL CHECK(file_bytes>=0), dump_bytes INTEGER NOT NULL CHECK(dump_bytes BETWEEN 0 AND 2147483648), target_php TEXT NOT NULL CHECK(length(target_php) BETWEEN 3 AND 4 AND target_php GLOB '[5-9].[0-9]*' AND substr(target_php,3) NOT GLOB '*[^0-9]*')) STRICT",
    ),
    (
        "import_steps",
        "CREATE TABLE import_steps (operation_id TEXT NOT NULL REFERENCES imports(operation_id), position INTEGER NOT NULL CHECK(position BETWEEN 0 AND 5), state TEXT NOT NULL CHECK(state IN ('intent','done','failed')), PRIMARY KEY(operation_id, position)) STRICT",
    ),
    (
        "import_scrubs",
        "CREATE TABLE import_scrubs (operation_id TEXT PRIMARY KEY, import_operation_id TEXT NOT NULL REFERENCES imports(operation_id), origin TEXT NOT NULL CHECK(origin IN ('failed_step','signed')), idempotency_key TEXT UNIQUE, grant_id TEXT UNIQUE, nonce TEXT UNIQUE, plan_digest TEXT CHECK(plan_digest IS NULL OR (length(plan_digest)=64 AND plan_digest NOT GLOB '*[^0-9a-f]*')), grant_digest TEXT CHECK(grant_digest IS NULL OR (length(grant_digest)=64 AND grant_digest NOT GLOB '*[^0-9a-f]*')), expires_at INTEGER CHECK(expires_at IS NULL OR expires_at>=0), state TEXT NOT NULL CHECK(state IN ('intent','done','failed')), CHECK((origin='failed_step' AND operation_id=import_operation_id AND idempotency_key IS NULL AND grant_id IS NULL AND nonce IS NULL AND plan_digest IS NULL AND grant_digest IS NULL AND expires_at IS NULL) OR (origin='signed' AND operation_id<>import_operation_id AND idempotency_key IS NOT NULL AND grant_id IS NOT NULL AND nonce IS NOT NULL AND plan_digest IS NOT NULL AND grant_digest IS NOT NULL AND expires_at IS NOT NULL))) STRICT",
    ),
    (
        "one_open_scrub",
        "CREATE UNIQUE INDEX one_open_scrub ON import_scrubs(import_operation_id) WHERE state='intent'",
    ),
    (
        "certificates",
        "CREATE TABLE certificates (operation_id TEXT PRIMARY KEY, idempotency_key TEXT NOT NULL UNIQUE, grant_id TEXT NOT NULL UNIQUE, nonce TEXT NOT NULL UNIQUE, plan_digest TEXT NOT NULL CHECK(length(plan_digest)=64 AND plan_digest NOT GLOB '*[^0-9a-f]*'), grant_digest TEXT NOT NULL CHECK(length(grant_digest)=64 AND grant_digest NOT GLOB '*[^0-9a-f]*'), site_id TEXT NOT NULL REFERENCES provisions(site_id), hostname TEXT NOT NULL, expires_at INTEGER NOT NULL CHECK(expires_at>=0), state TEXT NOT NULL CHECK(state IN ('intent','installed','failed')), certificate_sha256 TEXT CHECK(certificate_sha256 IS NULL OR (length(certificate_sha256)=64 AND certificate_sha256 NOT GLOB '*[^0-9a-f]*')), not_after INTEGER CHECK(not_after IS NULL OR not_after>=0), CHECK((state='installed') = (certificate_sha256 IS NOT NULL AND not_after IS NOT NULL))) STRICT",
    ),
    (
        "one_open_certificate",
        "CREATE UNIQUE INDEX one_open_certificate ON certificates((1)) WHERE state='intent'",
    ),
    (
        "certificate_grants",
        "CREATE TABLE certificate_grants (operation_id TEXT PRIMARY KEY REFERENCES certificates(operation_id), renew_until INTEGER NOT NULL CHECK(renew_until>=0)) STRICT",
    ),
    (
        "certificate_renewals",
        "CREATE TABLE certificate_renewals (renewal_id TEXT PRIMARY KEY, operation_id TEXT NOT NULL REFERENCES certificates(operation_id), started_at INTEGER NOT NULL CHECK(started_at>=0), state TEXT NOT NULL CHECK(state IN ('intent','installed','failed')), certificate_sha256 TEXT CHECK(certificate_sha256 IS NULL OR (length(certificate_sha256)=64 AND certificate_sha256 NOT GLOB '*[^0-9a-f]*')), not_after INTEGER CHECK(not_after IS NULL OR not_after>=0), CHECK((state='installed') = (certificate_sha256 IS NOT NULL AND not_after IS NOT NULL))) STRICT",
    ),
    (
        "one_open_renewal",
        "CREATE UNIQUE INDEX one_open_renewal ON certificate_renewals((1)) WHERE state='intent'",
    ),
    (
        "import_sources",
        "CREATE TABLE import_sources (operation_id TEXT PRIMARY KEY REFERENCES imports(operation_id), source_hostname TEXT NOT NULL CHECK(length(source_hostname) BETWEEN 1 AND 253 AND source_hostname NOT GLOB '*[^a-z0-9.-]*')) STRICT",
    ),
    (
        "import_aliases",
        "CREATE TABLE import_aliases (operation_id TEXT PRIMARY KEY REFERENCES imports(operation_id), hostname TEXT NOT NULL CHECK(length(hostname) BETWEEN 1 AND 253 AND hostname NOT GLOB '*[^a-z0-9.-]*'), released INTEGER NOT NULL CHECK(released IN (0,1))) STRICT",
    ),
    (
        "active_import_alias",
        "CREATE UNIQUE INDEX active_import_alias ON import_aliases(hostname) WHERE released=0",
    ),
    (
        "certificate_aliases",
        "CREATE TABLE certificate_aliases (operation_id TEXT PRIMARY KEY REFERENCES certificates(operation_id), hostname TEXT NOT NULL CHECK(length(hostname) BETWEEN 1 AND 253 AND hostname NOT GLOB '*[^a-z0-9.-]*')) STRICT",
    ),
    (
        "clones",
        "CREATE TABLE clones (operation_id TEXT PRIMARY KEY REFERENCES provisions(operation_id), source_site_id TEXT NOT NULL REFERENCES provisions(site_id), source_hostname TEXT NOT NULL CHECK(length(source_hostname) BETWEEN 1 AND 253 AND source_hostname NOT GLOB '*[^a-z0-9.-]*'), capture_operation_id TEXT NOT NULL REFERENCES captures(operation_id), snapshot_id TEXT NOT NULL CHECK(length(snapshot_id)=64 AND snapshot_id NOT GLOB '*[^0-9a-f]*'), manifest_sha256 TEXT NOT NULL CHECK(length(manifest_sha256)=64 AND manifest_sha256 NOT GLOB '*[^0-9a-f]*'), destination_policy_digest TEXT NOT NULL CHECK(length(destination_policy_digest)=64 AND destination_policy_digest NOT GLOB '*[^0-9a-f]*'), repository_id TEXT NOT NULL CHECK(length(repository_id)=64 AND repository_id NOT GLOB '*[^0-9a-f]*')) STRICT",
    ),
    (
        "clone_steps",
        "CREATE TABLE clone_steps (operation_id TEXT NOT NULL REFERENCES clones(operation_id), position INTEGER NOT NULL CHECK(position BETWEEN 0 AND 4), state TEXT NOT NULL CHECK(state IN ('intent','done','failed')), PRIMARY KEY(operation_id, position)) STRICT",
    ),
    (
        "clone_scrubs",
        "CREATE TABLE clone_scrubs (operation_id TEXT PRIMARY KEY REFERENCES clones(operation_id), state TEXT NOT NULL CHECK(state IN ('intent','done','failed'))) STRICT",
    ),
    (
        "retirements",
        "CREATE TABLE retirements (operation_id TEXT PRIMARY KEY, provision_operation_id TEXT NOT NULL REFERENCES provisions(operation_id), idempotency_key TEXT NOT NULL UNIQUE, grant_id TEXT NOT NULL UNIQUE, nonce TEXT NOT NULL UNIQUE, plan_digest TEXT NOT NULL CHECK(length(plan_digest)=64 AND plan_digest NOT GLOB '*[^0-9a-f]*'), grant_digest TEXT NOT NULL CHECK(length(grant_digest)=64 AND grant_digest NOT GLOB '*[^0-9a-f]*'), expires_at INTEGER NOT NULL CHECK(expires_at>=0), state TEXT NOT NULL CHECK(state IN ('intent','done','failed'))) STRICT",
    ),
    (
        "one_retirement",
        "CREATE UNIQUE INDEX one_retirement ON retirements(provision_operation_id) WHERE state<>'failed'",
    ),
    (
        "updates",
        "CREATE TABLE updates (operation_id TEXT PRIMARY KEY, site_id TEXT NOT NULL REFERENCES provisions(site_id), capture_operation_id TEXT NOT NULL REFERENCES captures(operation_id), recipe_digest TEXT NOT NULL CHECK(length(recipe_digest)=64 AND recipe_digest NOT GLOB '*[^0-9a-f]*'), idempotency_key TEXT NOT NULL UNIQUE, grant_id TEXT NOT NULL UNIQUE, nonce TEXT NOT NULL UNIQUE, plan_digest TEXT NOT NULL CHECK(length(plan_digest)=64 AND plan_digest NOT GLOB '*[^0-9a-f]*'), grant_digest TEXT NOT NULL CHECK(length(grant_digest)=64 AND grant_digest NOT GLOB '*[^0-9a-f]*'), expires_at INTEGER NOT NULL CHECK(expires_at>=0), state TEXT NOT NULL CHECK(state IN ('intent','done','rolled_back'))) STRICT",
    ),
    (
        "one_open_update",
        "CREATE UNIQUE INDEX one_open_update ON updates(site_id) WHERE state='intent'",
    ),
    (
        "update_components",
        "CREATE TABLE update_components (operation_id TEXT NOT NULL REFERENCES updates(operation_id), position INTEGER NOT NULL CHECK(position BETWEEN 0 AND 7), kind TEXT NOT NULL CHECK(kind IN ('plugin','theme','core')), slug TEXT NOT NULL CHECK(length(slug) BETWEEN 1 AND 64 AND slug NOT GLOB '*[^a-z0-9_-]*' AND slug NOT GLOB '[-_]*'), from_version TEXT NOT NULL CHECK(length(from_version) BETWEEN 1 AND 32 AND from_version NOT GLOB '*[^0-9A-Za-z.-]*' AND from_version GLOB '[0-9]*'), to_version TEXT NOT NULL CHECK(length(to_version) BETWEEN 1 AND 32 AND to_version NOT GLOB '*[^0-9A-Za-z.-]*' AND to_version GLOB '[0-9]*' AND to_version<>from_version), PRIMARY KEY(operation_id, position), UNIQUE(operation_id, kind, slug)) STRICT",
    ),
    (
        "update_steps",
        "CREATE TABLE update_steps (operation_id TEXT NOT NULL REFERENCES updates(operation_id), position INTEGER NOT NULL CHECK(position BETWEEN 0 AND 3), state TEXT NOT NULL CHECK(state IN ('intent','done','failed')), PRIMARY KEY(operation_id, position)) STRICT",
    ),
    (
        "update_rollbacks",
        "CREATE TABLE update_rollbacks (operation_id TEXT PRIMARY KEY REFERENCES updates(operation_id), state TEXT NOT NULL CHECK(state IN ('intent','done','failed'))) STRICT",
    ),
    (
        "deletions",
        "CREATE TABLE deletions (operation_id TEXT PRIMARY KEY, provision_operation_id TEXT NOT NULL REFERENCES provisions(operation_id), capture_operation_id TEXT REFERENCES captures(operation_id), idempotency_key TEXT NOT NULL UNIQUE, grant_id TEXT NOT NULL UNIQUE, nonce TEXT NOT NULL UNIQUE, plan_digest TEXT NOT NULL CHECK(length(plan_digest)=64 AND plan_digest NOT GLOB '*[^0-9a-f]*'), grant_digest TEXT NOT NULL CHECK(length(grant_digest)=64 AND grant_digest NOT GLOB '*[^0-9a-f]*'), expires_at INTEGER NOT NULL CHECK(expires_at>=0), state TEXT NOT NULL CHECK(state IN ('intent','done','failed'))) STRICT",
    ),
    (
        "one_deletion",
        "CREATE UNIQUE INDEX one_deletion ON deletions(provision_operation_id) WHERE state<>'failed'",
    ),
    (
        "quota_changes",
        "CREATE TABLE quota_changes (operation_id TEXT PRIMARY KEY, site_id TEXT NOT NULL REFERENCES provisions(site_id), idempotency_key TEXT NOT NULL UNIQUE, grant_id TEXT NOT NULL UNIQUE, nonce TEXT NOT NULL UNIQUE, plan_digest TEXT NOT NULL CHECK(length(plan_digest)=64 AND plan_digest NOT GLOB '*[^0-9a-f]*'), grant_digest TEXT NOT NULL CHECK(length(grant_digest)=64 AND grant_digest NOT GLOB '*[^0-9a-f]*'), block_hard_kib INTEGER NOT NULL CHECK(block_hard_kib BETWEEN 65536 AND 17179869184), inode_hard INTEGER NOT NULL CHECK(inode_hard BETWEEN 1000 AND 100000000), expires_at INTEGER NOT NULL CHECK(expires_at>=0), state TEXT NOT NULL CHECK(state IN ('intent','done','failed'))) STRICT",
    ),
    (
        "one_open_quota_change",
        "CREATE UNIQUE INDEX one_open_quota_change ON quota_changes(site_id) WHERE state='intent'",
    ),
    (
        "clone_scrub_grants",
        "CREATE TABLE clone_scrub_grants (operation_id TEXT PRIMARY KEY, clone_operation_id TEXT NOT NULL REFERENCES clones(operation_id), idempotency_key TEXT NOT NULL UNIQUE, grant_id TEXT NOT NULL UNIQUE, nonce TEXT NOT NULL UNIQUE, plan_digest TEXT NOT NULL CHECK(length(plan_digest)=64 AND plan_digest NOT GLOB '*[^0-9a-f]*'), grant_digest TEXT NOT NULL CHECK(length(grant_digest)=64 AND grant_digest NOT GLOB '*[^0-9a-f]*'), expires_at INTEGER NOT NULL CHECK(expires_at>=0), state TEXT NOT NULL CHECK(state IN ('intent','done','failed'))) STRICT",
    ),
    (
        "one_open_clone_scrub_grant",
        "CREATE UNIQUE INDEX one_open_clone_scrub_grant ON clone_scrub_grants(clone_operation_id) WHERE state='intent'",
    ),
    (
        "site_restores",
        "CREATE TABLE site_restores (operation_id TEXT PRIMARY KEY, site_id TEXT NOT NULL REFERENCES provisions(site_id), scope TEXT NOT NULL CHECK(scope IN ('database','files_and_database')), capture_operation_id TEXT NOT NULL REFERENCES captures(operation_id), snapshot_id TEXT NOT NULL CHECK(length(snapshot_id)=64 AND snapshot_id NOT GLOB '*[^0-9a-f]*'), manifest_sha256 TEXT NOT NULL CHECK(length(manifest_sha256)=64 AND manifest_sha256 NOT GLOB '*[^0-9a-f]*'), safety_capture_operation_id TEXT NOT NULL REFERENCES captures(operation_id) CHECK(safety_capture_operation_id<>capture_operation_id), idempotency_key TEXT NOT NULL UNIQUE, grant_id TEXT NOT NULL UNIQUE, nonce TEXT NOT NULL UNIQUE, plan_digest TEXT NOT NULL CHECK(length(plan_digest)=64 AND plan_digest NOT GLOB '*[^0-9a-f]*'), grant_digest TEXT NOT NULL CHECK(length(grant_digest)=64 AND grant_digest NOT GLOB '*[^0-9a-f]*'), expires_at INTEGER NOT NULL CHECK(expires_at>=0), state TEXT NOT NULL CHECK(state IN ('intent','done','reverted'))) STRICT",
    ),
    (
        "one_open_restore",
        "CREATE UNIQUE INDEX one_open_restore ON site_restores(site_id) WHERE state='intent'",
    ),
    (
        "restore_attempts",
        "CREATE TABLE restore_attempts (operation_id TEXT NOT NULL REFERENCES site_restores(operation_id), attempt INTEGER NOT NULL CHECK(attempt BETWEEN 0 AND 7), source TEXT NOT NULL CHECK(source IN ('signed','safety')), state TEXT NOT NULL CHECK(state IN ('intent','done','failed')), PRIMARY KEY(operation_id, attempt)) STRICT",
    ),
    (
        "one_open_restore_attempt",
        "CREATE UNIQUE INDEX one_open_restore_attempt ON restore_attempts(operation_id) WHERE state='intent'",
    ),
    (
        "restore_steps",
        "CREATE TABLE restore_steps (operation_id TEXT NOT NULL, attempt INTEGER NOT NULL, position INTEGER NOT NULL CHECK(position BETWEEN 0 AND 5), step TEXT NOT NULL CHECK(step IN ('maintenance','fetch','database','files','reopen','health')), state TEXT NOT NULL CHECK(state IN ('intent','done','failed')), PRIMARY KEY(operation_id, attempt, position), FOREIGN KEY(operation_id, attempt) REFERENCES restore_attempts(operation_id, attempt)) STRICT",
    ),
    (
        "dns_imports",
        "CREATE TABLE dns_imports (operation_id TEXT PRIMARY KEY, zone TEXT NOT NULL CHECK(length(zone) BETWEEN 3 AND 253 AND zone NOT GLOB '*[^a-z0-9.-]*' AND zone GLOB '*.*'), zone_sha256 TEXT NOT NULL CHECK(length(zone_sha256)=64 AND zone_sha256 NOT GLOB '*[^0-9a-f]*'), record_sets INTEGER NOT NULL CHECK(record_sets BETWEEN 1 AND 20000), idempotency_key TEXT NOT NULL UNIQUE, grant_id TEXT NOT NULL UNIQUE, nonce TEXT NOT NULL UNIQUE, plan_digest TEXT NOT NULL CHECK(length(plan_digest)=64 AND plan_digest NOT GLOB '*[^0-9a-f]*'), grant_digest TEXT NOT NULL CHECK(length(grant_digest)=64 AND grant_digest NOT GLOB '*[^0-9a-f]*'), expires_at INTEGER NOT NULL CHECK(expires_at>=0), state TEXT NOT NULL CHECK(state IN ('intent','done','failed'))) STRICT",
    ),
    (
        "one_live_dns_import",
        "CREATE UNIQUE INDEX one_live_dns_import ON dns_imports(zone) WHERE state<>'failed'",
    ),
    (
        "dns_changes",
        "CREATE TABLE dns_changes (operation_id TEXT PRIMARY KEY, zone TEXT NOT NULL CHECK(length(zone) BETWEEN 3 AND 253 AND zone NOT GLOB '*[^a-z0-9.-]*' AND zone GLOB '*.*'), idempotency_key TEXT NOT NULL UNIQUE, grant_id TEXT NOT NULL UNIQUE, nonce TEXT NOT NULL UNIQUE, plan_digest TEXT NOT NULL CHECK(length(plan_digest)=64 AND plan_digest NOT GLOB '*[^0-9a-f]*'), grant_digest TEXT NOT NULL CHECK(length(grant_digest)=64 AND grant_digest NOT GLOB '*[^0-9a-f]*'), expires_at INTEGER NOT NULL CHECK(expires_at>=0), state TEXT NOT NULL CHECK(state IN ('intent','done','failed'))) STRICT",
    ),
    (
        "one_open_dns_change",
        "CREATE UNIQUE INDEX one_open_dns_change ON dns_changes(zone) WHERE state='intent'",
    ),
    (
        "dns_change_sets",
        "CREATE TABLE dns_change_sets (operation_id TEXT NOT NULL REFERENCES dns_changes(operation_id), position INTEGER NOT NULL CHECK(position BETWEEN 0 AND 15), owner TEXT NOT NULL CHECK(length(owner) BETWEEN 2 AND 254 AND owner GLOB '*.'), type TEXT NOT NULL CHECK(type IN ('A','AAAA','CNAME','MX','TXT','SRV','CAA')), expected TEXT NOT NULL CHECK(expected='absent' OR (length(expected)=64 AND expected NOT GLOB '*[^0-9a-f]*')), before TEXT CHECK(before IS NULL OR length(before) BETWEEN 1 AND 262144), after TEXT CHECK(after IS NULL OR length(after) BETWEEN 1 AND 262144), PRIMARY KEY(operation_id, position), UNIQUE(operation_id, owner, type)) STRICT",
    ),
    (
        "proxy_routes",
        "CREATE TABLE proxy_routes (operation_id TEXT NOT NULL REFERENCES provisions(operation_id), kind TEXT NOT NULL CHECK(kind IN ('route','websocket')), position INTEGER NOT NULL CHECK(position BETWEEN 0 AND 7), prefix TEXT NOT NULL CHECK(length(prefix) BETWEEN 1 AND 128 AND prefix GLOB '/*' AND prefix GLOB '*/' AND prefix NOT GLOB '*[^a-z0-9/._-]*' AND prefix NOT GLOB '*//*'), port INTEGER NOT NULL CHECK(port BETWEEN 1024 AND 65535 AND port<>3306), PRIMARY KEY(operation_id, kind, position), UNIQUE(operation_id, kind, prefix)) STRICT",
    ),
    (
        "static_ejections",
        "CREATE TABLE static_ejections (operation_id TEXT PRIMARY KEY REFERENCES ejections(operation_id), hostname TEXT NOT NULL CHECK(length(hostname) BETWEEN 1 AND 253 AND hostname NOT GLOB '*[^a-z0-9.-]*')) STRICT",
    ),
    (
        "apps",
        "CREATE TABLE apps (operation_id TEXT PRIMARY KEY REFERENCES provisions(operation_id), runtime TEXT NOT NULL CHECK(runtime IN ('node_22_v1','bun_1_v1','static_v1')), port INTEGER NOT NULL CHECK(port=0 OR (port BETWEEN 1024 AND 65535 AND port<>3306)), entrypoint TEXT NOT NULL CHECK(length(entrypoint) BETWEEN 0 AND 128), worker_entrypoint TEXT CHECK(worker_entrypoint IS NULL OR length(worker_entrypoint) BETWEEN 1 AND 128), health_path TEXT NOT NULL CHECK(length(health_path) BETWEEN 1 AND 128 AND health_path GLOB '/*'), env_keys TEXT NOT NULL CHECK(length(env_keys)<=4200 AND env_keys NOT GLOB '*[^A-Z0-9_,]*'), memory_max_mib INTEGER NOT NULL CHECK(memory_max_mib BETWEEN 64 AND 8192), tasks_max INTEGER NOT NULL CHECK(tasks_max BETWEEN 16 AND 1024), quota_mib INTEGER NOT NULL CHECK(quota_mib BETWEEN 128 AND 65536)) STRICT",
    ),
    (
        "app_releases",
        "CREATE TABLE app_releases (operation_id TEXT PRIMARY KEY, site_id TEXT NOT NULL REFERENCES provisions(site_id), release_id TEXT NOT NULL CHECK(length(release_id) BETWEEN 1 AND 64), runtime TEXT NOT NULL CHECK(runtime IN ('node_22_v1','bun_1_v1','static_v1')), artifact_sha256 TEXT NOT NULL CHECK(length(artifact_sha256)=64 AND artifact_sha256 NOT GLOB '*[^0-9a-f]*'), manifest_sha256 TEXT NOT NULL CHECK(length(manifest_sha256)=64 AND manifest_sha256 NOT GLOB '*[^0-9a-f]*'), file_count INTEGER NOT NULL CHECK(file_count BETWEEN 1 AND 50000), total_bytes INTEGER NOT NULL CHECK(total_bytes BETWEEN 1 AND 536870912), migration_entrypoint TEXT CHECK(migration_entrypoint IS NULL OR length(migration_entrypoint) BETWEEN 1 AND 128), capture_operation_id TEXT REFERENCES captures(operation_id), health_path TEXT NOT NULL CHECK(length(health_path) BETWEEN 1 AND 128 AND health_path GLOB '/*'), idempotency_key TEXT NOT NULL UNIQUE, grant_id TEXT NOT NULL UNIQUE, nonce TEXT NOT NULL UNIQUE, plan_digest TEXT NOT NULL CHECK(length(plan_digest)=64 AND plan_digest NOT GLOB '*[^0-9a-f]*'), grant_digest TEXT NOT NULL CHECK(length(grant_digest)=64 AND grant_digest NOT GLOB '*[^0-9a-f]*'), expires_at INTEGER NOT NULL CHECK(expires_at>=0), state TEXT NOT NULL CHECK(state IN ('intent','done','rolled_back')), UNIQUE(site_id, release_id)) STRICT",
    ),
    (
        "one_open_app_release",
        "CREATE UNIQUE INDEX one_open_app_release ON app_releases(site_id) WHERE state='intent'",
    ),
    (
        "app_release_steps",
        "CREATE TABLE app_release_steps (operation_id TEXT NOT NULL REFERENCES app_releases(operation_id), position INTEGER NOT NULL CHECK(position BETWEEN 0 AND 4), state TEXT NOT NULL CHECK(state IN ('intent','done','failed')), PRIMARY KEY(operation_id, position)) STRICT",
    ),
    (
        "app_lifecycles",
        "CREATE TABLE app_lifecycles (operation_id TEXT PRIMARY KEY, site_id TEXT NOT NULL REFERENCES provisions(site_id), action TEXT NOT NULL CHECK(action IN ('start','stop','restart')), idempotency_key TEXT NOT NULL UNIQUE, grant_id TEXT NOT NULL UNIQUE, nonce TEXT NOT NULL UNIQUE, plan_digest TEXT NOT NULL CHECK(length(plan_digest)=64 AND plan_digest NOT GLOB '*[^0-9a-f]*'), grant_digest TEXT NOT NULL CHECK(length(grant_digest)=64 AND grant_digest NOT GLOB '*[^0-9a-f]*'), expires_at INTEGER NOT NULL CHECK(expires_at>=0), state TEXT NOT NULL CHECK(state IN ('intent','done','failed'))) STRICT",
    ),
    (
        "one_open_app_lifecycle",
        "CREATE UNIQUE INDEX one_open_app_lifecycle ON app_lifecycles(site_id) WHERE state='intent'",
    ),
    (
        "credential_rotations",
        "CREATE TABLE credential_rotations (operation_id TEXT PRIMARY KEY, site_id TEXT NOT NULL REFERENCES provisions(site_id), hostname TEXT NOT NULL CHECK(length(hostname) BETWEEN 1 AND 253 AND hostname NOT GLOB '*[^a-z0-9.-]*'), target TEXT NOT NULL CHECK(target IN ('mariadb_user_password','app_mariadb_password','app_postgresql_18_password')), idempotency_key TEXT NOT NULL UNIQUE, grant_id TEXT NOT NULL UNIQUE, nonce TEXT NOT NULL UNIQUE, plan_digest TEXT NOT NULL CHECK(length(plan_digest)=64 AND plan_digest NOT GLOB '*[^0-9a-f]*'), grant_digest TEXT NOT NULL CHECK(length(grant_digest)=64 AND grant_digest NOT GLOB '*[^0-9a-f]*'), expires_at INTEGER NOT NULL CHECK(expires_at>=0), state TEXT NOT NULL CHECK(state IN ('intent','done','failed_compensated','needs_attention','failed'))) STRICT",
    ),
    (
        "one_open_credential_rotation",
        "CREATE UNIQUE INDEX one_open_credential_rotation ON credential_rotations(site_id) WHERE state IN ('intent','needs_attention')",
    ),
    (
        "app_fullstack_specs",
        "CREATE TABLE app_fullstack_specs (operation_id TEXT PRIMARY KEY REFERENCES apps(operation_id), ingress TEXT NOT NULL CHECK(ingress IN ('ols','caddy')), topology TEXT NOT NULL CHECK(topology IN ('static_spa','backend_api','fullstack_split','fullstack_dual_ssr')), database_engine TEXT NOT NULL CHECK(database_engine IN ('none','sqlite','mariadb','postgresql_18')), blue_green INTEGER NOT NULL CHECK(blue_green IN (0,1)), active_slot TEXT NOT NULL CHECK(active_slot IN ('a','b')), standby_port INTEGER CHECK(standby_port IS NULL OR (standby_port BETWEEN 1024 AND 65535 AND standby_port NOT IN (2019,3306,5432))), spa_fallback INTEGER NOT NULL CHECK(spa_fallback IN (0,1)), frontend_dir TEXT CHECK(frontend_dir IS NULL OR length(frontend_dir) BETWEEN 1 AND 128), frontend_runtime TEXT CHECK(frontend_runtime IS NULL OR frontend_runtime IN ('node_22_v1','bun_1_v1')), frontend_entrypoint TEXT CHECK(frontend_entrypoint IS NULL OR length(frontend_entrypoint) BETWEEN 1 AND 128), frontend_port INTEGER CHECK(frontend_port IS NULL OR (frontend_port BETWEEN 1024 AND 65535 AND frontend_port NOT IN (2019,3306,5432))), frontend_standby_port INTEGER CHECK(frontend_standby_port IS NULL OR (frontend_standby_port BETWEEN 1024 AND 65535 AND frontend_standby_port NOT IN (2019,3306,5432))), sse_prefixes TEXT NOT NULL CHECK(length(sse_prefixes)<=1100), strip_api_prefixes TEXT NOT NULL CHECK(length(strip_api_prefixes)<=1100)) STRICT",
    ),
    (
        "caddy_generations",
        "CREATE TABLE caddy_generations (generation_id TEXT PRIMARY KEY CHECK(length(generation_id) BETWEEN 1 AND 64), operation_id TEXT NOT NULL CHECK(length(operation_id) BETWEEN 1 AND 64), ingress_mode TEXT NOT NULL CHECK(ingress_mode IN ('caddy_only','caddy_multi_ip','caddy_edge_over_ols')), config_sha256 TEXT NOT NULL CHECK(length(config_sha256)=64 AND config_sha256 NOT GLOB '*[^0-9a-f]*'), site_count INTEGER NOT NULL CHECK(site_count>=0), created_at INTEGER NOT NULL CHECK(created_at>=0), state TEXT NOT NULL CHECK(state IN ('staged','active','rolled_back'))) STRICT",
    ),
    (
        "one_active_caddy_generation",
        "CREATE UNIQUE INDEX one_active_caddy_generation ON caddy_generations((1)) WHERE state='active'",
    ),
    (
        "admission_times",
        "CREATE TABLE admission_times (operation_id TEXT PRIMARY KEY CHECK(length(operation_id) BETWEEN 1 AND 64), admitted_at INTEGER NOT NULL CHECK(admitted_at>=0)) STRICT",
    ),
];

/// The schema a journal of `version` has, from its first `count` entries:
/// before v17 `provisions` has the legacy state check.
pub(super) fn schema_at(version: i64, count: usize) -> Vec<(&'static str, &'static str)> {
    SCHEMA[..count]
        .iter()
        .map(|&(name, sql)| {
            if version < ADOPTED_STATE_VERSION && name == "provisions" {
                (name, LEGACY_PROVISIONS)
            } else if version < DELETED_STATE_VERSION && name == "provisions" {
                (name, ADOPTED_PROVISIONS)
            } else if version < STATIC_IMPORT_VERSION && name == "imports" {
                (name, LEGACY_IMPORTS)
            } else if version < CORE_UPDATE_VERSION && name == "update_components" {
                (name, LEGACY_UPDATE_COMPONENTS)
            } else if version < NULLABLE_DELETE_CAPTURE_VERSION && name == "deletions" {
                (name, LEGACY_DELETIONS)
            } else if version < FULLSTACK_APPS_VERSION && name == "apps" {
                (name, LEGACY_APPS)
            } else if version < FULLSTACK_APPS_VERSION && name == "app_releases" {
                (name, LEGACY_APP_RELEASES)
            } else if version < FULLSTACK_APPS_VERSION && name == "credential_rotations" {
                (name, LEGACY_CREDENTIAL_ROTATIONS)
            } else {
                (name, sql)
            }
        })
        .collect()
}

pub(super) fn schema_sql(name: &str) -> Result<&'static str, JournalError> {
    SCHEMA
        .iter()
        .find(|(entry, _)| *entry == name)
        .map(|(_, sql)| *sql)
        .ok_or(JournalError::Unavailable)
}

/// D-074: rebuilds `imports` with the v26 dump check inside the migration
/// transaction, as [`rebuild_provisions`] does: foreign keys are off, every
/// row is copied back unchanged, and the foreign-key check must find nothing.
pub(super) fn rebuild_imports(transaction: &rusqlite::Transaction<'_>) -> Result<(), JournalError> {
    transaction
        .execute_batch(&format!(
            "CREATE TEMP TABLE imports_old AS SELECT * FROM imports; DROP TABLE imports; {}; \
             INSERT INTO imports SELECT * FROM temp.imports_old; DROP TABLE temp.imports_old;",
            schema_sql("imports")?
        ))
        .map_err(unavailable)?;
    let mut check = transaction
        .prepare("PRAGMA foreign_key_check")
        .map_err(unavailable)?;
    if check.exists([]).map_err(unavailable)? {
        return Err(JournalError::Unavailable);
    }
    Ok(())
}

/// D-086: rebuilds `update_components` with the v34 kind check, as
/// [`rebuild_provisions`] does: foreign keys are off, every row is copied
/// back unchanged, and the foreign-key check must find nothing.
/// W576 (D-095): rebuilds `deletions` with the v41 nullable capture, as
/// [`rebuild_update_components`] does: every row is copied back unchanged
/// and the foreign-key check must then find nothing.
pub(super) fn rebuild_deletions(
    transaction: &rusqlite::Transaction<'_>,
) -> Result<(), JournalError> {
    transaction
        .execute_batch(&format!(
            "CREATE TEMP TABLE deletions_old AS SELECT * FROM deletions; DROP TABLE deletions; {}; \
             INSERT INTO deletions SELECT * FROM temp.deletions_old; DROP TABLE temp.deletions_old; {};",
            schema_sql("deletions")?,
            schema_sql("one_deletion")?
        ))
        .map_err(unavailable)?;
    let mut check = transaction
        .prepare("PRAGMA foreign_key_check")
        .map_err(unavailable)?;
    if check.exists([]).map_err(unavailable)? {
        return Err(JournalError::Unavailable);
    }
    Ok(())
}

pub(super) fn rebuild_update_components(
    transaction: &rusqlite::Transaction<'_>,
) -> Result<(), JournalError> {
    transaction
        .execute_batch(&format!(
            "CREATE TEMP TABLE update_components_old AS SELECT * FROM update_components; DROP TABLE update_components; {}; \
             INSERT INTO update_components SELECT * FROM temp.update_components_old; DROP TABLE temp.update_components_old;",
            schema_sql("update_components")?
        ))
        .map_err(unavailable)?;
    let mut check = transaction
        .prepare("PRAGMA foreign_key_check")
        .map_err(unavailable)?;
    if check.exists([]).map_err(unavailable)? {
        return Err(JournalError::Unavailable);
    }
    Ok(())
}

/// W372: rebuilds `provisions` with the v17 state check inside the
/// migration transaction. Foreign keys are off on this connection, so the
/// drop does not cascade; every row is copied back unchanged and the
/// foreign-key check must then find nothing.
pub(super) fn rebuild_apps_v45(
    transaction: &rusqlite::Transaction<'_>,
) -> Result<(), JournalError> {
    transaction
        .execute_batch(&format!(
            "CREATE TEMP TABLE apps_old AS SELECT * FROM apps; DROP TABLE apps; {}; \
             INSERT INTO apps SELECT * FROM temp.apps_old; DROP TABLE temp.apps_old; \
             CREATE TEMP TABLE app_releases_old AS SELECT * FROM app_releases; DROP TABLE app_releases; {}; \
             INSERT INTO app_releases SELECT * FROM temp.app_releases_old; DROP TABLE temp.app_releases_old; {};",
            schema_sql("apps")?,
            schema_sql("app_releases")?,
            schema_sql("one_open_app_release")?
        ))
        .map_err(unavailable)?;
    let mut check = transaction
        .prepare("PRAGMA foreign_key_check")
        .map_err(unavailable)?;
    if check.exists([]).map_err(unavailable)? {
        return Err(JournalError::Unavailable);
    }
    Ok(())
}

pub(super) fn rebuild_credential_rotations_v45(
    transaction: &rusqlite::Transaction<'_>,
) -> Result<(), JournalError> {
    transaction
        .execute_batch(&format!(
            "CREATE TEMP TABLE cred_old AS SELECT * FROM credential_rotations; DROP TABLE credential_rotations; {}; \
             INSERT INTO credential_rotations SELECT * FROM temp.cred_old; DROP TABLE temp.cred_old; {};",
            schema_sql("credential_rotations")?,
            schema_sql("one_open_credential_rotation")?
        ))
        .map_err(unavailable)?;
    let mut check = transaction
        .prepare("PRAGMA foreign_key_check")
        .map_err(unavailable)?;
    if check.exists([]).map_err(unavailable)? {
        return Err(JournalError::Unavailable);
    }
    Ok(())
}

pub(super) fn rebuild_provisions(
    transaction: &rusqlite::Transaction<'_>,
) -> Result<(), JournalError> {
    transaction
        .execute_batch(&format!(
            "CREATE TEMP TABLE provisions_old AS SELECT * FROM provisions; DROP TABLE provisions; {}; \
             INSERT INTO provisions SELECT * FROM temp.provisions_old; DROP TABLE temp.provisions_old; {};",
            schema_sql("provisions")?,
            schema_sql("one_running_provision")?
        ))
        .map_err(unavailable)?;
    let mut check = transaction
        .prepare("PRAGMA foreign_key_check")
        .map_err(unavailable)?;
    if check.exists([]).map_err(unavailable)? {
        return Err(JournalError::Unavailable);
    }
    Ok(())
}
