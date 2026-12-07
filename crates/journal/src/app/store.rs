//! W853 (item 79): the SQL of the app tables: ports, inserts, specs, facts, releases, lifecycle rows, and their validation.

use super::*;

pub(super) fn step_is_done(steps: &[AppReleaseStepRecord], target: AppReleaseStep) -> bool {
    steps
        .iter()
        .any(|s| s.step == target && s.state == StepState::Done)
}

/// Whether any non-zero port in `ports` is already reserved by an active
/// (non-deleted, non-quarantined) app across primary, standby, and frontend slots.
pub(crate) fn ports_taken(c: &Connection, ports: &[u16]) -> Result<bool, JournalError> {
    for &port in ports {
        if port == 0 {
            continue;
        }
        let taken: bool = c
            .query_row(
                "SELECT EXISTS( \
                    SELECT 1 FROM apps a JOIN provisions p ON p.operation_id=a.operation_id \
                    WHERE p.state IN ('running','succeeded','adopted') AND a.port=?1 \
                 ) OR EXISTS( \
                    SELECT 1 FROM app_fullstack_specs s JOIN provisions p ON p.operation_id=s.operation_id \
                    WHERE p.state IN ('running','succeeded','adopted') \
                    AND (s.standby_port=?1 OR s.frontend_port=?1 OR s.frontend_standby_port=?1) \
                 )",
                [i64::from(port)],
                |row| row.get(0),
            )
            .map_err(storage::unavailable)?;
        if taken {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn insert(
    c: &Connection,
    operation_id: &Id,
    facts: &AppFacts,
    spec: Option<&AppFullstackSpec>,
) -> Result<(), JournalError> {
    let env_keys = facts.env_keys.join(",");
    c.execute(
        "INSERT INTO apps VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
        params![
            operation_id.as_str(),
            facts.runtime.as_str(),
            i64::from(facts.port),
            facts.entrypoint,
            facts.worker_entrypoint.as_deref(),
            facts.health_path,
            env_keys,
            facts.memory_max_mib,
            facts.tasks_max,
            facts.quota_mib,
        ],
    )
    .map_err(storage::unavailable)?;
    if let Some(fs) = spec {
        let sse = fs.sse_prefixes.join(",");
        let strip = fs.strip_api_prefixes.join(",");
        c.execute(
            "INSERT INTO app_fullstack_specs VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
            params![
                operation_id.as_str(),
                fs.ingress.as_str(),
                fs.topology.as_str(),
                fs.database.as_str(),
                i64::from(fs.blue_green),
                fs.active_slot.as_str(),
                fs.standby_port.map(i64::from),
                i64::from(fs.spa_fallback),
                fs.frontend_dir.as_deref(),
                fs.frontend_runtime.map(AppRuntime::as_str),
                fs.frontend_entrypoint.as_deref(),
                fs.frontend_port.map(i64::from),
                fs.frontend_standby_port.map(i64::from),
                sse,
                strip,
            ],
        )
        .map_err(storage::unavailable)?;
    }
    if !facts.routes.routes.is_empty() || !facts.routes.websockets.is_empty() {
        crate::proxy::insert(c, operation_id, &facts.routes)?;
    }
    Ok(())
}

pub(crate) fn fullstack_spec_by_site(
    c: &Connection,
    site_id: &SiteId,
) -> Result<Option<AppFullstackSpec>, JournalError> {
    let op_id: Option<String> = c
        .query_row(
            "SELECT a.operation_id FROM apps a JOIN provisions p ON p.operation_id=a.operation_id \
             WHERE p.site_id=?1 ORDER BY p.rowid DESC LIMIT 1",
            [site_id.as_str()],
            |row| row.get(0),
        )
        .optional()
        .map_err(storage::unavailable)?;
    let Some(op_id) = op_id else {
        return Ok(None);
    };
    let id = Id::try_from(op_id).map_err(storage::unavailable)?;
    fullstack_spec(c, &id)
}

pub(crate) fn fullstack_spec(
    c: &Connection,
    operation_id: &Id,
) -> Result<Option<AppFullstackSpec>, JournalError> {
    let row = c
        .query_row(
            "SELECT ingress, topology, database_engine, blue_green, active_slot, standby_port, \
             spa_fallback, frontend_dir, frontend_runtime, frontend_entrypoint, frontend_port, \
             frontend_standby_port, sse_prefixes, strip_api_prefixes \
             FROM app_fullstack_specs WHERE operation_id=?1",
            [operation_id.as_str()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, Option<i64>>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, Option<String>>(7)?,
                    row.get::<_, Option<String>>(8)?,
                    row.get::<_, Option<String>>(9)?,
                    row.get::<_, Option<i64>>(10)?,
                    row.get::<_, Option<i64>>(11)?,
                    row.get::<_, String>(12)?,
                    row.get::<_, String>(13)?,
                ))
            },
        )
        .optional()
        .map_err(storage::unavailable)?;
    let Some((
        ingress,
        topology,
        database,
        blue_green,
        active_slot,
        standby_port,
        spa_fallback,
        frontend_dir,
        frontend_runtime,
        frontend_entrypoint,
        frontend_port,
        frontend_standby_port,
        sse_raw,
        strip_raw,
    )) = row
    else {
        return Ok(None);
    };
    let split_csv = |s: String| -> Vec<String> {
        if s.is_empty() {
            Vec::new()
        } else {
            s.split(',').map(str::to_owned).collect()
        }
    };
    let to_u16 = |opt: Option<i64>| -> Result<Option<u16>, JournalError> {
        opt.map(|n| u16::try_from(n).map_err(|_| JournalError::Unavailable))
            .transpose()
    };
    Ok(Some(AppFullstackSpec {
        ingress: ingress_from_str(&ingress)?,
        topology: topology_from_str(&topology)?,
        database: database_from_str(&database)?,
        blue_green: blue_green != 0,
        active_slot: AppSlot::from_name(&active_slot)?,
        standby_port: to_u16(standby_port)?,
        spa_fallback: spa_fallback != 0,
        frontend_dir,
        frontend_runtime: frontend_runtime
            .as_deref()
            .map(runtime_from_str)
            .transpose()?,
        frontend_entrypoint,
        frontend_port: to_u16(frontend_port)?,
        frontend_standby_port: to_u16(frontend_standby_port)?,
        sse_prefixes: split_csv(sse_raw),
        strip_api_prefixes: split_csv(strip_raw),
    }))
}

pub(super) fn load_caddy_generation(
    c: &Connection,
    generation_id: &Id,
) -> Result<Option<CaddyGeneration>, JournalError> {
    let row = c
        .query_row(
            "SELECT generation_id, operation_id, ingress_mode, config_sha256, site_count, created_at, state \
             FROM caddy_generations WHERE generation_id=?1",
            [generation_id.as_str()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, String>(6)?,
                ))
            },
        )
        .optional()
        .map_err(storage::unavailable)?;
    let Some((gen_id, op_id, mode, sha, site_count, created_at, state)) = row else {
        return Ok(None);
    };
    Ok(Some(CaddyGeneration {
        generation_id: Id::try_from(gen_id).map_err(|_| JournalError::Unavailable)?,
        operation_id: Id::try_from(op_id).map_err(|_| JournalError::Unavailable)?,
        ingress_mode: CaddyIngressMode::from_name(&mode)?,
        config_sha256: Sha256Digest::try_from(sha).map_err(|_| JournalError::Unavailable)?,
        site_count: u64::try_from(site_count).map_err(|_| JournalError::Unavailable)?,
        created_at: Timestamp::try_from(
            u64::try_from(created_at).map_err(|_| JournalError::Unavailable)?,
        )
        .map_err(|_| JournalError::Unavailable)?,
        state: CaddyGenerationState::from_name(&state)?,
    }))
}

pub(crate) fn facts(c: &Connection, operation_id: &Id) -> Result<Option<AppFacts>, JournalError> {
    let row = c
        .query_row(
            "SELECT runtime, port, entrypoint, worker_entrypoint, health_path, env_keys, \
             memory_max_mib, tasks_max, quota_mib FROM apps WHERE operation_id=?1",
            [operation_id.as_str()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, i64>(8)?,
                ))
            },
        )
        .optional()
        .map_err(storage::unavailable)?;
    let Some((
        runtime,
        port,
        entrypoint,
        worker_entrypoint,
        health_path,
        env_keys,
        memory_max_mib,
        tasks_max,
        quota_mib,
    )) = row
    else {
        return Ok(None);
    };
    let spec = fullstack_spec(c, operation_id)?;
    let routes = match crate::proxy::facts(c, operation_id)? {
        Some(r) => r,
        None if spec
            .as_ref()
            .is_some_and(|s| s.topology == AppTopology::StaticSpa) =>
        {
            ProxyFacts {
                routes: Vec::new(),
                websockets: Vec::new(),
            }
        }
        None => return Err(JournalError::Unavailable),
    };
    let env_keys: Vec<String> = if env_keys.is_empty() {
        Vec::new()
    } else {
        env_keys.split(',').map(str::to_owned).collect()
    };
    let app = AppFacts {
        runtime: runtime_from_str(&runtime)?,
        port: u16::try_from(port).map_err(|_| JournalError::Unavailable)?,
        entrypoint,
        worker_entrypoint,
        health_path,
        env_keys,
        memory_max_mib: u64::try_from(memory_max_mib).map_err(|_| JournalError::Unavailable)?,
        tasks_max: u64::try_from(tasks_max).map_err(|_| JournalError::Unavailable)?,
        quota_mib: u64::try_from(quota_mib).map_err(|_| JournalError::Unavailable)?,
        routes,
    };
    let valid = match spec.as_ref() {
        Some(fs) => fs.is_valid_with(&app),
        None => app.is_valid(),
    };
    if !valid {
        return Err(JournalError::Unavailable);
    }
    Ok(Some(app))
}

pub(crate) fn facts_by_site(
    c: &Connection,
    site_id: &SiteId,
) -> Result<Option<AppFacts>, JournalError> {
    let op: Option<String> = c
        .query_row(
            "SELECT operation_id FROM provisions WHERE site_id=?1",
            [site_id.as_str()],
            |row| row.get(0),
        )
        .optional()
        .map_err(storage::unavailable)?;
    let Some(op) = op else {
        return Ok(None);
    };
    let id = Id::try_from(op).map_err(|_| JournalError::Unavailable)?;
    facts(c, &id)
}

pub(crate) fn has_done_release(c: &Connection, site_id: &SiteId) -> Result<bool, JournalError> {
    c.query_row(
        "SELECT EXISTS(SELECT 1 FROM app_releases WHERE site_id=?1 AND state='done')",
        [site_id.as_str()],
        |row| row.get(0),
    )
    .map_err(storage::unavailable)
}

pub(crate) fn load_release(
    c: &Connection,
    operation_id: &Id,
) -> Result<Option<AppRelease>, JournalError> {
    let row = c
        .query_row(
            "SELECT operation_id, site_id, release_id, runtime, artifact_sha256, manifest_sha256, \
             file_count, total_bytes, migration_entrypoint, capture_operation_id, health_path, state \
             FROM app_releases WHERE operation_id=?1",
            [operation_id.as_str()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, Option<String>>(8)?,
                    row.get::<_, Option<String>>(9)?,
                    row.get::<_, String>(10)?,
                    row.get::<_, String>(11)?,
                ))
            },
        )
        .optional()
        .map_err(storage::unavailable)?;
    let Some((
        op_id,
        site_id,
        release_id,
        runtime,
        artifact_sha256,
        manifest_sha256,
        file_count,
        total_bytes,
        migration_entrypoint,
        capture_operation_id,
        health_path,
        state,
    )) = row
    else {
        return Ok(None);
    };
    let mut stmt = c
        .prepare(
            "SELECT position, state FROM app_release_steps WHERE operation_id=?1 ORDER BY position",
        )
        .map_err(storage::unavailable)?;
    let steps = stmt
        .query_map([operation_id.as_str()], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(storage::unavailable)?
        .map(|row| {
            let (position, state) = row.map_err(storage::unavailable)?;
            Ok(AppReleaseStepRecord {
                step: AppReleaseStep::from_position(position)?,
                state: step_state(&state)?,
            })
        })
        .collect::<Result<Vec<_>, JournalError>>()?;
    Ok(Some(AppRelease {
        operation_id: Id::try_from(op_id).map_err(|_| JournalError::Unavailable)?,
        site_id: SiteId::try_from(site_id).map_err(|_| JournalError::Unavailable)?,
        release_id,
        runtime: runtime_from_str(&runtime)?,
        artifact_sha256: Sha256Digest::try_from(artifact_sha256)
            .map_err(|_| JournalError::Unavailable)?,
        manifest_sha256: Sha256Digest::try_from(manifest_sha256)
            .map_err(|_| JournalError::Unavailable)?,
        file_count: u64::try_from(file_count).map_err(|_| JournalError::Unavailable)?,
        total_bytes: u64::try_from(total_bytes).map_err(|_| JournalError::Unavailable)?,
        migration_entrypoint,
        capture_operation_id: capture_operation_id
            .map(|id| Id::try_from(id).map_err(|_| JournalError::Unavailable))
            .transpose()?,
        health_path,
        steps,
        state: AppReleaseState::from_name(&state)?,
    }))
}

pub(super) struct StoredReleaseRow {
    operation_id: String,
    site_id: String,
    release_id: String,
    runtime: String,
    artifact_sha256: String,
    manifest_sha256: String,
    file_count: i64,
    total_bytes: i64,
    migration_entrypoint: Option<String>,
    capture_operation_id: Option<String>,
    health_path: String,
    idempotency_key: String,
    grant_id: String,
    nonce: String,
    plan_digest: String,
    grant_digest: String,
    expires_at: i64,
}

pub(super) fn stored_release(
    c: &Connection,
    intent: &AppReleaseIntent,
) -> Result<Option<(bool, AppRelease)>, JournalError> {
    let key_row = c
        .query_row(
            "SELECT operation_id, site_id, release_id, runtime, artifact_sha256, manifest_sha256, \
             file_count, total_bytes, migration_entrypoint, capture_operation_id, health_path, \
             idempotency_key, grant_id, nonce, plan_digest, grant_digest, expires_at \
             FROM app_releases WHERE operation_id=?1 OR idempotency_key=?2 LIMIT 1",
            params![
                intent.operation_id.as_str(),
                intent.idempotency_key.as_str()
            ],
            |row| {
                Ok(StoredReleaseRow {
                    operation_id: row.get(0)?,
                    site_id: row.get(1)?,
                    release_id: row.get(2)?,
                    runtime: row.get(3)?,
                    artifact_sha256: row.get(4)?,
                    manifest_sha256: row.get(5)?,
                    file_count: row.get(6)?,
                    total_bytes: row.get(7)?,
                    migration_entrypoint: row.get(8)?,
                    capture_operation_id: row.get(9)?,
                    health_path: row.get(10)?,
                    idempotency_key: row.get(11)?,
                    grant_id: row.get(12)?,
                    nonce: row.get(13)?,
                    plan_digest: row.get(14)?,
                    grant_digest: row.get(15)?,
                    expires_at: row.get(16)?,
                })
            },
        )
        .optional()
        .map_err(storage::unavailable)?;
    let Some(row) = key_row else {
        return Ok(None);
    };
    let op_id = Id::try_from(row.operation_id.clone()).map_err(|_| JournalError::Unavailable)?;
    let release = load_release(c, &op_id)?.ok_or(JournalError::Unavailable)?;
    let exact = row.operation_id == intent.operation_id.as_str()
        && row.site_id == intent.site_id.as_str()
        && row.release_id == intent.release_id
        && row.runtime == intent.runtime.as_str()
        && row.artifact_sha256 == intent.artifact_sha256.as_str()
        && row.manifest_sha256 == intent.manifest_sha256.as_str()
        && row.file_count == intent.file_count as i64
        && row.total_bytes == intent.total_bytes as i64
        && row.migration_entrypoint == intent.migration_entrypoint
        && row.capture_operation_id.as_deref()
            == intent.capture_operation_id.as_ref().map(Id::as_str)
        && row.health_path == intent.health_path
        && row.idempotency_key == intent.idempotency_key.as_str()
        && row.grant_id == intent.grant_id.as_str()
        && row.nonce == intent.nonce.as_str()
        && row.plan_digest == intent.plan_digest.as_str()
        && row.grant_digest == intent.grant_digest.as_str()
        && row.expires_at == intent.expires_at.get() as i64;
    Ok(Some((exact, release)))
}

pub(super) fn release_basis_holds(
    c: &Connection,
    intent: &AppReleaseIntent,
    now: Timestamp,
) -> Result<bool, JournalError> {
    let site = intent.site_id.as_str();
    let app_runtime: Option<String> = c
        .query_row(
            "SELECT a.runtime FROM apps a JOIN provisions p ON p.operation_id=a.operation_id \
             WHERE p.site_id=?1 AND p.state='succeeded'",
            [site],
            |row| row.get(0),
        )
        .optional()
        .map_err(storage::unavailable)?;
    if app_runtime.as_deref() != Some(intent.runtime.as_str()) {
        return Ok(false);
    }
    let blocked: bool = c
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM app_releases WHERE site_id=?1 AND (state='intent' OR release_id=?2)) \
             OR EXISTS(SELECT 1 FROM app_lifecycles WHERE site_id=?1 AND state='intent') \
             OR EXISTS(SELECT 1 FROM captures WHERE site_id=?1 AND state='running') \
             OR EXISTS(SELECT 1 FROM ejections e JOIN operations o ON o.operation_id=e.operation_id \
                WHERE e.site_id=?1 AND o.state IN ('succeeded','intent','needs_attention','compensating'))",
            params![site, intent.release_id],
            |row| row.get(0),
        )
        .map_err(storage::unavailable)?;
    if blocked {
        return Ok(false);
    }
    if let Some(capture_id) = &intent.capture_operation_id {
        let capture: Option<(String, String, Option<i64>)> = c
            .query_row(
                "SELECT site_id, state, finished_at FROM captures WHERE operation_id=?1",
                [capture_id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(storage::unavailable)?;
        let Some((cap_site, cap_state, Some(finished))) = capture else {
            return Ok(false);
        };
        let now_i = now.get() as i64;
        if cap_site != site
            || cap_state != "succeeded"
            || finished < 0
            || finished > now_i
            || now_i
                .checked_sub(finished)
                .is_none_or(|age| age > APP_MIGRATION_CAPTURE_MAX_AGE_SECONDS as i64)
        {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(crate) fn load_lifecycle(
    c: &Connection,
    operation_id: &Id,
) -> Result<Option<AppLifecycle>, JournalError> {
    let row = c
        .query_row(
            "SELECT operation_id, site_id, action, state FROM app_lifecycles WHERE operation_id=?1",
            [operation_id.as_str()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            },
        )
        .optional()
        .map_err(storage::unavailable)?;
    let Some((op_id, site_id, action, state)) = row else {
        return Ok(None);
    };
    Ok(Some(AppLifecycle {
        operation_id: Id::try_from(op_id).map_err(|_| JournalError::Unavailable)?,
        site_id: SiteId::try_from(site_id).map_err(|_| JournalError::Unavailable)?,
        action: action_from_str(&action)?,
        state: step_state(&state)?,
    }))
}

pub(super) struct StoredLifecycleRow {
    operation_id: String,
    site_id: String,
    action: String,
    idempotency_key: String,
    grant_id: String,
    nonce: String,
    plan_digest: String,
    grant_digest: String,
    expires_at: i64,
    state: String,
}

pub(super) fn stored_lifecycle(
    c: &Connection,
    intent: &AppLifecycleIntent,
) -> Result<Option<(bool, AppLifecycle)>, JournalError> {
    let row = c
        .query_row(
            "SELECT operation_id, site_id, action, idempotency_key, grant_id, nonce, \
             plan_digest, grant_digest, expires_at, state \
             FROM app_lifecycles WHERE operation_id=?1 OR idempotency_key=?2 LIMIT 1",
            params![
                intent.operation_id.as_str(),
                intent.idempotency_key.as_str()
            ],
            |row| {
                Ok(StoredLifecycleRow {
                    operation_id: row.get(0)?,
                    site_id: row.get(1)?,
                    action: row.get(2)?,
                    idempotency_key: row.get(3)?,
                    grant_id: row.get(4)?,
                    nonce: row.get(5)?,
                    plan_digest: row.get(6)?,
                    grant_digest: row.get(7)?,
                    expires_at: row.get(8)?,
                    state: row.get(9)?,
                })
            },
        )
        .optional()
        .map_err(storage::unavailable)?;
    let Some(row) = row else {
        return Ok(None);
    };
    let lifecycle = AppLifecycle {
        operation_id: Id::try_from(row.operation_id.clone())
            .map_err(|_| JournalError::Unavailable)?,
        site_id: SiteId::try_from(row.site_id.clone()).map_err(|_| JournalError::Unavailable)?,
        action: action_from_str(&row.action)?,
        state: step_state(&row.state)?,
    };
    let exact = row.operation_id == intent.operation_id.as_str()
        && row.site_id == intent.site_id.as_str()
        && row.action == intent.action.as_str()
        && row.idempotency_key == intent.idempotency_key.as_str()
        && row.grant_id == intent.grant_id.as_str()
        && row.nonce == intent.nonce.as_str()
        && row.plan_digest == intent.plan_digest.as_str()
        && row.grant_digest == intent.grant_digest.as_str()
        && row.expires_at == intent.expires_at.get() as i64;
    Ok(Some((exact, lifecycle)))
}

pub(super) fn lifecycle_basis_holds(
    c: &Connection,
    site_id: &SiteId,
) -> Result<bool, JournalError> {
    let site = site_id.as_str();
    let eligible: bool = c
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM apps a JOIN provisions p ON p.operation_id=a.operation_id \
                WHERE p.site_id=?1 AND p.state='succeeded') \
             AND NOT EXISTS(SELECT 1 FROM app_releases WHERE site_id=?1 AND state='intent') \
             AND NOT EXISTS(SELECT 1 FROM app_lifecycles WHERE site_id=?1 AND state='intent') \
             AND NOT EXISTS(SELECT 1 FROM ejections e JOIN operations o ON o.operation_id=e.operation_id \
                WHERE e.site_id=?1 AND o.state IN ('succeeded','intent','needs_attention','compensating'))",
            [site],
            |row| row.get(0),
        )
        .map_err(storage::unavailable)?;
    Ok(eligible)
}

/// Validates every `apps`, `app_fullstack_specs`, `caddy_generations`,
/// `app_releases`, `app_release_steps`, and `app_lifecycles` invariant on open.
pub(crate) fn validate(c: &Connection) -> Result<(), JournalError> {
    let invalid_apps: bool = c
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM apps a LEFT JOIN provisions p USING(operation_id) \
                WHERE p.operation_id IS NULL \
                OR EXISTS(SELECT 1 FROM imports i WHERE i.operation_id=a.operation_id) \
                OR EXISTS(SELECT 1 FROM clones l WHERE l.operation_id=a.operation_id)) \
             OR EXISTS(SELECT a.port FROM apps a JOIN provisions p ON p.operation_id=a.operation_id \
                WHERE a.port>0 AND p.state IN ('running','succeeded','adopted') \
                GROUP BY a.port HAVING count(*)>1)",
            [],
            |row| row.get(0),
        )
        .map_err(storage::unavailable)?;
    if invalid_apps {
        return Err(JournalError::Unavailable);
    }
    let mut stmt = c
        .prepare("SELECT a.operation_id, p.state FROM apps a JOIN provisions p ON p.operation_id=a.operation_id")
        .map_err(storage::unavailable)?;
    let app_ops = stmt
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(storage::unavailable)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(storage::unavailable)?;
    let mut active_ports = BTreeSet::new();
    for (op, state) in app_ops {
        let id = Id::try_from(op).map_err(|_| JournalError::Unavailable)?;
        let Some(app_facts) = facts(c, &id)? else {
            return Err(JournalError::Unavailable);
        };
        let active = matches!(state.as_str(), "running" | "succeeded" | "adopted");
        if active {
            let ports = match fullstack_spec(c, &id)? {
                Some(spec) => spec.all_ports(&app_facts),
                None if app_facts.port > 0 => vec![app_facts.port],
                None => Vec::new(),
            };
            for port in ports {
                if !active_ports.insert(port) {
                    return Err(JournalError::Unavailable);
                }
            }
        }
    }
    let mut caddy_stmt = c
        .prepare("SELECT generation_id FROM caddy_generations")
        .map_err(storage::unavailable)?;
    let caddy_ids = caddy_stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(storage::unavailable)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(storage::unavailable)?;
    for raw in caddy_ids {
        let id = Id::try_from(raw).map_err(|_| JournalError::Unavailable)?;
        load_caddy_generation(c, &id)?.ok_or(JournalError::Unavailable)?;
    }

    let invalid_rel: bool = c
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM app_releases r \
                LEFT JOIN provisions p ON p.site_id=r.site_id \
                LEFT JOIN apps a ON a.operation_id=p.operation_id \
                LEFT JOIN captures k ON k.operation_id=r.capture_operation_id \
                WHERE a.operation_id IS NULL OR a.runtime<>r.runtime \
                OR (r.migration_entrypoint IS NOT NULL AND r.capture_operation_id IS NULL) \
                OR (r.capture_operation_id IS NOT NULL AND k.site_id IS NOT r.site_id)) \
             OR EXISTS(SELECT 1 FROM app_lifecycles l \
                LEFT JOIN provisions p ON p.site_id=l.site_id \
                LEFT JOIN apps a ON a.operation_id=p.operation_id \
                WHERE a.operation_id IS NULL)",
            [],
            |row| row.get(0),
        )
        .map_err(storage::unavailable)?;
    if invalid_rel {
        return Err(JournalError::Unavailable);
    }
    let mut rel_stmt = c
        .prepare("SELECT operation_id FROM app_releases")
        .map_err(storage::unavailable)?;
    let rel_ops = rel_stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(storage::unavailable)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(storage::unavailable)?;
    for op in rel_ops {
        let id = Id::try_from(op).map_err(|_| JournalError::Unavailable)?;
        let rel = load_release(c, &id)?.ok_or(JournalError::Unavailable)?;
        if !valid_release_id(&rel.release_id)
            || !valid_health_path(&rel.health_path)
            || rel
                .migration_entrypoint
                .as_deref()
                .is_some_and(|e| !valid_entrypoint(e))
        {
            return Err(JournalError::Unavailable);
        }
        if rel.state == AppReleaseState::Done && !step_is_done(&rel.steps, AppReleaseStep::Health) {
            return Err(JournalError::Unavailable);
        }
        if rel.state == AppReleaseState::RolledBack
            && !step_is_done(&rel.steps, AppReleaseStep::Rollback)
        {
            return Err(JournalError::Unavailable);
        }
    }
    Ok(())
}
