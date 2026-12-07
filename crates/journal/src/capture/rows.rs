//! W885 (item 123): reading capture rows: find, decode (with their retention evidence and manifest), and validate.

use super::*;

pub(crate) fn find(
    c: &rusqlite::Connection,
    column: &str,
    value: &str,
) -> Result<Option<Capture>, JournalError> {
    let sql = match column {
        "operation_id" => {
            "SELECT captures.*, capture_methods.method, capture_retention.retention_days, capture_extent.files, capture_extent.bytes, capture_manifest.manifest_sha256, capture_manifest.entries, capture_manifest.regular_bytes, capture_manifest.truncated, capture_consistency.label, capture_consistency.reason, capture_freeze.held, capture_freeze.operation_id IS NOT NULL, capture_backup_policy.digest, capture_unclaimed.snapshot_id FROM captures LEFT JOIN capture_methods USING(operation_id) LEFT JOIN capture_retention USING(operation_id) LEFT JOIN capture_extent USING(operation_id) LEFT JOIN capture_manifest USING(operation_id) LEFT JOIN capture_consistency USING(operation_id) LEFT JOIN capture_freeze USING(operation_id) LEFT JOIN capture_backup_policy USING(operation_id) LEFT JOIN capture_unclaimed USING(operation_id) WHERE captures.operation_id=?1"
        }
        _ => {
            "SELECT captures.*, capture_methods.method, capture_retention.retention_days, capture_extent.files, capture_extent.bytes, capture_manifest.manifest_sha256, capture_manifest.entries, capture_manifest.regular_bytes, capture_manifest.truncated, capture_consistency.label, capture_consistency.reason, capture_freeze.held, capture_freeze.operation_id IS NOT NULL, capture_backup_policy.digest, capture_unclaimed.snapshot_id FROM captures LEFT JOIN capture_methods USING(operation_id) LEFT JOIN capture_retention USING(operation_id) LEFT JOIN capture_extent USING(operation_id) LEFT JOIN capture_manifest USING(operation_id) LEFT JOIN capture_consistency USING(operation_id) LEFT JOIN capture_freeze USING(operation_id) LEFT JOIN capture_backup_policy USING(operation_id) LEFT JOIN capture_unclaimed USING(operation_id) WHERE captures.idempotency_key=?1"
        }
    };
    let Some(mut capture) = c
        .query_row(sql, [value], decode)
        .optional()
        .map_err(storage::unavailable)?
        .transpose()?
    else {
        return Ok(None);
    };
    load_v18(c, &mut capture)?;
    Ok(Some(capture))
}

pub(super) fn decode(row: &Row<'_>) -> rusqlite::Result<Result<Capture, JournalError>> {
    let text = |i: usize| row.get::<_, String>(i);
    let time = |i: usize| row.get::<_, i64>(i);
    let (op, key, grant, nonce, plan, gd, host, epoch, site) = (
        text(0)?,
        text(1)?,
        text(2)?,
        text(3)?,
        text(4)?,
        text(5)?,
        text(6)?,
        text(7)?,
        text(8)?,
    );
    let (expires, started, state) = (time(9)?, time(10)?, text(11)?);
    let snapshot: Option<String> = row.get(12)?;
    let finished: Option<i64> = row.get(13)?;
    let method: Option<String> = row.get(14)?;
    let retention_days: Option<i64> = row.get(15)?;
    let files: Option<i64> = row.get(16)?;
    let bytes: Option<i64> = row.get(17)?;
    let manifest_sha256: Option<String> = row.get(18)?;
    let manifest_entries: Option<i64> = row.get(19)?;
    let manifest_bytes: Option<i64> = row.get(20)?;
    let manifest_truncated: Option<i64> = row.get(21)?;
    let label: Option<String> = row.get(22)?;
    let reason: Option<String> = row.get(23)?;
    let held: Option<i64> = row.get(24)?;
    let frozen: bool = row.get(25)?;
    let backup_policy_digest: Option<String> = row.get(26)?;
    let unclaimed: Option<String> = row.get(27)?;
    let ts = |v: i64| {
        u64::try_from(v)
            .ok()
            .and_then(|v| Timestamp::try_from(v).ok())
            .ok_or(JournalError::Unavailable)
    };
    let id = |v: String| Id::try_from(v).map_err(|_| JournalError::Unavailable);
    let digest = |v: String| Sha256Digest::try_from(v).map_err(|_| JournalError::Unavailable);
    Ok((|| {
        Ok(Capture {
            intent: CaptureIntent {
                operation_id: id(op)?,
                idempotency_key: id(key)?,
                grant_id: id(grant)?,
                nonce: id(nonce)?,
                plan_digest: digest(plan)?,
                grant_digest: digest(gd)?,
                host_id: id(host)?,
                host_epoch: id(epoch)?,
                site_id: SiteId::try_from(site).map_err(|_| JournalError::Unavailable)?,
                expires_at: ts(expires)?,
            },
            started_at: ts(started)?,
            state: match state.as_str() {
                "running" => CaptureState::Running,
                "succeeded" => CaptureState::Succeeded,
                "failed" => CaptureState::Failed,
                _ => return Err(JournalError::Unavailable),
            },
            snapshot_id: snapshot,
            backup_policy_digest: backup_policy_digest.map(digest).transpose()?,
            finished_at: finished.map(ts).transpose()?,
            method: match (frozen, method.as_deref()) {
                (true, None) => Some(CaptureMethod::SiteFilesDbFrozenV1),
                (true, Some(_)) => return Err(JournalError::Unavailable),
                (false, None) => None,
                (false, Some("site_files_db_v1")) => Some(CaptureMethod::SiteFilesDbV1),
                _ => return Err(JournalError::Unavailable),
            },
            retention_days: match retention_days {
                None => None,
                Some(days) => {
                    let days = u32::try_from(days).map_err(|_| JournalError::Unavailable)?;
                    if !(1..=3650).contains(&days) {
                        return Err(JournalError::Unavailable);
                    }
                    Some(days)
                }
            },
            files: match (files, bytes) {
                (None, None) => None,
                (Some(files), Some(_)) => {
                    Some(u64::try_from(files).map_err(|_| JournalError::Unavailable)?)
                }
                _ => return Err(JournalError::Unavailable),
            },
            bytes: match (files, bytes) {
                (None, None) => None,
                (Some(_), Some(bytes)) => {
                    Some(u64::try_from(bytes).map_err(|_| JournalError::Unavailable)?)
                }
                _ => return Err(JournalError::Unavailable),
            },
            manifest: match (
                manifest_sha256,
                manifest_entries,
                manifest_bytes,
                manifest_truncated,
            ) {
                (None, None, None, None) => None,
                (Some(sha256), Some(entries), Some(regular_bytes), Some(truncated)) => {
                    let m = CaptureManifest {
                        sha256,
                        entries: u64::try_from(entries).map_err(|_| JournalError::Unavailable)?,
                        regular_bytes: u64::try_from(regular_bytes)
                            .map_err(|_| JournalError::Unavailable)?,
                        truncated: match truncated {
                            0 => false,
                            1 => true,
                            _ => return Err(JournalError::Unavailable),
                        },
                    };
                    if !m.valid() {
                        return Err(JournalError::Unavailable);
                    }
                    Some(m)
                }
                _ => return Err(JournalError::Unavailable),
            },
            consistency: match (label.as_deref(), reason.as_deref()) {
                (None, None) if frozen && held == Some(0) => Some(CaptureConsistency::Unmatched(
                    UnmatchedReason::FreezeNotHeld,
                )),
                _ if frozen && held == Some(0) => return Err(JournalError::Unavailable),
                (None, None) if frozen && held == Some(1) => return Err(JournalError::Unavailable),
                (None, None) => None,
                (Some("matched"), None) => Some(CaptureConsistency::Matched),
                (Some("unmatched"), Some("database_changed")) => Some(
                    CaptureConsistency::Unmatched(UnmatchedReason::DatabaseChanged),
                ),
                (Some("unmatched"), Some("marker_unavailable")) => Some(
                    CaptureConsistency::Unmatched(UnmatchedReason::MarkerUnavailable),
                ),
                _ => return Err(JournalError::Unavailable),
            },
            unclaimed_snapshot_id: match unclaimed {
                None => None,
                Some(id) if state == "failed" && lower_hex64(&id) => Some(id),
                Some(_) => return Err(JournalError::Unavailable),
            },
            retention_evidence: None,
            refusal: None,
        })
    })())
}

/// Opening refuses captures whose rows contradict their state or identity.
pub(crate) fn validate(
    c: &rusqlite::Connection,
    host: &Id,
    epoch: &Id,
) -> Result<(), JournalError> {
    let broken: bool = c
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM captures WHERE host_id<>?1 OR host_epoch<>?2 \
             OR (state='succeeded' AND (snapshot_id IS NULL OR finished_at IS NULL)) \
             OR (state='failed' AND (snapshot_id IS NOT NULL OR finished_at IS NULL)) \
             OR (state='running' AND (snapshot_id IS NOT NULL OR finished_at IS NOT NULL)))",
            params![host.as_str(), epoch.as_str()],
            |row| row.get(0),
        )
        .map_err(storage::unavailable)?;
    if broken {
        return Err(JournalError::Unavailable);
    }
    let orphaned: bool = c
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM capture_methods m LEFT JOIN captures c USING(operation_id) WHERE c.operation_id IS NULL) \
             OR EXISTS(SELECT 1 FROM capture_retention r LEFT JOIN captures c USING(operation_id) WHERE c.operation_id IS NULL) \
             OR EXISTS(SELECT 1 FROM capture_backup_policy b LEFT JOIN captures c USING(operation_id) WHERE c.operation_id IS NULL) \
             OR EXISTS(SELECT 1 FROM capture_extent e LEFT JOIN captures c USING(operation_id) WHERE c.operation_id IS NULL) \
             OR EXISTS(SELECT 1 FROM capture_manifest x LEFT JOIN captures c USING(operation_id) WHERE c.operation_id IS NULL OR c.state<>'succeeded') \
             OR EXISTS(SELECT 1 FROM capture_consistency k LEFT JOIN captures c USING(operation_id) WHERE c.operation_id IS NULL OR c.state<>'succeeded') \
             OR EXISTS(SELECT 1 FROM capture_unclaimed u LEFT JOIN captures c USING(operation_id) WHERE c.operation_id IS NULL OR c.state<>'failed') \
             OR EXISTS(SELECT 1 FROM capture_freeze f LEFT JOIN captures c USING(operation_id) WHERE c.operation_id IS NULL \
                OR EXISTS(SELECT 1 FROM capture_methods m WHERE m.operation_id=f.operation_id) \
                OR (c.state='succeeded' AND f.held IS NULL) OR (c.state<>'succeeded' AND f.held IS NOT NULL) \
                OR (f.held=0) = EXISTS(SELECT 1 FROM capture_consistency k WHERE k.operation_id=f.operation_id AND c.state='succeeded'))",
            [],
            |row| row.get(0),
        )
        .map_err(storage::unavailable)?;
    if orphaned {
        return Err(JournalError::Unavailable);
    }
    // W391 (v18): a refusal code only on a failed capture without an
    // unclaimed snapshot; lock checks only on a succeeded capture, with
    // exactly `objects` rows at positions 0 to objects-1 and exactly one
    // snapshot object that names the capture's snapshot.
    let contradicted: bool = c
        .query_row(
            "WITH ret AS ( \
                SELECT operation_id, count(*) AS cnt, max(position) AS max_pos, \
                       sum(kind='snapshot') AS snap_cnt, \
                       max(CASE WHEN kind='snapshot' THEN object_id END) AS snap_obj \
                FROM capture_object_retention GROUP BY operation_id \
             ) \
             SELECT EXISTS(SELECT 1 FROM capture_refusals r LEFT JOIN captures c USING(operation_id) WHERE c.operation_id IS NULL OR c.state<>'failed' \
                OR EXISTS(SELECT 1 FROM capture_unclaimed u WHERE u.operation_id=r.operation_id)) \
             OR EXISTS(SELECT 1 FROM capture_lock_checks k LEFT JOIN captures c USING(operation_id) LEFT JOIN ret USING(operation_id) \
                WHERE c.operation_id IS NULL OR c.state<>'succeeded' \
                OR COALESCE(ret.cnt, 0)<>k.objects \
                OR ret.max_pos IS NOT k.objects-1 \
                OR COALESCE(ret.snap_cnt, 0)<>1 \
                OR ret.snap_obj IS NOT c.snapshot_id) \
             OR EXISTS(SELECT 1 FROM ret LEFT JOIN capture_lock_checks k USING(operation_id) WHERE k.operation_id IS NULL)",
            [],
            |row| row.get(0),
        )
        .map_err(storage::unavailable)?;
    if contradicted {
        return Err(JournalError::Unavailable);
    }
    Ok(())
}
