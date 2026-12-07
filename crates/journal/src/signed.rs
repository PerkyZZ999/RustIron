//! W396 (journal v20, D-045): the exact canonical plan and grant bytes of
//! each admission, with the signer facts the executor verified.
//!
//! The executor stages one [`SignedAdmission`] before it records an intent.
//! The record call writes it in the same transaction as the new intent, and
//! only when the intent is new. The journal checks that the plan bytes hash
//! to the intent's plan digest (with the `rustiron/plan/v1` framing) and that
//! the grant bytes hash to its grant digest; otherwise the record is refused.
//!
//! Objects are stored once by SHA-256, so the runs of one standing capture
//! grant share their plan and grant. An object over [`MAX_OBJECT_BYTES`] is
//! not kept; its link row still names its digest and length. The detached
//! signature, keys and secrets are never stored here.

use std::collections::HashMap;

use rusqlite::{Transaction, params};
use rustiron_contracts::{CanonicalObject, Id, Timestamp, approval::Sha256Digest};
use sha2::{Digest, Sha256};

use crate::{FixtureJournal, JournalError, storage};

/// The largest canonical object the journal keeps, in bytes.
pub const MAX_OBJECT_BYTES: usize = 8192;
/// The only verification result a row can state: the executor records a
/// row only after `ssh-keygen -Y verify` accepted the grant signature.
pub const VERIFICATION: &str = "sshsig_verified";
/// The SSHSIG namespace of plan and grant signatures.
pub const NAMESPACE: &str = "rustiron-plan-v1";

/// The verified signed inputs of one admission, built by the executor after
/// the signature check.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedAdmission {
    /// The complete canonical plan bytes.
    pub plan: Vec<u8>,
    /// The complete canonical grant bytes that the signature covers.
    pub grant: Vec<u8>,
    /// The enrolled issuer principal the signature verified against.
    pub issuer: Id,
    /// The enrolled signer-policy epoch the grant is bound to.
    pub signer_policy_epoch: Id,
}

/// The digests a staged admission must match: the intent's plan and grant
/// digests.
pub(crate) struct Expected<'a> {
    pub plan_digest: &'a Sha256Digest,
    pub grant_digest: &'a Sha256Digest,
}

/// A staged admission that passed its digest checks.
pub(crate) struct Checked {
    signed: SignedAdmission,
    plan_sha256: String,
    grant_sha256: String,
}

const HEX_LUT: &[u8; 16] = b"0123456789abcdef";

fn hex_32(bytes: [u8; 32]) -> [u8; 64] {
    let mut out = [0_u8; 64];
    for (i, byte) in bytes.into_iter().enumerate() {
        out[i * 2] = HEX_LUT[(byte >> 4) as usize];
        out[i * 2 + 1] = HEX_LUT[(byte & 0x0f) as usize];
    }
    out
}

fn hex_32_string(bytes: [u8; 32]) -> String {
    let buf = hex_32(bytes);
    String::from_utf8(buf.to_vec()).unwrap_or_default()
}

/// SHA-256 of `bytes`, lowercase hex.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex_32_string(Sha256::digest(bytes).into())
}

/// The bytes are one canonical object, unchanged by canonicalization.
fn canonical(bytes: &[u8]) -> Option<CanonicalObject> {
    CanonicalObject::decode(bytes)
        .ok()
        .filter(|object| object.as_bytes() == bytes)
}

/// Whether `plan` hashes to `digest` with the plan domain framing.
pub(crate) fn plan_matches(plan: &[u8], digest: &str) -> bool {
    canonical(plan).is_some_and(|object| hex_32(object.plan_domain_digest()) == digest.as_bytes())
}

impl SignedAdmission {
    fn check(self, expected: &Expected<'_>) -> Result<Checked, JournalError> {
        let grant_sha256 = sha256_hex(&self.grant);
        if !plan_matches(&self.plan, expected.plan_digest.as_str())
            || canonical(&self.grant).is_none()
            || grant_sha256 != expected.grant_digest.as_str()
        {
            return Err(JournalError::Conflict);
        }
        Ok(Checked {
            plan_sha256: sha256_hex(&self.plan),
            grant_sha256,
            signed: self,
        })
    }
}

impl FixtureJournal {
    /// Stages the signed inputs of the next admission. The next record call
    /// takes them, whatever its result; a call that records a new intent
    /// stores them in the same transaction.
    pub fn stage_signed(&mut self, signed: SignedAdmission) {
        self.staged = Some(signed);
    }

    /// Drops a staged admission that no record call took.
    pub fn clear_signed(&mut self) {
        self.staged = None;
    }

    /// Takes the staged admission and checks it against the intent digests
    /// before the record transaction begins.
    pub(crate) fn take_signed(
        &mut self,
        expected: &Expected<'_>,
    ) -> Result<Option<Checked>, JournalError> {
        self.staged
            .take()
            .map(|signed| signed.check(expected))
            .transpose()
    }
}

impl FixtureJournal {
    /// [`take_signed`](Self::take_signed), then the intent's host and epoch:
    /// another host or epoch is `Conflict`, after the staged admission is
    /// taken, as every record call did inline.
    pub(crate) fn take_signed_for_host(
        &mut self,
        expected: &Expected<'_>,
        host_id: &Id,
        host_epoch: &Id,
    ) -> Result<Option<Checked>, JournalError> {
        let signed = self.take_signed(expected)?;
        if *host_id != self.host_id || *host_epoch != self.host_epoch {
            return Err(JournalError::Conflict);
        }
        Ok(signed)
    }
}

/// The row an admission finds first by its operation id, then by its
/// idempotency key, through the module's own `select`.
pub(crate) fn by_operation_or_key<T>(
    operation_id: &str,
    idempotency_key: &str,
    mut select: impl FnMut(&str, &str) -> Result<Option<T>, JournalError>,
) -> Result<Option<T>, JournalError> {
    match select("operation_id=?1", operation_id)? {
        Some(row) => Ok(Some(row)),
        None => select("idempotency_key=?1", idempotency_key),
    }
}

/// Inserts the link row and each object within the bound that is not
/// already stored. Called only for a new intent.
pub(crate) fn insert(
    transaction: &Transaction<'_>,
    operation_id: &Id,
    checked: Option<&Checked>,
    now: Timestamp,
) -> Result<(), JournalError> {
    let Some(checked) = checked else {
        return Ok(());
    };
    let signed = &checked.signed;
    for (sha256, bytes) in [
        (&checked.plan_sha256, &signed.plan),
        (&checked.grant_sha256, &signed.grant),
    ] {
        if bytes.len() > MAX_OBJECT_BYTES {
            continue;
        }
        let text = std::str::from_utf8(bytes).map_err(storage::unavailable)?;
        transaction
            .execute(
                "INSERT OR IGNORE INTO signed_objects(sha256,canonical) VALUES(?1,?2)",
                params![sha256, text],
            )
            .map_err(storage::unavailable)?;
    }
    transaction
        .execute(
            "INSERT INTO admission_signatures VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                operation_id.as_str(),
                checked.plan_sha256,
                signed.plan.len(),
                checked.grant_sha256,
                signed.grant.len(),
                signed.issuer.as_str(),
                signed.signer_policy_epoch.as_str(),
                VERIFICATION,
            ],
        )
        .map_err(storage::unavailable)?;
    // W836: when it was admitted, by the journal's checked clock.
    transaction
        .execute(
            "INSERT INTO admission_times VALUES(?1,?2)",
            params![operation_id.as_str(), now.get()],
        )
        .map_err(storage::unavailable)?;
    Ok(())
}

/// Every admission with its recorded digests, as one row source.
pub(crate) const INTENTS: &str = "SELECT operation_id, plan_digest, grant_digest, 'operation' AS source FROM operations \
     UNION ALL SELECT operation_id, plan_digest, grant_digest, 'provision' FROM provisions WHERE state<>'adopted' \
     UNION ALL SELECT operation_id, plan_digest, grant_digest, 'capture' FROM captures \
     UNION ALL SELECT operation_id, plan_digest, grant_digest, 'probe' FROM restore_probes \
     UNION ALL SELECT operation_id, plan_digest, grant_digest, 'readoption' FROM readoptions \
     UNION ALL SELECT operation_id, plan_digest, grant_digest, 'scrub' FROM import_scrubs WHERE origin='signed' \
     UNION ALL SELECT operation_id, plan_digest, grant_digest, 'certificate' FROM certificates \
     UNION ALL SELECT operation_id, plan_digest, grant_digest, 'retirement' FROM retirements \
     UNION ALL SELECT operation_id, plan_digest, grant_digest, 'update' FROM updates \
     UNION ALL SELECT operation_id, plan_digest, grant_digest, 'deletion' FROM deletions \
     UNION ALL SELECT operation_id, plan_digest, grant_digest, 'quota_change' FROM quota_changes \
     UNION ALL SELECT operation_id, plan_digest, grant_digest, 'clone_scrub' FROM clone_scrub_grants \
     UNION ALL SELECT operation_id, plan_digest, grant_digest, 'site_restore' FROM site_restores \
     UNION ALL SELECT operation_id, plan_digest, grant_digest, 'dns_import' FROM dns_imports \
     UNION ALL SELECT operation_id, plan_digest, grant_digest, 'dns_change' FROM dns_changes \
     UNION ALL SELECT operation_id, plan_digest, grant_digest, 'app_release' FROM app_releases \
     UNION ALL SELECT operation_id, plan_digest, grant_digest, 'app_lifecycle' FROM app_lifecycles \
     UNION ALL SELECT operation_id, plan_digest, grant_digest, 'credential_rotation' FROM credential_rotations";

/// On open: each link row names one recorded intent with the same grant
/// digest; each object hashes to its key, is a canonical object and is
/// named by a link row; each kept plan hashes to its intent's plan digest.
/// Verified in three linear passes so each unique object is canonicalized
/// once and `admission_signatures` and `INTENTS` are scanned once each.
pub(crate) fn validate(c: &rusqlite::Connection) -> Result<(), JournalError> {
    struct CheckedObject {
        byte_len: usize,
        plan_domain_hex: [u8; 64],
        used: bool,
    }

    let u = storage::unavailable;
    // Pass 1: verify every stored canonical object once (plain SHA-256 + RFC 8785).
    let mut objects_by_sha: HashMap<String, CheckedObject> = HashMap::new();
    {
        let mut stmt = c
            .prepare("SELECT sha256, canonical FROM signed_objects")
            .map_err(u)?;
        let mut rows = stmt.query([]).map_err(u)?;
        while let Some(row) = rows.next().map_err(u)? {
            let sha256 = row
                .get_ref(0)
                .map_err(storage::unavailable)?
                .as_str()
                .map_err(storage::unavailable)?;
            let text = row
                .get_ref(1)
                .map_err(storage::unavailable)?
                .as_str()
                .map_err(storage::unavailable)?;
            let raw = text.as_bytes();
            let plain_hex = hex_32(Sha256::digest(raw).into());
            if plain_hex != sha256.as_bytes() {
                return Err(JournalError::Unavailable);
            }
            let Some(object) = canonical(raw) else {
                return Err(JournalError::Unavailable);
            };
            objects_by_sha.insert(
                sha256.to_owned(),
                CheckedObject {
                    byte_len: raw.len(),
                    plan_domain_hex: hex_32(object.plan_domain_digest()),
                    used: false,
                },
            );
        }
    }
    // Pass 2: collect every admission intent once, preserving duplicate counts
    // on `(operation_id, grant_digest)` so `count(*) == 1` stays exact.
    enum IntentSlot {
        One {
            plan_digest: String,
            grant_digest: String,
        },
        Many(Vec<(String, String)>),
    }
    let mut intents: HashMap<String, IntentSlot> = HashMap::new();
    {
        let mut stmt = c
            .prepare(&format!(
                "SELECT operation_id, plan_digest, grant_digest FROM ({INTENTS})"
            ))
            .map_err(u)?;
        let mut rows = stmt.query([]).map_err(u)?;
        while let Some(row) = rows.next().map_err(u)? {
            let op_id: String = row.get(0).map_err(u)?;
            let plan_digest: String = row.get(1).map_err(u)?;
            let grant_digest: String = row.get(2).map_err(u)?;
            match intents.get_mut(&op_id) {
                None => {
                    intents.insert(
                        op_id,
                        IntentSlot::One {
                            plan_digest,
                            grant_digest,
                        },
                    );
                }
                Some(slot) => match slot {
                    IntentSlot::One {
                        plan_digest: prev_p,
                        grant_digest: prev_g,
                    } => {
                        let list = vec![
                            (std::mem::take(prev_p), std::mem::take(prev_g)),
                            (plan_digest, grant_digest),
                        ];
                        *slot = IntentSlot::Many(list);
                    }
                    IntentSlot::Many(list) => list.push((plan_digest, grant_digest)),
                },
            }
        }
    }
    // Pass 3: check every `admission_signatures` link row against intents and objects.
    {
        let mut stmt = c
            .prepare(
                "SELECT operation_id, plan_sha256, plan_bytes, grant_sha256, grant_bytes \
                 FROM admission_signatures",
            )
            .map_err(u)?;
        let mut rows = stmt.query([]).map_err(u)?;
        while let Some(row) = rows.next().map_err(u)? {
            let op_id = row
                .get_ref(0)
                .map_err(storage::unavailable)?
                .as_str()
                .map_err(storage::unavailable)?;
            let plan_sha = row
                .get_ref(1)
                .map_err(storage::unavailable)?
                .as_str()
                .map_err(storage::unavailable)?;
            let plan_bytes =
                usize::try_from(row.get::<_, i64>(2).map_err(u)?).map_err(storage::unavailable)?;
            let grant_sha = row
                .get_ref(3)
                .map_err(storage::unavailable)?
                .as_str()
                .map_err(storage::unavailable)?;
            let grant_bytes =
                usize::try_from(row.get::<_, i64>(4).map_err(u)?).map_err(storage::unavailable)?;
            let Some(slot) = intents.get(op_id) else {
                return Err(JournalError::Unavailable);
            };
            let matched_plan_digest = match slot {
                IntentSlot::One {
                    plan_digest,
                    grant_digest,
                } if grant_digest == grant_sha => Some(plan_digest.as_str()),
                IntentSlot::One { .. } => return Err(JournalError::Unavailable),
                IntentSlot::Many(list) => {
                    let mut found = None;
                    let mut count = 0_usize;
                    for (pd, gd) in list {
                        if gd == grant_sha {
                            count += 1;
                            found = Some(pd.as_str());
                        }
                    }
                    if count != 1 {
                        return Err(JournalError::Unavailable);
                    }
                    found
                }
            };
            let Some(intent_plan_digest) = matched_plan_digest else {
                return Err(JournalError::Unavailable);
            };
            if let Some(obj) = objects_by_sha.get_mut(plan_sha) {
                if obj.byte_len != plan_bytes
                    || obj.plan_domain_hex != intent_plan_digest.as_bytes()
                {
                    return Err(JournalError::Unavailable);
                }
                obj.used = true;
            }
            if let Some(obj) = objects_by_sha.get_mut(grant_sha) {
                if obj.byte_len != grant_bytes {
                    return Err(JournalError::Unavailable);
                }
                obj.used = true;
            }
        }
    }
    if objects_by_sha.values().any(|obj| !obj.used) {
        return Err(JournalError::Unavailable);
    }
    Ok(())
}
