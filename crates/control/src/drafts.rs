//! W828 (D-109): the coordinator's draft inbox, one file per draft in a
//! mode-0700 directory of its state. Drafts are shown data; nothing here
//! reaches the executor. At most `MAX_DRAFTS` live drafts are kept, and a
//! draft is removed once its plan has expired.

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rustiron_contracts::draft::{
    Draft, MAX_DRAFT_PLAN_BYTES, MAX_DRAFTS, PutOutcome, check_draft_plan,
};
use rustiron_contracts::{ErrorCode, Id};

/// A stored draft file is never larger than its plan plus this much.
const MAX_FILE_BYTES: u64 = (MAX_DRAFT_PLAN_BYTES as u64) * 2 + 4096;

/// The bounded inbox; one writer at a time.
pub struct DraftInbox {
    dir: PathBuf,
    lock: Mutex<()>,
}

impl DraftInbox {
    /// Opens `dir`, creating it with mode 0700 when missing.
    pub fn open(dir: &Path) -> Result<Self, ErrorCode> {
        if !dir.exists() {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(dir)
                .map_err(|_| ErrorCode::DependencyUnavailable)?;
        }
        let meta = fs::symlink_metadata(dir).map_err(|_| ErrorCode::DependencyUnavailable)?;
        if !meta.is_dir() || meta.permissions().mode() & 0o077 != 0 {
            return Err(ErrorCode::DependencyUnavailable);
        }
        Ok(Self {
            dir: dir.to_owned(),
            lock: Mutex::new(()),
        })
    }

    /// Keeps one checked plan as a draft, unless it expired or the inbox is full.
    pub fn put(
        &self,
        plan: &[u8],
        agent_id: &Id,
        reason: &str,
        now: u64,
    ) -> Result<(String, PutOutcome), ErrorCode> {
        let (draft_id, expires_at) =
            check_draft_plan(plan).map_err(|_| ErrorCode::InvalidRequest)?;
        let _guard = self
            .lock
            .lock()
            .map_err(|_| ErrorCode::DependencyUnavailable)?;
        if expires_at <= now {
            return Ok((draft_id, PutOutcome::Expired));
        }
        let live = self.live(now)?;
        if live.iter().any(|draft| draft.draft_id == draft_id) {
            return Ok((draft_id, PutOutcome::AlreadyKept));
        }
        if live.len() >= MAX_DRAFTS {
            return Ok((draft_id, PutOutcome::InboxFull));
        }
        let draft = Draft {
            draft_id: draft_id.clone(),
            agent_id: agent_id.clone(),
            reason: reason.to_owned(),
            stored_at: now,
            expires_at,
            plan: String::from_utf8(plan.to_vec()).map_err(|_| ErrorCode::InvalidRequest)?,
        };
        let bytes = serde_json::to_vec(&draft).map_err(|_| ErrorCode::InvalidRequest)?;
        let temporary = self.dir.join(format!(".{draft_id}.tmp"));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&temporary)
            .map_err(|_| ErrorCode::DependencyUnavailable)?;
        if file
            .write_all(&bytes)
            .and_then(|()| file.sync_all())
            .is_err()
        {
            let _ = fs::remove_file(&temporary);
            return Err(ErrorCode::DependencyUnavailable);
        }
        if fs::rename(&temporary, self.dir.join(format!("{draft_id}.json"))).is_err() {
            let _ = fs::remove_file(&temporary);
            return Err(ErrorCode::DependencyUnavailable);
        }
        Ok((draft_id, PutOutcome::Kept))
    }

    /// The drafts that have not expired, newest first.
    pub fn list(&self, now: u64) -> Result<Vec<Draft>, ErrorCode> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| ErrorCode::DependencyUnavailable)?;
        self.live(now)
    }

    /// Reads every well-formed draft, removing expired ones; other files are ignored.
    fn live(&self, now: u64) -> Result<Vec<Draft>, ErrorCode> {
        let mut drafts = Vec::new();
        for entry in fs::read_dir(&self.dir).map_err(|_| ErrorCode::DependencyUnavailable)? {
            let path = entry.map_err(|_| ErrorCode::DependencyUnavailable)?.path();
            let Some(draft) = read_draft(&path) else {
                continue;
            };
            if draft.expires_at <= now {
                // An expired draft leaves the inbox (D-109 point 2).
                let _ = fs::remove_file(&path);
            } else {
                drafts.push(draft);
            }
        }
        drafts.sort_by(|a, b| {
            b.stored_at
                .cmp(&a.stored_at)
                .then(a.draft_id.cmp(&b.draft_id))
        });
        Ok(drafts)
    }
}

/// A draft file whose name, plan, and digest agree; anything else is skipped.
fn read_draft(path: &Path) -> Option<Draft> {
    let name = path.file_name()?.to_str()?.strip_suffix(".json")?;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_FILE_BYTES {
        return None;
    }
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).ok()?);
    file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return None;
    }
    let draft: Draft = serde_json::from_slice(&bytes).ok()?;
    let (digest, expires_at) = check_draft_plan(draft.plan.as_bytes()).ok()?;
    (digest == name && draft.draft_id == name && draft.expires_at == expires_at).then_some(draft)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustiron_contracts::approval::PreparedPlan;
    use serde_json::json;

    fn plan(site: &str, expires_at: u64) -> Vec<u8> {
        let draft = json!({
            "expected_effects": {"changes_files": false, "network_access": false, "sets_quota": true, "traffic_activation": false},
            "expires_at": expires_at, "host_epoch": "epoch_1", "host_id": "host_lab",
            "limitations": ["test"], "plan_id": "plan_d1", "profile_digest": "a".repeat(64),
            "quota_limits": {"block_hard_kib": 1_048_576, "inode_hard": 100_000},
            "requester": "operator", "risk_class": "lab_only", "schema_version": 1,
            "site_id": site, "valid_from": 1000, "verb": "site_quota",
        });
        PreparedPlan::decode(draft.to_string().as_bytes())
            .unwrap()
            .as_bytes()
            .to_vec()
    }

    fn inbox() -> (DraftInbox, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "ri-drafts-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        (DraftInbox::open(&dir).unwrap(), dir)
    }

    #[test]
    fn keeps_once_refuses_when_full_and_drops_expired_drafts() {
        let (inbox, dir) = inbox();
        let agent = Id::try_from("claude_pilot".to_owned()).unwrap();
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let (id, outcome) = inbox
            .put(&plan("site0", 3000), &agent, "why", 1500)
            .unwrap();
        assert_eq!(outcome, PutOutcome::Kept);
        let file = dir.join(format!("{id}.json"));
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            inbox
                .put(&plan("site0", 3000), &agent, "why", 1500)
                .unwrap()
                .1,
            PutOutcome::AlreadyKept
        );
        assert_eq!(
            inbox
                .put(&plan("site0", 1400), &agent, "why", 1500)
                .unwrap()
                .1,
            PutOutcome::Expired
        );
        for n in 1..MAX_DRAFTS {
            assert_eq!(
                inbox
                    .put(&plan(&format!("site{n}"), 3000), &agent, "why", 1500)
                    .unwrap()
                    .1,
                PutOutcome::Kept
            );
        }
        assert_eq!(
            inbox
                .put(&plan("site99", 3000), &agent, "why", 1500)
                .unwrap()
                .1,
            PutOutcome::InboxFull
        );
        let listed = inbox.list(1600).unwrap();
        assert_eq!(listed.len(), MAX_DRAFTS);
        assert!(listed.iter().all(|draft| draft.agent_id == agent
            && check_draft_plan(draft.plan.as_bytes()).map(|(digest, _)| digest)
                == Ok(draft.draft_id.clone())));
        // Once the plans expire, the inbox empties itself and takes new drafts.
        assert!(inbox.list(3000).unwrap().is_empty());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        assert_eq!(
            inbox
                .put(&plan("site99", 4000), &agent, "why", 3000)
                .unwrap()
                .1,
            PutOutcome::Kept
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_tampered_or_stray_file_is_never_listed() {
        let (inbox, dir) = inbox();
        let agent = Id::try_from("agent".to_owned()).unwrap();
        let (id, _) = inbox
            .put(&plan("site0", 3000), &agent, "why", 1500)
            .unwrap();
        fs::write(dir.join("notes.txt"), "x").unwrap();
        let path = dir.join(format!("{id}.json"));
        let mut draft: Draft = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        draft.plan = String::from_utf8(plan("site1", 3000)).unwrap();
        fs::write(&path, serde_json::to_vec(&draft).unwrap()).unwrap();
        assert!(inbox.list(1600).unwrap().is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }
}
