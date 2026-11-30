//! W883 (item 122): restoring a snapshot into a probe or clone sandbox, and its size check.

use super::*;

/// `restic stats --json` in restore-size mode prints one object (restic
/// v0.19.1).
pub(super) const MAX_STATS_BYTES: usize = 512;
/// `restic restore --quiet` prints nothing on success. Anything it prints
/// is bounded and discarded.
pub(super) const MAX_RESTORE_OUTPUT_BYTES: usize = 4 * 1024;
/// The probe fetch's own deadline, inside the unit's longer runtime
/// (`store_network::WRITE_RUNTIME_SECS`), as for the snapshot write.
pub(super) const RESTORE_TIMEOUT: Duration = Duration::from_secs(90);

/// The probe sandbox's writable directory for `probe` (D-031, W373): the
/// journaled name's [`super::super::layout::probe_tmp`], when it is a directory of
/// the calling account and holds no restore target yet. Anything else
/// refuses, before any secret is read.
pub(super) fn probe_sandbox(probe: &str) -> Option<String> {
    let tmp = super::super::layout::probe_tmp(probe)?;
    let uid = rustix::process::getuid().as_raw();
    sandbox_ready(
        Path::new(&tmp),
        uid,
        super::super::layout::PROBE_RESTORE_DIR,
    )
    .then_some(tmp)
}

/// D-078 (W499): the clone fetch's writable directory for a target site
/// account: its [`super::super::layout::clone_tmp`], when it is a directory of the
/// calling account and holds no clone target yet. Anything else refuses,
/// before any secret is read.
pub(super) fn clone_sandbox(account: &str) -> Option<String> {
    let tmp = super::super::layout::clone_tmp(account)?;
    let uid = rustix::process::getuid().as_raw();
    sandbox_ready(
        Path::new(&tmp),
        uid,
        super::super::layout::CLONE_RESTORE_DIR,
    )
    .then_some(tmp)
}

/// `tmp` is a directory (not a link) owned by `uid`, and its restore target
/// `target` does not exist (not even as a dangling link).
pub(super) fn sandbox_ready(tmp: &Path, uid: u32, target: &str) -> bool {
    let owned = fs::lstat(tmp).is_ok_and(|stat| {
        FileType::from_raw_mode(stat.st_mode) == FileType::Directory && stat.st_uid == uid
    });
    owned && matches!(fs::lstat(tmp.join(target)), Err(rustix::io::Errno::NOENT))
}

/// Where one restore writes: a probe sandbox (D-031) or a clone target's
/// own `tmp` (D-078). Each derives its directory from its account name.
#[derive(Clone, Copy)]
pub(crate) enum RestoreInto<'a> {
    /// A journaled probe account.
    Probe(&'a str),
    /// The target site account of a journaled clone.
    Clone(&'a str),
}

impl RestoreInto<'_> {
    /// The ready writable directory and the restore target's name in it.
    fn ready(self) -> Option<(String, &'static str)> {
        match self {
            Self::Probe(probe) => {
                probe_sandbox(probe).map(|tmp| (tmp, super::super::layout::PROBE_RESTORE_DIR))
            }
            Self::Clone(account) => {
                clone_sandbox(account).map(|tmp| (tmp, super::super::layout::CLONE_RESTORE_DIR))
            }
        }
    }
}

/// The fixed `restic stats` of one snapshot's logical restore size.
pub(super) fn stats_arguments(snapshot: &str) -> Option<Vec<String>> {
    Sha256Digest::try_from(snapshot.to_owned()).ok()?;
    Some(vec![
        "stats".to_owned(),
        "--json".to_owned(),
        "--mode".to_owned(),
        "restore-size".to_owned(),
        snapshot.to_owned(),
    ])
}

/// The two counts of a `restic stats --json --mode restore-size` line.
#[derive(Deserialize)]
pub(super) struct RestoreStats {
    total_size: u64,
    total_file_count: u64,
}

/// One stats object; anything else refuses.
pub(super) fn restore_stats(output: &[u8]) -> Option<(u64, u64)> {
    let text = std::str::from_utf8(output).ok()?;
    let line = text.strip_suffix('\n').unwrap_or(text);
    if line.contains('\n') {
        return None;
    }
    let stats: RestoreStats = serde_json::from_str(line).ok()?;
    Some((stats.total_size, stats.total_file_count))
}

/// `restore-size SITE DIGEST SNAPSHOT PROBE` (D-031, W373) and
/// `clone-restore-size SITE DIGEST SNAPSHOT ACCOUNT` (D-078, W499): after
/// the sandbox and repository ID checks, the snapshot's logical restore
/// size and file count. The executor applies its ceilings to them.
pub(crate) fn restore_size(
    site: &str,
    digest: &str,
    snapshot: &str,
    into: RestoreInto<'_>,
) -> Option<(u64, u64)> {
    let arguments = stats_arguments(snapshot)?;
    into.ready()?;
    let session = Session::open(site, digest)?;
    if !session.repository_matches() {
        return None;
    }
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    restore_stats(&session.run(&arguments, MAX_STATS_BYTES)?)
}

/// The fixed `restic restore` of one snapshot into `target`, after the read
/// global arguments: no extended security attributes (each entry takes the
/// sandbox label at creation, W265), no output, no include or exclude of
/// paths, no verify, no delete.
pub(super) fn restore_arguments(snapshot: &str, target: &str) -> Option<Vec<String>> {
    Sha256Digest::try_from(snapshot.to_owned()).ok()?;
    Some(vec![
        "restore".to_owned(),
        "--quiet".to_owned(),
        "--exclude-xattr=security.*".to_owned(),
        format!("--target={target}"),
        snapshot.to_owned(),
    ])
}

/// `restore SITE DIGEST SNAPSHOT PROBE` (D-031, W373) and `clone-restore
/// SITE DIGEST SNAPSHOT ACCOUNT` (D-078, W499): after the sandbox and
/// repository ID checks, the one fixed `restic restore` into
/// `<probe tmp>/restore` or `<target site tmp>/clone`. Only restic exit 0
/// within the deadline passes.
pub(crate) fn restore(
    site: &str,
    digest: &str,
    snapshot: &str,
    into: RestoreInto<'_>,
) -> Option<()> {
    let (tmp, name) = into.ready()?;
    let target = format!("{tmp}/{name}");
    let arguments = restore_arguments(snapshot, &target)?;
    let session = Session::open(site, digest)?;
    if !session.repository_matches() {
        return None;
    }
    let mut restic = session.restic(Access::Read, &arguments);
    restic.env("TMPDIR", &tmp);
    let mut child = session.spawn(&mut restic)?;
    let (status, _) = collect_status(&mut child, MAX_RESTORE_OUTPUT_BYTES, RESTORE_TIMEOUT)?;
    status.success().then_some(())
}
