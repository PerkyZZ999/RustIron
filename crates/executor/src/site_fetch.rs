//! Shared scratch cleanup, job names, and dump import for site fetch workflows.

use std::path::PathBuf;

use rustiron_contracts::approval::SiteId;
use rustix::fs::{self, AtFlags, FileType};

use crate::{
    ExecutorError, files, import,
    layout::{APP_MARIADB_DUMP_FILE, CAPTURE_DUMP_FILE, CLONE_RESTORE_DIR},
    provision::{self, SiteLayout},
};

const IMPORT_DIR: &str = "import";
/// The fetched tree and the import folder in the site's `tmp`.
const FETCH_FOLDERS: [&str; 2] = [CLONE_RESTORE_DIR, IMPORT_DIR];

/// Removes `FETCH_FOLDERS` from the site's `tmp` as the site.
pub(crate) fn clear_fetch(layout: &SiteLayout, level: &str) -> Result<(), ExecutorError> {
    let tmp = layout.root.join("tmp");
    let mut args = provision::unpack_properties(&layout.account, level, provision::path_str(&tmp)?);
    args.extend(["--", "/usr/bin/rm", "-rf", "--one-file-system", "--"].map(String::from));
    for folder in FETCH_FOLDERS {
        args.push(provision::path_str(&tmp.join(folder))?.to_owned());
    }
    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    provision::run("/usr/bin/systemd-run", &borrowed)
}

/// A site job's unit name: `rustiron-<kind>-<account>-<step>-<random>`.
pub(crate) fn unit_name(
    kind: &str,
    layout: &SiteLayout,
    step: &str,
) -> Result<String, ExecutorError> {
    let suffix = crate::generation::random_hex_n::<4>()?;
    Ok(format!(
        "rustiron-{kind}-{}-{step}-{suffix}",
        layout.account
    ))
}

/// The captured database and its source site.
#[derive(Clone, Copy)]
pub(crate) enum FetchedDump<'a> {
    WordPress,
    Clone { source: &'a SiteId, target_uid: u32 },
    AppMariadb,
}

impl FetchedDump<'_> {
    fn path(self, layout: &SiteLayout) -> Result<PathBuf, ExecutorError> {
        let (captured_root, filename) = match self {
            Self::WordPress => (layout.root.clone(), CAPTURE_DUMP_FILE),
            Self::Clone { source, .. } => (SiteLayout::derive(source).root, CAPTURE_DUMP_FILE),
            Self::AppMariadb => (layout.root.clone(), APP_MARIADB_DUMP_FILE),
        };
        Ok(layout
            .root
            .join("tmp")
            .join(CLONE_RESTORE_DIR)
            .join(provision::path_str(&captured_root)?.trim_start_matches('/'))
            .join("tmp")
            .join(filename))
    }

    fn invalid_dump(self) -> ExecutorError {
        if !matches!(self, Self::Clone { .. }) {
            eprintln!(
                "{}",
                serde_json::json!({"scope": "site_update", "step_failure": "fetched dump"})
            );
        }
        ExecutorError::StepFailed
    }
}

/// Moves the captured SQL into the site's import directory and imports it
/// as that site's database user.
pub(crate) fn import_fetched_dump(
    layout: &SiteLayout,
    level: &str,
    source: FetchedDump<'_>,
) -> Result<(), ExecutorError> {
    let fetched_dump = source.path(layout)?;
    let uid = match source {
        FetchedDump::Clone { target_uid, .. } => target_uid,
        _ => import::site_uid(layout)?,
    };
    let tmp = layout.root.join("tmp");
    let import = tmp.join(IMPORT_DIR);
    for command in [
        vec![
            "/usr/bin/mkdir".to_owned(),
            "--mode=0700".to_owned(),
            "--".to_owned(),
            provision::path_str(&import)?.to_owned(),
        ],
        vec![
            "/usr/bin/mv".to_owned(),
            "--no-clobber".to_owned(),
            "--no-target-directory".to_owned(),
            "--".to_owned(),
            provision::path_str(&fetched_dump)?.to_owned(),
            provision::path_str(&import.join(CAPTURE_DUMP_FILE))?.to_owned(),
        ],
    ] {
        let mut args =
            provision::unpack_properties(&layout.account, level, provision::path_str(&tmp)?);
        args.push("--".to_owned());
        args.extend(command);
        let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
        provision::run("/usr/bin/systemd-run", &borrowed)?;
    }
    let folder = files::open_child_directory(
        &files::open_traversable_directory(&tmp, uid)?,
        IMPORT_DIR,
        uid,
    )?;
    let stat = fs::statat(&folder, CAPTURE_DUMP_FILE, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|_| source.invalid_dump())?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || stat.st_nlink != 1
        || stat.st_uid != uid
        || stat.st_size <= 0
    {
        return Err(source.invalid_dump());
    }
    import::import_dump(layout, stat.st_size as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn site_job_names_keep_the_workflow_account_and_step() {
        let layout = SiteLayout::derive(&SiteId::try_from("fixture".to_owned()).unwrap());
        for (kind, step) in [("clone", "tree"), ("restore", "size"), ("update", "fetch")] {
            let name = unit_name(kind, &layout, step).unwrap();
            let prefix = format!("rustiron-{kind}-rs_fixture-{step}-");
            let suffix = name.strip_prefix(&prefix).expect("fixed prefix");
            assert_eq!(suffix.len(), 8);
            assert!(
                suffix
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            );
        }
    }

    #[test]
    fn dump_paths_use_the_capture_source_inside_the_target_scratch_directory() {
        let target = SiteLayout::derive(&SiteId::try_from("target".to_owned()).unwrap());
        let source = SiteId::try_from("source".to_owned()).unwrap();
        for (kind, relative) in [
            (
                FetchedDump::WordPress,
                "srv/sites/rs_target/tmp/rustiron-capture.sql",
            ),
            (
                FetchedDump::Clone {
                    source: &source,
                    target_uid: 1000,
                },
                "srv/sites/rs_source/tmp/rustiron-capture.sql",
            ),
            (
                FetchedDump::AppMariadb,
                "srv/sites/rs_target/tmp/rustiron-app-mariadb.sql",
            ),
        ] {
            assert_eq!(
                kind.path(&target).unwrap(),
                target.root.join("tmp/clone").join(relative)
            );
        }
    }
}
