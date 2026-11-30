#[test]
fn output_dir_is_relabelled_only_when_created() {
    let parent = std::env::temp_dir().join(format!("ri-out-{}", std::process::id()));
    std::fs::create_dir_all(&parent).unwrap();
    let owner = rustix::process::getuid().as_raw();
    for expected in [
        vec![parent.join("out").to_str().unwrap().to_owned()],
        vec![],
    ] {
        let mut seen = Vec::new();
        super::ensure_output_dir_in(&parent, owner, "out", |path| {
            seen.push(path.to_owned());
            Ok(())
        })
        .unwrap();
        assert_eq!(seen, expected);
    }
    std::fs::remove_dir_all(&parent).unwrap();
}

use super::{CaptureOutcome, capture_steps, find_steps};
use crate::ExecutorError;
use rustiron_journal::{CaptureConsistency, UnmatchedReason};

const ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const MARKER: &str = "rs_blog.wp_posts\t1234\nrs_blog.wp_options\t99\n";

fn summary() -> String {
    format!(
        "{{\"message_type\":\"status\"}}\n{{\"message_type\":\"summary\",\"snapshot_id\":\"{ID}\",\"total_files_processed\":3,\"total_bytes_processed\":9}}\n"
    )
}

fn lock_pass() -> Result<String, ExecutorError> {
    Ok(format!("{}\n", crate::manifest::lock::pass_line(30)))
}

/// Runs the capture with `answer(step)` for each unit, recording steps;
/// the retention-lock checks pass.
fn capture_with(
    answer: impl Fn(&str) -> Result<String, ExecutorError>,
    removed: Result<(), ExecutorError>,
) -> (CaptureOutcome, Vec<String>) {
    capture_locked(|_| lock_pass(), answer, removed)
}

/// As `capture_with`, with `lock(n)` answering the n-th lock check.
fn capture_locked(
    lock: impl Fn(usize) -> Result<String, ExecutorError>,
    answer: impl Fn(&str) -> Result<String, ExecutorError>,
    removed: Result<(), ExecutorError>,
) -> (CaptureOutcome, Vec<String>) {
    let mut steps = Vec::new();
    let mut locks = 0;
    let outcome = capture_steps(
        "/srv/sites/blog",
        "rs_blog",
        "op_test",
        |phase, _| {
            let step = phase.name();
            steps.push(step.to_owned());
            if step == "lock" {
                locks += 1;
                return lock(locks);
            }
            answer(step)
        },
        || removed,
    );
    (outcome, steps)
}

#[test]
fn a_lock_not_verified_before_the_capture_refuses_without_a_dump() {
    for answer in [
        Err(ExecutorError::StepFailed),
        Ok(String::new()),
        Ok("{\"lock\":\"GOVERNANCE\",\"days\":30}\n".to_owned()),
        Ok(format!(
            "{}\n",
            crate::manifest::lock::pass_line(crate::manifest::lock::MIN_DAYS - 1)
        )),
    ] {
        let (outcome, steps) = capture_locked(|_| answer.clone(), |_| Ok(String::new()), Ok(()));
        assert_eq!(
            outcome,
            CaptureOutcome::NotStarted(ExecutorError::RetentionUnverified)
        );
        assert_eq!(steps, ["lock"]);
    }
}

#[test]
fn a_lock_lost_during_the_capture_leaves_it_uncertain_with_the_id() {
    let (outcome, steps) = capture_locked(
        |n| {
            if n == 1 {
                lock_pass()
            } else {
                Ok(String::new())
            }
        },
        |step| {
            Ok(if step == "snapshot" {
                summary()
            } else {
                String::new()
            })
        },
        Ok(()),
    );
    assert_eq!(
        outcome,
        CaptureOutcome::Uncertain {
            error: ExecutorError::RetentionUnverified,
            snapshot: Some(ID.to_owned())
        }
    );
    assert_eq!(
        steps,
        [
            "lock", "marker", "dump", "snapshot", "marker", "check", "lock"
        ]
    );
}

#[test]
fn a_verified_snapshot_succeeds() {
    let (outcome, steps) = capture_with(
        |step| {
            Ok(match step {
                "snapshot" => summary(),
                "marker" => MARKER.to_owned(),
                _ => String::new(),
            })
        },
        Ok(()),
    );
    assert_eq!(
        outcome,
        CaptureOutcome::Succeeded(super::CapturedSnapshot {
            id: ID.to_owned(),
            files: Some(3),
            bytes: Some(9),
            manifest: None,
            consistency: CaptureConsistency::Matched,
            retention: None,
        })
    );
    assert_eq!(
        steps,
        [
            "lock", "marker", "dump", "snapshot", "marker", "check", "lock", "manifest"
        ]
    );
}

/// Worker output for one file under the site's html.
fn worker_lines(path: &str) -> String {
    let digest = crate::manifest::format::digest_hex(b"x");
    format!(
        "{{\"path\":\"{path}\",\"kind\":\"file\",\"size\":1,\"sha256\":\"{digest}\",\"mode\":420}}\n{{\"end\":{{\"entries\":1,\"regular_bytes\":1,\"truncated\":false}}}}\n"
    )
}

fn with_manifest(answer: String) -> CaptureOutcome {
    capture_with(
        move |step| match step {
            "snapshot" => Ok(summary()),
            "manifest" => Ok(answer.clone()),
            _ => Ok(String::new()),
        },
        Ok(()),
    )
    .0
}

#[test]
fn a_good_manifest_is_carried_with_the_snapshot() {
    let CaptureOutcome::Succeeded(snapshot) =
        with_manifest(worker_lines("srv/sites/blog/html/index.php"))
    else {
        panic!("capture must succeed");
    };
    let built = snapshot.manifest.expect("manifest");
    assert_eq!(built.entries, 1);
    assert_eq!(built.regular_bytes, 1);
    assert!(!built.truncated);
    assert_eq!(
        built.sha256,
        crate::manifest::format::digest_hex(&built.bytes)
    );
}

#[test]
fn a_failed_malformed_or_refused_manifest_leaves_the_capture_succeeded() {
    let (failed, steps) = capture_with(
        |step| match step {
            "snapshot" => Ok(summary()),
            "manifest" => Err(ExecutorError::StepFailed),
            _ => Ok(String::new()),
        },
        Ok(()),
    );
    assert_eq!(
        steps,
        [
            "lock", "marker", "dump", "snapshot", "marker", "check", "lock", "manifest"
        ]
    );
    for outcome in [
        failed,
        with_manifest("not json\n".to_owned()),
        with_manifest(
            worker_lines("srv/sites/blog/html/index.php").replace("\"entries\":1", "\"entries\":2"),
        ),
        with_manifest(worker_lines("srv/sites/other/html/index.php")),
        with_manifest(worker_lines("srv/sites/blog/html/password=x.php")),
        with_manifest(format!(
            "{}{}",
            " ".repeat(5 << 20),
            worker_lines("srv/sites/blog/html/a")
        )),
    ] {
        let CaptureOutcome::Succeeded(snapshot) = outcome else {
            panic!("a manifest problem must not change the capture outcome");
        };
        assert_eq!(snapshot.id, ID);
        assert_eq!(snapshot.manifest, None);
    }
}

#[test]
fn no_manifest_runs_when_the_check_fails() {
    let (_, steps) = capture_with(
        |step| match step {
            "snapshot" => Ok(summary()),
            "check" => Err(ExecutorError::StepFailed),
            _ => Ok(String::new()),
        },
        Ok(()),
    );
    assert_eq!(
        steps,
        ["lock", "marker", "dump", "snapshot", "marker", "check"]
    );
}

#[test]
fn a_failure_before_the_snapshot_step_is_a_known_failure() {
    let (outcome, steps) = capture_with(|_| Err(ExecutorError::StepFailed), Ok(()));
    assert_eq!(
        outcome,
        CaptureOutcome::NotStarted(ExecutorError::StepFailed)
    );
    assert_eq!(steps, ["lock", "marker", "dump"]);
}

#[test]
fn a_failed_backup_unit_is_uncertain() {
    // restic exit 3 (some files unreadable) still writes a snapshot.
    let (outcome, steps) = capture_with(
        |step| {
            if step == "snapshot" {
                Err(ExecutorError::StepFailed)
            } else {
                Ok(String::new())
            }
        },
        Ok(()),
    );
    assert_eq!(
        outcome,
        CaptureOutcome::Uncertain {
            error: ExecutorError::StepFailed,
            snapshot: None
        }
    );
    assert_eq!(steps, ["lock", "marker", "dump", "snapshot"]);
}

#[test]
fn a_missing_summary_is_uncertain() {
    let (outcome, _) = capture_with(
        |step| {
            Ok(if step == "snapshot" {
                "{\"message_type\":\"status\"}\n".to_owned()
            } else {
                String::new()
            })
        },
        Ok(()),
    );
    assert_eq!(
        outcome,
        CaptureOutcome::Uncertain {
            error: ExecutorError::StepFailed,
            snapshot: None
        }
    );
}

#[test]
fn a_failed_check_after_the_snapshot_is_uncertain_and_keeps_the_id() {
    let (outcome, _) = capture_with(
        |step| match step {
            "snapshot" => Ok(summary()),
            "check" => Err(ExecutorError::StepFailed),
            _ => Ok(String::new()),
        },
        Ok(()),
    );
    assert_eq!(
        outcome,
        CaptureOutcome::Uncertain {
            error: ExecutorError::StepFailed,
            snapshot: Some(ID.to_owned())
        }
    );
}

#[test]
fn a_dump_left_behind_is_uncertain_even_after_success_or_early_failure() {
    let (after_success, _) = capture_with(
        |step| {
            Ok(if step == "snapshot" {
                summary()
            } else {
                String::new()
            })
        },
        Err(ExecutorError::StepFailed),
    );
    assert_eq!(
        after_success,
        CaptureOutcome::Uncertain {
            error: ExecutorError::StepFailed,
            snapshot: Some(ID.to_owned())
        }
    );
    let (after_dump_failure, _) = capture_with(
        |_| Err(ExecutorError::Unavailable),
        Err(ExecutorError::StepFailed),
    );
    assert!(matches!(
        after_dump_failure,
        CaptureOutcome::Uncertain { snapshot: None, .. }
    ));
}

fn find_with(
    active: bool,
    listing: &str,
    check: Result<String, ExecutorError>,
) -> (Result<Option<String>, ExecutorError>, Vec<String>) {
    let mut steps = Vec::new();
    let found = find_steps(
        "op_test",
        active,
        |phase, _| {
            let step = phase.name();
            steps.push(step.to_owned());
            if step == "check" {
                check.clone()
            } else {
                Ok(listing.to_owned())
            }
        },
        || Ok(()),
    );
    (found, steps)
}

#[test]
fn reconcile_finds_the_tagged_snapshot() {
    let (found, steps) = find_with(false, &format!("[{{\"id\":\"{ID}\"}}]"), Ok(String::new()));
    assert_eq!(found, Ok(Some(ID.to_owned())));
    assert_eq!(steps, ["find", "check"]);
}

#[test]
fn reconcile_never_reports_none_while_a_tagged_snapshot_fails_its_check() {
    let (found, _) = find_with(
        false,
        &format!("[{{\"id\":\"{ID}\"}}]"),
        Err(ExecutorError::StepFailed),
    );
    assert_eq!(found, Err(ExecutorError::StepFailed));
}

#[test]
fn reconcile_waits_while_a_capture_unit_still_runs() {
    let (found, steps) = find_with(true, "[]", Ok(String::new()));
    assert_eq!(found, Err(ExecutorError::Busy));
    assert!(steps.is_empty());
}

#[test]
fn reconcile_reports_none_only_for_an_empty_listing() {
    assert_eq!(find_with(false, "[]", Ok(String::new())).0, Ok(None));
    assert_eq!(
        find_with(false, "not json", Ok(String::new())).0,
        Err(ExecutorError::StepFailed)
    );
    let two = format!("[{{\"id\":\"{ID}\"}},{{\"id\":\"{ID}\"}}]");
    assert_eq!(
        find_with(false, &two, Ok(String::new())).0,
        Err(ExecutorError::StepFailed)
    );
}

/// W252 (D-021 option E): the label from the `n`-th marker answer.
fn labelled(marker: impl Fn(usize) -> Result<String, ExecutorError>) -> CaptureOutcome {
    let markers = std::cell::Cell::new(0);
    capture_with(
        |step| match step {
            "snapshot" => Ok(summary()),
            "marker" => {
                markers.set(markers.get() + 1);
                marker(markers.get())
            }
            _ => Ok(String::new()),
        },
        Ok(()),
    )
    .0
}

fn label(outcome: CaptureOutcome) -> CaptureConsistency {
    let CaptureOutcome::Succeeded(snapshot) = outcome else {
        panic!("a marker result must never change the capture outcome: {outcome:?}");
    };
    snapshot.consistency
}

#[test]
fn a_quiet_database_is_labelled_matched() {
    assert_eq!(
        label(labelled(|_| Ok(MARKER.to_owned()))),
        CaptureConsistency::Matched
    );
}

#[test]
fn a_database_changed_during_the_window_is_unmatched_but_succeeds() {
    assert_eq!(
        label(labelled(|n| Ok(if n == 1 {
            MARKER.to_owned()
        } else {
            MARKER.replace("1234", "1235")
        }))),
        CaptureConsistency::Unmatched(UnmatchedReason::DatabaseChanged)
    );
}

#[test]
fn an_unreadable_marker_is_unmatched_unavailable_but_succeeds() {
    for first in [true, false] {
        for bad in [
            Err(ExecutorError::StepFailed),
            Ok(String::new()),
            Ok("rs_blog.wp_posts\tNULL\n".to_owned()),
            Ok("not a checksum line\n".to_owned()),
        ] {
            let outcome = labelled(|n| {
                if (n == 1) == first {
                    bad.clone()
                } else {
                    Ok(MARKER.to_owned())
                }
            });
            assert_eq!(
                label(outcome),
                CaptureConsistency::Unmatched(UnmatchedReason::MarkerUnavailable),
                "{bad:?} first={first}"
            );
        }
    }
}

#[test]
fn the_marker_command_is_fixed_and_names_only_the_site_database() {
    let command = super::marker_command("/srv/sites/blog", "rs_blog");
    assert_eq!(command[0], format!("{}/mariadb", super::BIN));
    assert_eq!(command[1], "--defaults-file=/srv/sites/blog/private/db.cnf");
    assert_eq!(command.last().unwrap(), "rs_blog");
    let sql = &command[command.len() - 2];
    assert!(sql.contains("CHECKSUM TABLE"));
    assert!(sql.contains("table_schema=DATABASE()"));
    assert!(!sql.contains("rs_blog"));
}
