use super::{MAX_RESTORE_BYTES, MAX_RESTORE_FILES, size_allows};

fn stats(size: u64, files: u64) -> Vec<u8> {
    format!(r#"{{"total_size":{size},"total_file_count":{files},"snapshots_count":1}}"#)
        .into_bytes()
}

#[test]
fn probe_units_end_before_the_helper_deadline() {
    use super::{UNIT_RUNTIME_MARGIN_SECS, UNIT_RUNTIME_SECS};
    assert!(
        UNIT_RUNTIME_SECS + UNIT_RUNTIME_MARGIN_SECS <= crate::provision::COMMAND_TIMEOUT.as_secs()
    );
}

#[test]
fn a_snapshot_within_the_ceilings_is_allowed() {
    assert!(size_allows(&stats(110_183_745, 4_258)));
    assert!(size_allows(&stats(MAX_RESTORE_BYTES, MAX_RESTORE_FILES)));
}

#[test]
fn a_large_or_sparse_snapshot_is_refused() {
    // W180 b3: one 3 GiB sparse file.
    assert!(!size_allows(&stats(3_331_409_217, 4_258)));
    assert!(!size_allows(&stats(MAX_RESTORE_BYTES + 1, 1)));
}

#[test]
fn too_many_entries_are_refused() {
    assert!(!size_allows(&stats(1, MAX_RESTORE_FILES + 1)));
}

#[test]
fn unparsable_or_incomplete_stats_are_refused() {
    for bytes in [
        &b""[..],
        b"not json",
        br#"{"total_size":1}"#,
        br#"{"total_file_count":1}"#,
        br#"{"total_size":-1,"total_file_count":1}"#,
        br#"{"total_size":"1","total_file_count":1}"#,
    ] {
        assert!(!size_allows(bytes));
    }
}
