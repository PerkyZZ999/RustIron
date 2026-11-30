use super::run_streaming;

/// W675: more than the old 1 MiB capture cap, with bytes that are not
/// UTF-8, passes through byte for byte.
#[test]
fn a_large_binary_stream_passes_through_unchanged() {
    let dir = std::env::temp_dir().join(format!("ri-w675-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let input: Vec<u8> = (0..3 * 1024 * 1024)
        .map(|i: u32| (i % 251) as u8 | 0x80)
        .collect();
    std::fs::write(dir.join("in"), &input).unwrap();
    let source = std::fs::File::open(dir.join("in")).unwrap();
    let sink = std::fs::File::create(dir.join("out")).unwrap();
    run_streaming("/usr/bin/cat", &[], &[], Some(source), Some(sink)).unwrap();
    assert_eq!(std::fs::read(dir.join("out")).unwrap(), input);
    let failed = run_streaming("/usr/bin/false", &[], &[], None, None);
    assert_eq!(failed, Err(crate::ExecutorError::StepFailed));
    std::fs::remove_dir_all(&dir).unwrap();
}
