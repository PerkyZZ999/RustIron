use super::*;

#[test]
fn write_error_page_is_idempotent_and_refuses_a_foreign_page() {
    let dir = std::env::temp_dir().join(format!("rustiron-w269-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let root = rustix::fs::open(
        &dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    rustix::fs::mkdirat(&root, "errors", Mode::from_raw_mode(0o755)).unwrap();
    write_error_page(&root).unwrap();
    write_error_page(&root).unwrap();
    std::fs::write(dir.join("errors/503.html"), b"foreign").unwrap();
    assert_eq!(write_error_page(&root), Err(ExecutorError::Collision));
    let _ = std::fs::remove_dir_all(&dir);
}
