use super::{restored_label, restored_labels_hold};
use crate::census::{BOUNDS, census_labelled};
use std::{fs, path::PathBuf};

fn tree(tag: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!("ri-w265-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(base.join("html/wp-includes")).unwrap();
    fs::create_dir_all(base.join("private")).unwrap();
    fs::write(base.join("html/index.php"), "x").unwrap();
    fs::write(base.join("html/wp-includes/version.php"), "x").unwrap();
    fs::write(base.join("private/db.cnf"), "x").unwrap();
    base
}

fn check(tag: &str, low: &str) -> bool {
    let base = tree(tag);
    let dir = rustix::fs::open(
        &base,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
        rustix::fs::Mode::empty(),
    )
    .unwrap();
    let want = restored_label();
    let label = |_: &rustix::fd::OwnedFd, name: &std::ffi::CStr| -> Option<Vec<u8>> {
        // The helper-written entries carry `low` unless labelled at write.
        let n = name.to_bytes();
        Some(if n == b"db.cnf" || n == b"private" {
            low.as_bytes().to_vec()
        } else {
            want.as_bytes().to_vec()
        })
    };
    let me = rustix::process::getuid().as_raw();
    let ok = census_labelled(&dir, me, want.as_bytes(), &label, BOUNDS)
        .is_ok_and(|c| restored_labels_hold(&c));
    let _ = fs::remove_dir_all(&base);
    ok
}

#[test]
fn the_restored_tree_passes_only_when_every_entry_has_the_probe_label() {
    assert!(check("ok", &restored_label()));
    // W265: without walk 2, a helper-written entry left at s0 fails the probe.
    assert!(!check("low", "system_u:object_r:httpd_sys_rw_content_t:s0"));
    assert!(!check(
        "type",
        &restored_label().replace("rw_content", "content")
    ));
}

#[test]
fn the_probe_label_is_the_fcontext_type_at_the_probe_level() {
    assert_eq!(
        restored_label(),
        "system_u:object_r:httpd_sys_rw_content_t:s0:c950"
    );
}
