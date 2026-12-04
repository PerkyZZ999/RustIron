//! Installer preflight exit codes through the host binary.

use std::process::Command;

#[test]
fn preflight_missing_arguments_are_a_usage_error() {
    let output = Command::new(env!("CARGO_BIN_EXE_rustiron-host"))
        .arg("install-preflight")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("required arguments"));
}

#[test]
fn preflight_help_succeeds_without_host_inspection() {
    let output = Command::new(env!("CARGO_BIN_EXE_rustiron-host"))
        .args(["install-preflight", "--help"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&output.stdout).contains("--allow-unsigned-lab"));
    assert!(output.stderr.is_empty());
}

#[test]
fn assembly_missing_arguments_are_a_usage_error() {
    let output = Command::new(env!("CARGO_BIN_EXE_rustiron-host"))
        .arg("assemble-install-root")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("<OUTPUT_PARENT>"));
}

#[test]
fn install_missing_arguments_are_a_usage_error() {
    let output = Command::new(env!("CARGO_BIN_EXE_rustiron-host"))
        .arg("install-product")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("<INSTALL_ROOT>"));
}
