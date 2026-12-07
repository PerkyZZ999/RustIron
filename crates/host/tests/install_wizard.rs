//! Install wizard behavior through the native CLI.

use std::{
    fs,
    io::Write,
    os::unix::fs::{PermissionsExt, symlink},
    path::PathBuf,
    process::{Command, Output, Stdio},
};

use serde_json::Value;

const SSH: &str = "etc/ssh/sshd_config.d/01-rustiron-ssh.conf";
const ENV: &str = "etc/rustiron-console/env";

struct Root(PathBuf);

impl Root {
    fn new() -> Self {
        let mut nonce = [0; 16];
        assert_eq!(
            rustix::rand::getrandom(&mut nonce, rustix::rand::GetRandomFlags::empty()).unwrap(),
            nonce.len()
        );
        let token = u128::from_ne_bytes(nonce);
        let path = std::env::temp_dir().join(format!("rustiron-wizard-{token:032x}"));
        fs::create_dir(&path).unwrap();
        fs::create_dir_all(path.join("etc/selinux")).unwrap();
        fs::write(
            path.join("etc/os-release"),
            "ID=almalinux\nVERSION_ID=\"10.3\"\n",
        )
        .unwrap();
        fs::write(
            path.join("etc/selinux/config"),
            "SELINUX=disabled\nSELINUXTYPE=targeted\n",
        )
        .unwrap();
        Self(path)
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rustiron-host"));
        command
            .args(["install-wizard", "--json", "--root"])
            .arg(&self.0);
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command().args(args).output().unwrap()
    }

    fn json(output: &Output) -> Value {
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn step<'a>(plan: &'a Value, id: &str) -> &'a Value {
    plan["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|step| step["id"] == id)
        .unwrap()
}

#[test]
fn planning_preserves_options_and_keeps_shell_arguments_whole() {
    let root = Root::new();
    let plan = Root::json(&root.run(&[
        "--plan",
        "--enable-postgres",
        "--ingress-mode",
        "caddy_edge_over_ols",
        "--ols-loopback-port",
        "8081",
        "--acme-directory",
        "https://ca.example.test/dir?a=b&c=d",
    ]));
    assert_eq!(plan["schema"], "rustiron-install-wizard-plan/1");
    assert_eq!(plan["host_inspection"]["is_almalinux_10"], true);
    assert_eq!(
        step(&plan, "postgresql_18_setup")["already_installed"],
        false
    );
    assert_eq!(
        step(&plan, "sites_xfs_usrquota")["automated_in_apply"],
        false
    );
    let enrollment = step(&plan, "host_enrollment_and_dropins")["commands"][0]
        .as_str()
        .unwrap();
    assert!(
        enrollment
            .starts_with("target/product-staging/release/rustiron-host enrollment-policy policy ")
    );
    assert!(
        step(&plan, "host_enrollment_and_dropins")["commands"][1]
            .as_str()
            .unwrap()
            .starts_with(
                "target/product-staging/release/rustiron-host enrollment-policy allowed-signers "
            )
    );
    assert!(enrollment.contains("--ols-address 127.0.0.1:8081 "));
    assert!(enrollment.contains("--caddy-ols-upstream 127.0.0.1:8081 "));
    assert!(enrollment.contains("--acme-directory 'https://ca.example.test/dir?a=b&c=d' "));
    assert!(!root.0.join(SSH).exists());
    assert!(!root.0.join(ENV).exists());
}

#[test]
fn invalid_inputs_refuse_before_writes() {
    let root = Root::new();
    for args in [
        ["--ssh-port", "443"],
        ["--issuer", "rustiron_coordinator"],
        ["--public-ipv4", "239.0.0.1"],
        ["--acme-directory", "http://invalid.example.test"],
        ["--console-port", "3306"],
        ["--console-domain", "BAD_HOST"],
        ["--uid-range", "100-200"],
        ["--ingress-mode", "caddy_multi_ip"],
    ] {
        let output = root.run(&["--apply", args[0], args[1]]);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert!(String::from_utf8_lossy(&output.stderr).starts_with("REFUSED"));
    }
    assert!(!root.0.join(SSH).exists());
    assert!(!root.0.join(ENV).exists());
}

#[test]
fn apply_sets_modes_and_preserves_the_existing_console_environment() {
    let root = Root::new();
    let output = root.run(&[
        "--apply",
        "--console-domain",
        "Panel.Example.Test",
        "--ssh-port",
        "2222",
    ]);
    assert_eq!(Root::json(&output)["apply_result"]["reboot_required"], true);
    for (relative, mode) in [
        (SSH, 0o600),
        (ENV, 0o600),
        (".autorelabel", 0o644),
        (
            "usr/local/libexec/rustiron-console/rustiron-console-observe",
            0o755,
        ),
        (
            "usr/local/libexec/rustiron-console/rustiron-console-backup",
            0o755,
        ),
        ("etc/systemd/system/rustiron-console-backup.timer", 0o644),
    ] {
        let metadata = root.0.join(relative).metadata().unwrap();
        assert!(metadata.is_file());
        assert_eq!(metadata.permissions().mode() & 0o777, mode);
    }
    assert!(
        fs::read_to_string(root.0.join(SSH))
            .unwrap()
            .contains("Port 2222\n")
    );
    assert_eq!(
        fs::read_to_string(root.0.join("etc/selinux/config")).unwrap(),
        "SELINUX=enforcing\nSELINUXTYPE=targeted\n"
    );
    let env = fs::read_to_string(root.0.join(ENV)).unwrap();
    let token = env
        .lines()
        .find_map(|line| line.strip_prefix("RUSTIRON_CONSOLE_SETUP_TOKEN="))
        .unwrap();
    assert_eq!(token.len(), 48);
    assert!(token.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert!(!String::from_utf8_lossy(&output.stdout).contains(token));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(token));
    assert!(env.contains("RUSTIRON_CONSOLE_ORIGIN=https://panel.example.test\n"));
    assert!(!root.0.join("var/lib/rustiron-sites.img").exists());
    assert_eq!(
        Root::json(&root.run(&["--apply"]))["apply_result"]["reboot_required"],
        true
    );
    assert!(
        env == fs::read_to_string(root.0.join(ENV)).unwrap(),
        "existing environment changed"
    );
}

#[test]
fn apply_refuses_symlink_ancestors_without_writing_elsewhere() {
    let root = Root::new();
    let escaped = Root::new();
    symlink(&escaped.0, root.0.join("etc/ssh")).unwrap();
    let output = root.run(&["--apply"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(!escaped.0.join("sshd_config.d").exists());
    assert!(!root.0.join(ENV).exists());
}

#[test]
fn interactive_answers_preserve_unprompted_flags_and_json_output() {
    let root = Root::new();
    let mut child = root
        .command()
        .args(["--interactive", "--enable-postgres", "--no-dhcpv6-client"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(
        b"vps_alpha\nepoch_2\n203.0.113.55\n2222\nowner_key\npolicy_2\n\n20\nyes\npanel.example.test\n"
    ).unwrap();
    let plan = Root::json(&child.wait_with_output().unwrap());
    assert_eq!(plan["config"]["enable_postgres"], true);
    assert_eq!(plan["config"]["dhcpv6_client"], false);
    assert_eq!(plan["config"]["host_id"], "vps_alpha");
    assert_eq!(plan["config"]["ssh_port"], 2222);
    assert_eq!(plan["config"]["console_domain"], "panel.example.test");
}
