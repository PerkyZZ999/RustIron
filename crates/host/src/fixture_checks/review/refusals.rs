use std::{fs, io, os::unix::fs::symlink, path::Path};

use rustix::fs::{CWD, FileType, Mode, mknodat};
use serde_json::json;

use super::super::{contains, execute, expect_exit, require};
use super::{
    TIMEOUT,
    fixture::{Fixture, NAMESPACE, clean_command, write_json},
    review, write_pretty_grant,
};

pub(super) fn signed(fixture: &Fixture<'_>, signature: &Path) -> io::Result<()> {
    let run = |code, case| {
        review(
            fixture.add_signature(&mut fixture.command(&fixture.plan, "1200"), signature),
            code,
            case,
        )
    };
    let mut changed = fixture.original_grant.clone();
    changed["nonce"] = json!("another_nonce");
    write_json(&fixture.grant, &changed)?;
    run(3, "changed nonce")?;
    write_json(&fixture.grant, &fixture.original_grant)?;

    fixture.sign(&fixture.message, "wrong-key", NAMESPACE)?;
    run(3, "wrong key")?;
    fixture.sign(&fixture.message, "key", "other-namespace")?;
    run(3, "wrong namespace")?;
    fixture.sign(&fixture.message, "key", NAMESPACE)?;
    fs::write(&fixture.revoked, format!("{}\n", fixture.public_key))?;
    run(3, "revoked key")?;
    fs::write(&fixture.revoked, b"")?;

    fixture.allow("other_operator")?;
    run(2, "wrong principal")?;
    fixture.allow("*")?;
    run(2, "wildcard principal")?;
    fixture.allow("operator_1")?;

    let mut policy = fixture.original_policy.clone();
    policy["host_epoch"] = json!("other_epoch");
    write_json(&fixture.policy, &policy)?;
    run(4, "host epoch mismatch")?;
    policy = fixture.original_policy.clone();
    policy["verifier_sha256"] = json!("0".repeat(64));
    write_json(&fixture.policy, &policy)?;
    run(7, "unreviewed verifier hash")?;
    write_json(&fixture.policy, &fixture.original_policy)?;
    review(
        fixture.add_signature(&mut fixture.command(&fixture.plan, "1900"), signature),
        3,
        "expired grant",
    )?;

    fs::remove_file(&fixture.revoked)?;
    run(2, "missing revocation file")?;
    fs::write(&fixture.revoked, b"")?;
    write_pretty_grant(fixture)?;
    let pretty = fixture.sign(&fixture.grant, "key", NAMESPACE)?;
    review(
        fixture.add_signature(&mut fixture.command(&fixture.plan, "1200"), &pretty),
        3,
        "signature over pretty transport",
    )?;
    fs::write(signature, b"INPUT_CANARY invalid signature")?;
    run(3, "signature input redaction")?;
    fixture.sign(&fixture.message, "key", NAMESPACE)?;
    Ok(())
}

pub(super) fn malformed(
    fixture: &Fixture<'_>,
    signature: &Path,
    binary: &Path,
    directory: &Path,
) -> io::Result<()> {
    fs::remove_file(&fixture.plan)?;
    symlink(&fixture.source_plan, &fixture.plan)?;
    review(
        fixture.add_signature(&mut fixture.command(&fixture.plan, "1200"), signature),
        2,
        "symlink plan",
    )?;
    fs::remove_file(&fixture.plan)?;
    write_json(&fixture.plan, &fixture.original_plan)?;

    let fifo = directory.join("fifo");
    mknodat(CWD, &fifo, FileType::Fifo, Mode::RUSR | Mode::WUSR, 0)?;
    review(
        &mut fixture.command(&fifo, "1200"),
        2,
        "nonblocking FIFO refusal",
    )?;
    review(
        fixture
            .command(&fixture.plan, "1200")
            .arg("--signature")
            .arg(signature),
        2,
        "partial signature arguments",
    )?;

    let usage = execute(clean_command(binary).arg("--INPUT_CANARY"), TIMEOUT)?;
    expect_exit(&usage, 2, "usage error")?;
    require(
        !contains(&usage.stdout, b"INPUT_CANARY") && !contains(&usage.stderr, b"INPUT_CANARY"),
        || "usage error disclosed the input canary".into(),
    )
}
