//! OpenSSH verification of a recovery receipt in the caller's private workspace.

use std::{fs, io, path::Path, time::Duration};

use crate::command::{capture_stdout, fixed_command, input_file, wait};

const KEYGEN: &str = "/usr/bin/ssh-keygen";
const TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) fn ed25519_fingerprint(public_key: &str) -> io::Result<Option<String>> {
    let (status, stdout) = capture_stdout(
        fixed_command(KEYGEN)
            .args(["-l", "-E", "sha256", "-f", "-"])
            .stdin(input_file(&[public_key.as_bytes(), b"\n"])?),
        TIMEOUT,
    )?;
    if status.success() {
        let mut words = stdout.split_ascii_whitespace();
        if words.next() == Some("256")
            && let Some(digest) = words.next().filter(|word| word.starts_with("SHA256:"))
            && words.last() == Some("(ED25519)")
        {
            return Ok(Some(digest.to_owned()));
        }
    }
    Ok(None)
}

pub(crate) fn verify_receipt(
    scratch: &Path,
    armored: &str,
    message: &[u8],
    public_key: &str,
    namespace: &str,
) -> io::Result<bool> {
    let allowed = scratch.join("allowed");
    let signature = scratch.join("signature");
    fs::write(
        &allowed,
        format!("receipt namespaces=\"{namespace}\" {public_key}\n"),
    )?;
    fs::write(&signature, armored)?;
    let mut child = fixed_command(KEYGEN)
        .args(["-Y", "verify", "-f"])
        .arg(allowed)
        .args(["-I", "receipt", "-n", namespace, "-s"])
        .arg(signature)
        .stdin(input_file(&[message])?)
        .spawn()?;
    let status = wait(&mut child, TIMEOUT)?;
    if status.code().is_none() {
        return Err(io::Error::other(
            "OpenSSH receipt verifier terminated by signal",
        ));
    }
    Ok(status.success())
}
