//! Independent digest, encoding, and signature tools for fixture verification.

use std::{io, time::Duration};

use super::super::{capture, expect_output, require};
use crate::command::{fixed_command, input_file};

const TOOL_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) fn sha256(parts: &[&[u8]]) -> io::Result<String> {
    let output = run("/usr/bin/sha256sum", &["--zero"], parts)?;
    let digest = output
        .strip_suffix(b"  -\0")
        .ok_or_else(|| io::Error::other("invalid sha256sum fixture response"))?;
    require(
        digest.len() == 64
            && digest
                .iter()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')),
        || "invalid SHA-256 fixture digest".into(),
    )?;
    String::from_utf8(digest.to_vec()).map_err(io::Error::other)
}

pub(super) fn decode_hex(input: &str) -> io::Result<Vec<u8>> {
    require(input.is_ascii() && input.len().is_multiple_of(2), || {
        "invalid fixture hex digits".into()
    })?;
    (0..input.len())
        .step_by(2)
        .map(|offset| u8::from_str_radix(&input[offset..offset + 2], 16).map_err(io::Error::other))
        .collect()
}

pub(super) fn decode_base64(text: &str) -> io::Result<Vec<u8>> {
    run("/usr/bin/base64", &["--decode"], &[text.as_bytes()])
}

pub(super) fn fingerprint(blob: &[u8]) -> io::Result<String> {
    let bytes = decode_hex(&sha256(&[blob])?)?;
    let encoded = run("/usr/bin/base64", &["--wrap=0"], &[&bytes])?;
    let text = String::from_utf8(encoded).map_err(io::Error::other)?;
    Ok(format!("SHA256:{}", text.trim_end_matches('=')))
}

fn run(program: &str, args: &[&str], parts: &[&[u8]]) -> io::Result<Vec<u8>> {
    let mut command = fixed_command(program);
    command.args(args).stdin(input_file(parts)?);
    expect_output(capture(&mut command, TOOL_TIMEOUT)?, 0, program)
}
