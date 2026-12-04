use rustiron_contracts::execution::{
    RECEIPT_ATTESTATION_SIGNED, RECEIPT_ATTESTATION_UNSIGNED, RECEIPT_SIGNATURE_NAMESPACE,
    ReceiptSignature,
};
use serde_json::Value;

use crate::{sshsig, workspace};

const MEMBERS: [&str; 4] = ["format", "namespace", "key_fingerprint", "armored"];
const MISSING_SIGNATURE: &str =
    "a signature is required with --public-key, and the receipt has none";
const OPENSSH_REQUIRED: &str = "ssh-keygen (OpenSSH) is needed to verify a signature";

// The shared envelope decoder decides acceptance. These messages retain the
// field-specific errors that the offline check reports for invalid envelopes.
pub(super) fn report_invalid_envelope(document: &Value, problems: &mut Vec<String>) {
    let before = problems.len();
    let label = &document["attestation"];
    let signature = &document["signature"];
    if !label.is_null()
        && label != RECEIPT_ATTESTATION_SIGNED
        && label != RECEIPT_ATTESTATION_UNSIGNED
    {
        problems.push("unknown attestation".into());
    }
    if signature.is_null() {
        if label == RECEIPT_ATTESTATION_SIGNED {
            problems.push(format!(
                "attestation '{RECEIPT_ATTESTATION_SIGNED}' needs a signature"
            ));
        }
    } else {
        if label != RECEIPT_ATTESTATION_SIGNED {
            problems.push(format!(
                "a signature needs the attestation '{RECEIPT_ATTESTATION_SIGNED}'"
            ));
        }
        report_signature_fields(signature, problems);
    }
    if before == problems.len() {
        problems.push("receipt envelope or signature shape is invalid".into());
    }
}

fn report_signature_fields(signature: &Value, problems: &mut Vec<String>) {
    let Some(fields) = signature.as_object() else {
        problems.push("signature must be an object".into());
        return;
    };
    if fields.keys().any(|name| !MEMBERS.contains(&name.as_str())) {
        problems.push("signature has unknown members".into());
    }
    if signature["format"] != "sshsig" {
        problems.push("signature format must be sshsig".into());
    }
    if signature["namespace"] != RECEIPT_SIGNATURE_NAMESPACE {
        problems.push(format!(
            "signature namespace must be {RECEIPT_SIGNATURE_NAMESPACE}"
        ));
    }
    if !signature["armored"].as_str().is_some_and(|armor| {
        armor.starts_with("-----BEGIN SSH SIGNATURE-----\n")
            && armor.ends_with("-----END SSH SIGNATURE-----\n")
    }) {
        problems.push("signature armored must be one armored SSH signature".into());
    }
}

pub(super) fn check(
    signature: Option<&ReceiptSignature>,
    canonical: &[u8],
    key: &[u8],
    problems: &mut Vec<String>,
) -> Option<String> {
    let Some(signature) = signature else {
        problems.push(MISSING_SIGNATURE.into());
        return None;
    };
    let Some(public) = public_key_line(key) else {
        problems.push("the public key must be one ssh-ed25519 line".into());
        return None;
    };
    let fingerprint = match sshsig::ed25519_fingerprint(&public) {
        Ok(Some(fingerprint)) => fingerprint,
        Ok(None) => {
            problems.push("invalid ssh-ed25519 public key".into());
            return None;
        }
        Err(_) => {
            problems.push(OPENSSH_REQUIRED.into());
            return None;
        }
    };
    if fingerprint != signature.key_fingerprint {
        problems.push("key_fingerprint does not match the given public key".into());
    }
    let verified = workspace::run(&std::env::temp_dir(), |scratch| {
        sshsig::verify_receipt(
            scratch,
            &signature.armored,
            canonical,
            &public,
            RECEIPT_SIGNATURE_NAMESPACE,
        )
    });
    match verified {
        Ok(true) => Some(format!("signature verified with {fingerprint}")),
        Ok(false) => {
            problems.push(format!(
                "signature does not verify with the given public key in namespace {RECEIPT_SIGNATURE_NAMESPACE}"
            ));
            None
        }
        Err(_) => {
            problems.push(OPENSSH_REQUIRED.into());
            None
        }
    }
}

fn public_key_line(bytes: &[u8]) -> Option<String> {
    let line = std::str::from_utf8(bytes).ok()?.trim_ascii();
    if !line.is_ascii() || line.contains(['\r', '\n']) {
        return None;
    }
    let mut parts = line.split_ascii_whitespace();
    let (Some("ssh-ed25519"), Some(key)) = (parts.next(), parts.next()) else {
        return None;
    };
    if !key
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
    {
        return None;
    }
    Some(format!("ssh-ed25519 {key}"))
}
