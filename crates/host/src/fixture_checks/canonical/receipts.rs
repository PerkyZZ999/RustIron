use std::{io, path::Path};

use serde::Deserialize;
use serde_json::Value;

use super::super::{contains, require};
use super::{external, in_case, oracle, read_json};
use crate::{sshsig::verify_receipt, workspace};

const RECEIPT_NAMESPACE: &str = "rustiron-receipt-v1";
const RFC8032_PUBLIC_KEY: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

#[derive(Deserialize)]
struct Catalog {
    scheme: String,
    namespace: String,
    hash_algorithm: String,
    test_key: TestKey,
    other_key: Key,
    vectors: Vec<Receipt>,
    wrong_namespace: WrongNamespace,
}

#[derive(Deserialize)]
struct TestKey {
    #[serde(flatten)]
    key: Key,
    openssh_private_body_b64: String,
}

#[derive(Deserialize)]
struct Key {
    public_key: String,
    fingerprint: String,
}

impl Key {
    fn check(&self) -> io::Result<Vec<u8>> {
        let encoded = self
            .public_key
            .split_ascii_whitespace()
            .nth(1)
            .ok_or_else(|| io::Error::other("missing fixture public key data"))?;
        let blob = external::decode_base64(encoded)?;
        require(external::fingerprint(&blob)? == self.fingerprint, || {
            "fixture key fingerprint mismatch".into()
        })?;
        Ok(blob)
    }
}

#[derive(Deserialize)]
struct Receipt {
    name: String,
    body_input: String,
    body_canonical: String,
    body_sha256: String,
    armored: String,
}

#[derive(Deserialize)]
struct WrongNamespace {
    namespace: String,
    armored: String,
}

pub(super) fn check(root: &Path) -> io::Result<usize> {
    let catalog: Catalog = read_json(&root.join("receipt-signature-vectors.json"))?;
    require(
        catalog.scheme == "sshsig"
            && catalog.hash_algorithm == "sha512"
            && catalog.namespace == RECEIPT_NAMESPACE
            && catalog
                .vectors
                .iter()
                .map(|receipt| receipt.name.as_str())
                .eq(["capture", "probe", "extended"]),
        || "unexpected receipt fixture format, namespace, or vector names".into(),
    )?;
    check_fixture_keys(&catalog)?;
    workspace::run(&std::env::temp_dir(), |scratch| {
        let mut bodies = Vec::new();
        for vector in &catalog.vectors {
            bodies.push(in_case(&vector.name, || {
                check_body(&catalog, vector, scratch)
            })?);
        }
        let mut extended = bodies.pop().expect("the extended fixture was checked");
        check_extended(&bodies[0], &mut extended)?;
        let wrong = &catalog.wrong_namespace;
        let base = &catalog.vectors[0].body_canonical;
        let public_key = &catalog.test_key.key.public_key;
        require(
            wrong.namespace == "rustiron-plan-v1"
                && verify_receipt(
                    scratch,
                    &wrong.armored,
                    base.as_bytes(),
                    public_key,
                    &wrong.namespace,
                )?
                && !verify_receipt(
                    scratch,
                    &wrong.armored,
                    base.as_bytes(),
                    public_key,
                    RECEIPT_NAMESPACE,
                )?,
            || "receipt accepts a plan-namespace signature or its positive control failed".into(),
        )?;
        Ok(catalog.vectors.len())
    })
}

fn check_fixture_keys(catalog: &Catalog) -> io::Result<()> {
    let blob = catalog.test_key.key.check()?;
    catalog.other_key.check()?;
    let container = external::decode_base64(&catalog.test_key.openssh_private_body_b64)?;
    require(
        container.starts_with(b"openssh-key-v1\0")
            && !blob.is_empty()
            && contains(&container, &blob)
            && blob.ends_with(&external::decode_hex(RFC8032_PUBLIC_KEY)?),
        || "fixture key container does not match the RFC 8032 public key".into(),
    )
}

fn check_body(catalog: &Catalog, vector: &Receipt, scratch: &Path) -> io::Result<Value> {
    let body = oracle::parse(&vector.body_input)?;
    let encoded = oracle::compact(&body, true)?;
    require(
        encoded == vector.body_canonical
            && external::sha256(&[encoded.as_bytes()])? == vector.body_sha256
            && body["receipt_schema"] == "rustiron-recovery-receipt/1",
        || "receipt canonical body, digest, or schema mismatch".into(),
    )?;
    let verify = |key, message: &str| {
        verify_receipt(
            scratch,
            &vector.armored,
            message.as_bytes(),
            key,
            RECEIPT_NAMESPACE,
        )
    };
    let correct_key = catalog.test_key.key.public_key.as_str();
    require(
        verify(correct_key, &encoded)? && !verify(&catalog.other_key.public_key, &encoded)?,
        || "receipt signature or wrong-key refusal mismatch".into(),
    )?;
    let altered = encoded.replacen("\"status\":\"not_run\"", "\"status\":\"pass\"", 1);
    require(
        altered != encoded && !verify(correct_key, &altered)?,
        || "receipt body mutation was not refused".into(),
    )?;
    Ok(body)
}

fn check_extended(capture: &Value, extended: &mut Value) -> io::Result<()> {
    let removed = extended
        .as_object_mut()
        .expect("fixture parser returns an object")
        .remove("unlisted_future_member");
    require(removed.is_some() && *extended == *capture, || {
        "extended receipt differs beyond its future member".into()
    })
}
