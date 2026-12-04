//! Validate the live certificate generation and fingerprint its leaf for handover.

use std::{
    fs::File,
    io::{self, Seek, Write},
};

use rustix::fs::{MemfdFlags, memfd_create};

use super::files;
use crate::{
    command::{HOST_TIMEOUT, fixed_command, read_bounded, wait},
    target::Target,
    update,
};

pub(super) const TLS: &str = "etc/rustiron-tls";

pub(super) struct Chain {
    pub(super) certificates: Vec<u8>,
    pub(super) key: Vec<u8>,
    pub(super) leaf_sha256: String,
}

impl Chain {
    pub(super) fn read(target: &Target, account: &str, check_digest: bool) -> io::Result<Self> {
        let live = format!("{TLS}/{account}/live");
        let Some(digest) = files::link(target, &live)?.filter(|name| update::is_digest(name))
        else {
            return Err(io::Error::other(format!(
                "/{live} is not the link to an installed chain"
            )));
        };
        let path = format!("{TLS}/{account}/{digest}");
        let certificates =
            files::root_file(target, &format!("{path}/fullchain.pem"), files::TLS_LIMIT)?;
        let key = files::root_file(target, &format!("{path}/key.pem"), files::TLS_LIMIT)?;
        if !key
            .windows(b"PRIVATE KEY-----".len())
            .any(|part| part == b"PRIVATE KEY-----")
        {
            return Err(io::Error::other(format!(
                "/{live} does not hold a chain and a key"
            )));
        }
        if check_digest && update::hash_bytes(&certificates) != digest {
            return Err(io::Error::other(format!(
                "/{live} chain does not match its installed digest"
            )));
        }
        let leaf_sha256 = leaf_fingerprint(&certificates)?;
        Ok(Self {
            certificates,
            key,
            leaf_sha256,
        })
    }
}

pub(super) fn ssl_block(folder: &str) -> String {
    format!(
        "vhssl {{\n keyFile {folder}/key.pem\n certFile {folder}/fullchain.pem\n certChain 1\n}}\n"
    )
}

pub(super) fn leaf_fingerprint(pem: &[u8]) -> io::Result<String> {
    if !pem.starts_with(b"-----BEGIN CERTIFICATE-----") {
        return Err(io::Error::other(
            "the standalone chain has no leaf certificate",
        ));
    }
    let mut input = File::from(memfd_create("rustiron-ols-leaf", MemfdFlags::CLOEXEC)?);
    input.write_all(pem)?;
    input.rewind()?;
    let mut output = File::from(memfd_create(
        "rustiron-ols-fingerprint",
        MemfdFlags::CLOEXEC,
    )?);
    let mut child = fixed_command("/usr/bin/openssl")
        .args(["x509", "-outform", "DER"])
        .stdin(input)
        .stdout(output.try_clone()?)
        .spawn()?;
    if !wait(&mut child, HOST_TIMEOUT)?.success() {
        return Err(io::Error::other(
            "the standalone leaf certificate could not be decoded",
        ));
    }
    output.rewind()?;
    let der = read_bounded(output, files::TLS_LIMIT)?;
    if der.is_empty() {
        return Err(io::Error::other("the standalone leaf certificate is empty"));
    }
    Ok(update::hash_bytes(&der))
}
