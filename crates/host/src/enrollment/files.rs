//! Load bounded enrollment inputs and publish complete files without replacement.

use std::{
    fmt::Write as _,
    fs::File,
    io::{self, Read, Write},
    os::unix::fs::MetadataExt,
    path::Path,
};

use rustix::fs::{self, AtFlags, Mode, OFlags, RenameFlags};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use super::identifier;
use crate::{command::read_bounded, update::is_digest};

const POLICY_LIMIT: usize = 16 * 1024;
const VERIFIER_LIMIT: usize = 16 * 1024 * 1024;

pub(super) fn canonical(value: &Value) -> io::Result<Vec<u8>> {
    let compact = serde_json::to_string(value).map_err(io::Error::other)?;
    let mut ascii = String::with_capacity(compact.len());
    for character in compact.chars() {
        if character.is_ascii() && character != '\u{7f}' {
            ascii.push(character);
        } else {
            for unit in character.encode_utf16(&mut [0; 2]) {
                write!(ascii, "\\u{unit:04x}").map_err(io::Error::other)?;
            }
        }
    }
    if ascii.len() > POLICY_LIMIT {
        return Err(io::Error::other("policy is larger than 16 KiB"));
    }
    Ok(ascii.into_bytes())
}

pub(super) fn installed_policy(path: &Path) -> io::Result<Map<String, Value>> {
    let bytes = read_bounded(input(path, OFlags::empty())?, POLICY_LIMIT)?;
    let document: Value =
        serde_json::from_slice(&bytes).map_err(|_| io::Error::other("policy is not JSON"))?;
    if !document.is_object() || canonical(&document)? != bytes {
        return Err(io::Error::other("policy is not one canonical JSON object"));
    }
    match document {
        Value::Object(fields) => Ok(fields),
        _ => Err(io::Error::other("policy is not one canonical JSON object")),
    }
}

pub(super) fn with_section(
    mut document: Map<String, Value>,
    name: &str,
    section: Option<Value>,
) -> io::Result<Vec<u8>> {
    let section =
        section.ok_or_else(|| io::Error::other(format!("the {name} section needs its values")))?;
    let old = document.get(name).unwrap_or(&Value::Null);
    if old == &section {
        return Err(io::Error::other(format!(
            "the policy already has this {name} section; nothing to write"
        )));
    }
    println!("{name} {old} -> {section}");
    document.insert(name.to_owned(), section);
    canonical(&Value::Object(document))
}

pub(super) fn remeasured_verifier(policy: &Path, verifier: &Path) -> io::Result<Vec<u8>> {
    let mut document = installed_policy(policy)?;
    let old = document
        .get("verifier_sha256")
        .and_then(Value::as_str)
        .filter(|value| is_digest(value))
        .ok_or_else(|| io::Error::other("policy has no verifier_sha256"))?;
    let mut file = input(verifier, OFlags::NOFOLLOW)?;
    let info = file.metadata()?;
    if info.uid() != 0 || info.mode() & 0o022 != 0 || info.len() > VERIFIER_LIMIT as u64 {
        return Err(io::Error::other(
            "the verifier must be a regular root-owned file that only root can write",
        ));
    }
    let mut hasher = Sha256::new();
    let mut buf = [0_u8; 16 * 1024];
    let mut total = 0_usize;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n);
        if total > VERIFIER_LIMIT {
            return Err(io::Error::other("verifier exceeds 16 MiB limit"));
        }
        hasher.update(&buf[..n]);
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut new = String::with_capacity(64);
    for byte in hasher.finalize() {
        new.push(HEX[(byte >> 4) as usize] as char);
        new.push(HEX[(byte & 0x0f) as usize] as char);
    }
    if new == old {
        return Err(io::Error::other(
            "the verifier already has the enrolled digest; nothing to write",
        ));
    }
    println!("verifier_sha256 {old} -> {new}");
    document.insert("verifier_sha256".to_owned(), Value::String(new));
    canonical(&Value::Object(document))
}

pub(super) fn allowed_signers(issuer: &str, public_key: &Path) -> io::Result<Vec<u8>> {
    let issuer = identifier("--issuer", issuer)?;
    let bytes = read_bounded(input(public_key, OFlags::empty())?, 4096)?;
    if !bytes.is_ascii() {
        return Err(io::Error::other("public key file is not ASCII"));
    }
    let ascii = std::str::from_utf8(&bytes).map_err(io::Error::other)?;
    let mut lines = ascii.split_terminator(['\n', '\r', '\x0b', '\x0c', '\x1c', '\x1d', '\x1e']);
    // Treat CRLF as one line ending, as OpenSSH text tools do.
    let normalized;
    if ascii.contains("\r\n") {
        normalized = ascii.replace("\r\n", "\n");
        lines = normalized.split_terminator(['\n', '\r', '\x0b', '\x0c', '\x1c', '\x1d', '\x1e']);
    }
    let line = lines
        .next()
        .filter(|_| lines.next().is_none())
        .ok_or_else(|| io::Error::other("public key file must hold exactly one line"))?;
    let mut parts = line.split_ascii_whitespace();
    let (Some("ssh-ed25519"), Some(blob)) = (parts.next(), parts.next()) else {
        return Err(io::Error::other(
            "public key must be one plain ssh-ed25519 key",
        ));
    };
    if blob.len() > 128
        || !blob
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"+/=".contains(&byte))
    {
        return Err(io::Error::other(
            "public key must be one plain ssh-ed25519 key",
        ));
    }
    Ok(format!("{issuer} namespaces=\"rustiron-plan-v1\" ssh-ed25519 {blob}\n").into_bytes())
}

fn input(path: &Path, extra: OFlags) -> io::Result<File> {
    let file = File::from(fs::open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | extra,
        Mode::empty(),
    )?);
    if !file.metadata()?.is_file() {
        return Err(io::Error::other(format!(
            "{} must be a regular file",
            path.display()
        )));
    }
    Ok(file)
}

pub(super) fn write_new(out: &Path, content: &[u8]) -> io::Result<()> {
    let name = out
        .file_name()
        .ok_or_else(|| io::Error::other("invalid enrollment output filename"))?;
    let parent = out
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let dir = fs::open(
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let staged = crate::workspace::unique_name(".rustiron-enrollment-")?;
    let fd = fs::openat(
        &dir,
        &staged,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?;
    let result = (|| -> io::Result<()> {
        let mut output = File::from(fd);
        output.write_all(content)?;
        fs::fchmod(&output, Mode::RUSR | Mode::WUSR)?;
        output.sync_all()?;
        fs::renameat_with(&dir, &staged, &dir, name, RenameFlags::NOREPLACE)?;
        Ok(())
    })();
    if let Err(error) = result {
        fs::unlinkat(&dir, &staged, AtFlags::empty()).map_err(|cleanup| {
            io::Error::other(format!(
                "{error}; removing staged enrollment file failed: {cleanup}"
            ))
        })?;
        return Err(error);
    }
    fs::fsync(&dir)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{
        os::unix::fs::{DirBuilderExt, symlink},
        sync::Barrier,
        thread,
    };

    #[test]
    fn canonical_policy_keeps_sorted_keys_and_ascii_escapes() {
        let policy = json!({"z":"\u{7f}é🎉","a":{"beta":1,"alpha":false}});
        assert_eq!(
            canonical(&policy).unwrap(),
            br#"{"a":{"alpha":false,"beta":1},"z":"\u007f\u00e9\ud83c\udf89"}"#
        );
    }

    #[test]
    fn concurrent_enrollment_writers_leave_one_complete_private_file() {
        let dir = std::env::temp_dir()
            .join(crate::workspace::unique_name("rustiron-enrollment-test-").unwrap());
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let output = dir.join("policy.json");
        let marker = dir.join("marker");
        let barrier = Barrier::new(2);
        let contents = [b"first".as_slice(), b"second".as_slice()];
        let written = thread::scope(|scope| {
            let runs = contents.map(|data| {
                scope.spawn(|| {
                    barrier.wait();
                    write_new(&output, data)
                })
            });
            runs.map(|run| run.join().unwrap())
        });
        let stored = std::fs::read(&output).unwrap();
        let mode = std::fs::metadata(&output).unwrap().mode() & 0o777;
        std::fs::write(&marker, b"preserve").unwrap();
        std::fs::remove_file(&output).unwrap();
        symlink(&marker, &output).unwrap();
        let result = write_new(&output, b"overwrite");
        let after = std::fs::read(&marker).unwrap();
        let entries = std::fs::read_dir(&dir).unwrap().count();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(written.iter().filter(|result| result.is_ok()).count(), 1);
        assert!(contents.contains(&stored.as_slice()));
        assert_eq!(mode, 0o600);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(after, b"preserve");
        assert_eq!(entries, 2);
    }
}
