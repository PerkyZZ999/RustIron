//! Generate and check the Rustiron release SBOM profile.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{self, Seek},
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};

use rustix::fs::{MemfdFlags, memfd_create};
use serde::Deserialize;
use serde_json::{Value, json};

use super::sha256;
use crate::command::{read_bounded, regular_file, wait};
use crate::unique_json;

const SOURCE: &str = "rustiron:source";
const LOCK_DIGEST: &str = "rustiron:cargo_lock_sha256";
const CARGO_PREFIX: &str = "pkg:cargo/";

type Identity = (String, String);

pub(super) struct Inputs {
    lock: BTreeMap<Identity, Option<String>>,
    lock_digest: String,
    sqlite: Value,
}

#[derive(Deserialize)]
struct LockFile {
    package: Vec<LockedPackage>,
}

#[derive(Deserialize)]
struct LockedPackage {
    name: String,
    version: String,
    checksum: Option<String>,
}

#[derive(Deserialize)]
struct SqlitePin {
    version: String,
    url: String,
    archive_sha3_256: String,
}

#[derive(Deserialize)]
struct Metadata {
    packages: Vec<Package>,
}

#[derive(Deserialize)]
struct Package {
    name: String,
    version: String,
    license: Option<String>,
    source: Option<String>,
    targets: Vec<Target>,
}

#[derive(Deserialize)]
struct Target {
    kind: Vec<String>,
}

impl Inputs {
    pub(super) fn load(repo: &Path) -> io::Result<Self> {
        let lock = load(repo, "Cargo.lock", 4 * 1024 * 1024)?;
        let lock_digest = sha256(&lock);
        let packages = parse_toml::<LockFile>(&lock)?.package;
        let mut lock = BTreeMap::new();
        for package in packages {
            if lock
                .insert((package.name, package.version), package.checksum)
                .is_some()
            {
                return Err(io::Error::other("duplicate identity in Cargo.lock"));
            }
        }
        let pin = parse_toml::<SqlitePin>(&load(repo, "native/sqlite.toml", 64 * 1024)?)?;
        let sqlite = json!({
            "type": "library",
            "bom-ref": format!("native/sqlite@{}", pin.version),
            "name": "sqlite",
            "version": pin.version,
            "licenses": [{"license": {"name": "blessing (public domain)"}}],
            "hashes": [{"alg": "SHA3-256", "content": pin.archive_sha3_256}],
            "externalReferences": [{"type": "distribution", "url": pin.url}],
            "properties": [{"name": SOURCE, "value": "native/sqlite.toml"}],
        });
        Ok(Self {
            lock,
            lock_digest,
            sqlite,
        })
    }

    pub(super) fn generate(&self, repo: &Path) -> io::Result<Value> {
        let mut graph = cargo_metadata(repo)?;
        graph
            .packages
            .sort_by(|left, right| (&left.name, &left.version).cmp(&(&right.name, &right.version)));
        let version = graph
            .packages
            .iter()
            .find(|package| package.name == "rustiron-core")
            .ok_or_else(|| io::Error::other("offline Cargo graph is missing rustiron-core"))?
            .version
            .clone();
        let mut components = graph
            .packages
            .into_iter()
            .map(|package| self.component(package))
            .collect::<Vec<_>>();
        components.push(self.sqlite.clone());
        let bom = json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "metadata": {
                "component": {"type": "application", "name": "rustiron", "version": version},
                "properties": [self.lock_property()],
            },
            "components": components,
        });
        self.check(&bom)?;
        if sha256(&load(repo, "Cargo.lock", 4 * 1024 * 1024)?) != self.lock_digest {
            return Err(io::Error::other(
                "Cargo.lock changed while generating the SBOM",
            ));
        }
        Ok(bom)
    }

    fn component(&self, package: Package) -> Value {
        let reference = format!("{CARGO_PREFIX}{}@{}", package.name, package.version);
        let hashes = checksum(
            self.lock
                .get(&(package.name.clone(), package.version.clone())),
        );
        let mut component = json!({
            "type": "library", "bom-ref": reference, "name": package.name,
            "version": package.version, "purl": reference,
        });
        if let Some(license) = package.license.filter(|license| !license.is_empty()) {
            component["licenses"] = json!([{"expression": license}]);
        }
        if let Some(hashes) = hashes {
            component["hashes"] = hashes;
        }
        if package.source.is_none() {
            if package.targets.iter().any(|target| target.kind == ["bin"]) {
                component["type"] = json!("application");
            }
            component["properties"] = json!([{"name": SOURCE, "value": "workspace"}]);
        }
        component
    }

    pub(super) fn check(&self, document: &Value) -> io::Result<()> {
        if document["bomFormat"] != "CycloneDX"
            || document["specVersion"] != "1.6"
            || document["version"].as_u64() != Some(1)
        {
            return Err(io::Error::other("unsupported SBOM format or version"));
        }
        let properties = document["metadata"]["properties"]
            .as_array()
            .ok_or_else(|| io::Error::other("missing Cargo.lock provenance"))?;
        if !properties.iter().all(Value::is_object) {
            return Err(io::Error::other("invalid Cargo.lock provenance"));
        }
        let matches = properties
            .iter()
            .filter(|property| property["name"] == LOCK_DIGEST)
            .collect::<Vec<_>>();
        if matches.as_slice() != [&self.lock_property()] {
            return Err(io::Error::other(
                "expected one matching Cargo.lock provenance property",
            ));
        }
        let components = document["components"]
            .as_array()
            .ok_or_else(|| io::Error::other("components must be an array"))?;
        self.check_components(components)
    }

    fn check_components(&self, components: &[Value]) -> io::Result<()> {
        let mut identities = BTreeSet::new();
        let mut native = Vec::new();
        for component in components {
            if !component.is_object() {
                return Err(io::Error::other("component must be an object"));
            }
            let Some(purl) = component["purl"]
                .as_str()
                .filter(|purl| purl.starts_with(CARGO_PREFIX))
            else {
                native.push(component);
                continue;
            };
            let (Some(name), Some(version)) =
                (component["name"].as_str(), component["version"].as_str())
            else {
                return Err(io::Error::other("Cargo component needs a name and version"));
            };
            let reference = format!("{CARGO_PREFIX}{name}@{version}");
            if purl != reference || component["bom-ref"] != reference {
                return Err(io::Error::other(
                    "Cargo component reference differs from its identity",
                ));
            }
            let identity = (name.to_owned(), version.to_owned());
            let expected = self
                .lock
                .get(&identity)
                .ok_or_else(|| io::Error::other("SBOM contains components not in Cargo.lock"))?;
            if !identities.insert(identity) {
                return Err(io::Error::other("duplicate Cargo component identity"));
            }
            let hashes = checksum(Some(expected)).unwrap_or_else(|| json!([]));
            if component
                .get("hashes")
                .map_or(hashes != json!([]), |actual| actual != &hashes)
            {
                return Err(io::Error::other(
                    "Cargo component checksums differ from Cargo.lock",
                ));
            }
        }
        if identities.len() != self.lock.len() {
            return Err(io::Error::other(
                "SBOM is missing components from Cargo.lock",
            ));
        }
        if native.as_slice() != [&self.sqlite] {
            return Err(io::Error::other(
                "expected exactly the pinned SQLite component and no other native components",
            ));
        }
        Ok(())
    }

    fn lock_property(&self) -> Value {
        json!({"name": LOCK_DIGEST, "value": self.lock_digest})
    }
}

fn checksum(checksum: Option<&Option<String>>) -> Option<Value> {
    checksum
        .and_then(Option::as_ref)
        .filter(|value| !value.is_empty())
        .map(|value| json!([{"alg": "SHA-256", "content": value}]))
}

fn load(repo: &Path, path: &str, limit: usize) -> io::Result<Vec<u8>> {
    read_bounded(regular_file(&repo.join(path))?.0, limit)
}

fn parse_toml<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> io::Result<T> {
    let text = std::str::from_utf8(bytes).map_err(io::Error::other)?;
    toml::from_str(text).map_err(|_| io::Error::other("invalid SBOM input pin"))
}

fn cargo_metadata(repo: &Path) -> io::Result<Metadata> {
    let mut output = File::from(memfd_create(
        "rustiron-cargo-metadata",
        MemfdFlags::CLOEXEC,
    )?);
    let mut command = Command::new("cargo")
        .args(["metadata", "--locked", "--offline", "--format-version", "1"])
        .current_dir(repo)
        .stdin(Stdio::null())
        .stdout(output.try_clone()?)
        .spawn()?;
    if !wait(&mut command, Duration::from_secs(60))?.success() {
        return Err(io::Error::other("offline Cargo metadata failed"));
    }
    output.rewind()?;
    let value =
        unique_json::parse(&read_bounded(output, 32 * 1024 * 1024)?).map_err(io::Error::other)?;
    serde_json::from_value(value).map_err(io::Error::other)
}
