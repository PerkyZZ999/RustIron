//! Validate documents using only the three digest-pinned CycloneDX schemas.

use std::{collections::BTreeMap, io, path::Path};

use jsonschema::{Registry, Retrieve, Uri, draft7};
use serde::Deserialize;
use serde_json::Value;

use super::sha256;
use crate::command::{read_bounded, regular_file};
use crate::unique_json;

const SCHEMAS: &str = "scripts/release/schemas/cyclonedx-1.6";
const ROOT_SCHEMA: &str = "bom-1.6.schema.json";
const SCHEMA_URI: &str = "http://cyclonedx.org/schema/bom-1.6.schema.json";
const HTTPS_SCHEMA_URI: &str = "https://cyclonedx.org/schema/bom-1.6.schema.json";
const PINNED_FILES: [&str; 3] = [ROOT_SCHEMA, "spdx.schema.json", "jsf-0.82.schema.json"];

pub(super) enum Refusal {
    Invalid(io::Error),
    Setup(io::Error),
}

#[derive(Deserialize)]
struct Pins {
    spec_version: String,
    sha256: BTreeMap<String, String>,
}

pub(super) fn validate(repo: &Path, bom: &Value) -> Result<(), Refusal> {
    if bom["bomFormat"] != "CycloneDX" || bom["specVersion"] != "1.6" {
        return Err(Refusal::Invalid(io::Error::other(
            "expected CycloneDX specVersion 1.6",
        )));
    }
    if let Some(declared) = bom.get("$schema")
        && !declared.is_null()
        && !matches!(declared.as_str(), Some(SCHEMA_URI | HTTPS_SCHEMA_URI))
    {
        return Err(Refusal::Invalid(io::Error::other(
            "document declares an unsupported schema",
        )));
    }
    let registry = load_registry(&repo.join(SCHEMAS)).map_err(Refusal::Setup)?;
    let base = Uri::parse(SCHEMA_URI.to_owned())
        .map_err(|_| Refusal::Setup(io::Error::other("invalid root schema URI")))?;
    let resolver = registry.resolver(base);
    let root = resolver
        .lookup(SCHEMA_URI)
        .map_err(|_| Refusal::Setup(io::Error::other("pinned root schema is missing")))?;
    let validator = draft7::options()
        .with_registry(&registry)
        .with_retriever(NoRetrieval)
        .should_validate_formats(true)
        .should_ignore_unknown_formats(false)
        // The pinned Python FormatChecker uses an at-sign test for idn-email.
        .with_format("idn-email", |value| value.contains('@'))
        .build(root.contents())
        .map_err(|_| Refusal::Setup(io::Error::other("could not compile pinned schemas")))?;
    validator.validate(bom).map_err(|error| {
        Refusal::Invalid(io::Error::other(format!(
            "schema rule {} at schema path {}",
            error.kind().keyword(),
            error.schema_path()
        )))
    })
}

fn load_registry(directory: &Path) -> io::Result<Registry<'static>> {
    let pins = read_bounded(regular_file(&directory.join("pin.toml"))?.0, 16 * 1024)?;
    let pins: Pins = toml::from_str(std::str::from_utf8(&pins).map_err(io::Error::other)?)
        .map_err(|_| io::Error::other("invalid CycloneDX pin file"))?;
    if pins.spec_version != "1.6" || pins.sha256.len() != PINNED_FILES.len() {
        return Err(io::Error::other(
            "expected exactly three CycloneDX 1.6 schema pins",
        ));
    }
    let mut registry = Registry::new().retriever(NoRetrieval);
    for name in PINNED_FILES {
        let expected = pins
            .sha256
            .get(name)
            .ok_or_else(|| io::Error::other("required schema pin is missing"))?;
        let bytes = read_bounded(regular_file(&directory.join(name))?.0, 2 * 1024 * 1024)?;
        if sha256(&bytes) != *expected {
            return Err(io::Error::other("pinned schema checksum differs"));
        }
        let schema = unique_json::parse(&bytes)
            .map_err(|_| io::Error::other("invalid pinned schema JSON"))?;
        let id = format!("http://cyclonedx.org/schema/{name}");
        if schema["$id"] != id || schema["$schema"] != "http://json-schema.org/draft-07/schema#" {
            return Err(io::Error::other("pinned schema identity differs"));
        }
        draft7::meta::validate(&schema)
            .map_err(|_| io::Error::other("invalid pinned Draft 7 schema"))?;
        registry = registry
            .add(id.as_str(), schema)
            .map_err(|_| io::Error::other("could not register pinned schema"))?;
    }
    registry
        .prepare()
        .map_err(|_| io::Error::other("schema reference is not pinned"))
}

struct NoRetrieval;

impl Retrieve for NoRetrieval {
    fn retrieve(
        &self,
        _uri: &Uri<String>,
    ) -> Result<Value, Box<dyn std::error::Error + Send + Sync>> {
        Err(io::Error::other("schema reference is not pinned").into())
    }
}
