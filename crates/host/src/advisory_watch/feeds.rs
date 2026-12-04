//! Keep fixture replay fully offline and restrict online lookups to public sources.

use std::{collections::BTreeMap, io, time::Duration};

use serde_json::{Value, json};

use super::{inputs::MAX_FEED_BYTES, osv::Ecosystem};
use crate::{unique_json, updater::transport};

const OSV_BATCH: &str = "https://api.osv.dev/v1/querybatch";
const OSV_RECORDS: &str = "https://api.osv.dev/v1/vulns";
const ALMA_ERRATA: &str = "https://errata.almalinux.org/10/errata.json";

pub(super) trait Feed {
    fn batch(&mut self, ecosystem: Ecosystem, queries: Vec<Value>) -> io::Result<Value>;
    fn osv_record(&mut self, entry: &Value) -> io::Result<Value>;
    fn almalinux(&mut self) -> io::Result<Value>;
}

pub(super) enum Feeds {
    Offline(Value),
    Online {
        timeout: Duration,
        details: BTreeMap<String, Value>,
    },
}

impl Feed for Feeds {
    fn batch(&mut self, ecosystem: Ecosystem, queries: Vec<Value>) -> io::Result<Value> {
        match self {
            Self::Online { timeout, .. } => {
                request(OSV_BATCH, Some(&json!({"queries": queries})), *timeout)
            }
            Self::Offline(bundle) => {
                let key = ecosystem.label();
                let indexed = bundle[key]
                    .as_object()
                    .ok_or_else(|| io::Error::other(format!("offline bundle missing {key}")))?;
                let results = queries
                    .iter()
                    .map(|query| {
                        let lookup = format!(
                            "{}@{}",
                            super::string(&query["package"]["name"]),
                            super::string(&query["version"])
                        );
                        match indexed.get(&lookup) {
                            Some(vulnerabilities) => json!({"vulns": vulnerabilities}),
                            None => json!({}),
                        }
                    })
                    .collect::<Vec<_>>();
                Ok(json!({"results": results}))
            }
        }
    }

    fn osv_record(&mut self, entry: &Value) -> io::Result<Value> {
        match self {
            Self::Offline(_) => Ok(entry.clone()),
            Self::Online { timeout, details } => {
                let id = super::string(&entry["id"]);
                if id.len() > 128
                    || !id.starts_with(|ch: char| ch.is_ascii_alphanumeric())
                    || !id
                        .bytes()
                        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'.' | b'-' | b'_'))
                {
                    return Err(io::Error::other("malformed OSV advisory identifier"));
                }
                if let Some(record) = details.get(id) {
                    return Ok(record.clone());
                }
                if details.len() >= 5000 {
                    return Err(io::Error::other("OSV detail request limit exceeded"));
                }
                let record = request(&format!("{OSV_RECORDS}/{id}"), None, *timeout)?;
                if record["id"] != id || !record["affected"].is_array() {
                    return Err(io::Error::other("malformed OSV advisory record"));
                }
                details.insert(id.to_owned(), record.clone());
                Ok(record)
            }
        }
    }

    fn almalinux(&mut self) -> io::Result<Value> {
        match self {
            Self::Online { timeout, .. } => request(ALMA_ERRATA, None, *timeout),
            Self::Offline(bundle) if bundle["almalinux_errata"].is_null() => {
                Err(io::Error::other("offline bundle missing almalinux_errata"))
            }
            Self::Offline(bundle) => Ok(bundle["almalinux_errata"].clone()),
        }
    }
}

fn request(url: &str, payload: Option<&Value>, timeout: Duration) -> io::Result<Value> {
    let bytes = payload
        .map(serde_json::to_vec)
        .transpose()
        .map_err(io::Error::other)?;
    let data =
        transport::advisory(url, MAX_FEED_BYTES, timeout, bytes.as_deref()).map_err(|error| {
            if error.kind() == io::ErrorKind::FileTooLarge {
                io::Error::other("feed answer exceeds size limit")
            } else {
                io::Error::other("feed request failed")
            }
        })?;
    unique_json::parse(&data).map_err(|_| io::Error::other("feed answer is not valid JSON"))
}
