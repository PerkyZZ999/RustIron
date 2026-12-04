//! Resolve batched package matches, including subsequent OSV result pages.

use std::io;

use serde_json::{Value, json};

use super::{Finding, feeds::Feed, inputs::Package, sanitize, severity, string, summary};

const BATCH_SIZE: usize = 500;
const MAX_PAGES: usize = 64;

#[derive(Clone, Copy)]
pub(super) enum Ecosystem {
    Crates,
    Npm,
}

impl Ecosystem {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Crates => "osv_crates",
            Self::Npm => "osv_npm",
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Crates => "crates.io",
            Self::Npm => "npm",
        }
    }
}

pub(super) fn check(
    packages: &[Package],
    ecosystem: Ecosystem,
    feed: &mut impl Feed,
) -> io::Result<Vec<Finding>> {
    let mut findings = Vec::new();
    for batch in packages.chunks(BATCH_SIZE) {
        read_pages(batch, ecosystem, feed, &mut findings)?;
    }
    Ok(findings)
}

fn read_pages(
    batch: &[Package],
    ecosystem: Ecosystem,
    feed: &mut impl Feed,
    findings: &mut Vec<Finding>,
) -> io::Result<()> {
    let mut pending = batch
        .iter()
        .map(|package| (package, None))
        .collect::<Vec<(&Package, Option<String>)>>();
    for _ in 0..MAX_PAGES {
        let queries = pending
            .iter()
            .map(|(package, token)| {
                let mut query = json!({
                    "package": {"name": package.name, "ecosystem": ecosystem.name()},
                    "version": package.version,
                });
                if let Some(token) = token {
                    query["page_token"] = json!(token);
                }
                query
            })
            .collect();
        let response = feed.batch(ecosystem, queries)?;
        let results = response["results"].as_array().ok_or_else(|| {
            io::Error::other(format!("malformed OSV response for {}", ecosystem.label()))
        })?;
        if results.len() != pending.len() {
            return Err(io::Error::other(format!(
                "OSV batch length mismatch for {}",
                ecosystem.label()
            )));
        }

        let mut next = Vec::new();
        for ((package, previous), result) in pending.into_iter().zip(results) {
            append_matches(package, ecosystem, feed, result, findings)?;
            if let Some(token) = page_token(result)? {
                if previous.as_deref() == Some(token) {
                    return Err(io::Error::other("OSV repeated a page token"));
                }
                next.push((package, Some(token.to_owned())));
            }
        }
        if next.is_empty() {
            return Ok(());
        }
        pending = next;
    }
    Err(io::Error::other("OSV pagination limit exceeded"))
}

fn page_token(result: &Value) -> io::Result<Option<&str>> {
    if result["next_page_token"].is_null() {
        return Ok(None);
    }
    match result["next_page_token"].as_str() {
        Some("") => Ok(None),
        Some(token) if token.len() <= 4096 => Ok(Some(token)),
        _ => Err(io::Error::other("invalid OSV page token")),
    }
}

fn append_matches(
    package: &Package,
    ecosystem: Ecosystem,
    feed: &mut impl Feed,
    result: &Value,
    findings: &mut Vec<Finding>,
) -> io::Result<()> {
    if !result.is_object() {
        return Err(io::Error::other("malformed OSV result"));
    }
    let entries = result.get("vulns").filter(|value| !value.is_null());
    let Some(entries) = entries else {
        return Ok(());
    };
    for entry in entries
        .as_array()
        .ok_or_else(|| io::Error::other("malformed OSV advisory list"))?
    {
        let id = string(&entry["id"]);
        if id.is_empty() {
            return Err(io::Error::other("malformed OSV advisory identifier"));
        }
        let record = feed.osv_record(entry)?;
        let (severity, sla_hours) = severity(&record["database_specific"]["severity"]);
        findings.push(Finding {
            source: ecosystem.label(),
            component: sanitize(&package.name, 128),
            installed_version: sanitize(&package.version, 64),
            advisory_id: sanitize(id, 64),
            severity,
            sla_hours,
            fixed_version: fixed_version(&record, ecosystem, &package.name),
            summary: summary(&record["summary"], &record["details"]),
            next_action: "Review advisory, prepare tested patch, run all required gates, and request owner signature.",
        });
    }
    Ok(())
}

fn fixed_version(record: &Value, ecosystem: Ecosystem, name: &str) -> Option<String> {
    record["affected"]
        .as_array()?
        .iter()
        .filter(|scope| {
            scope["package"]["ecosystem"] == ecosystem.name() && scope["package"]["name"] == name
        })
        .filter_map(|scope| scope["ranges"].as_array())
        .flatten()
        .filter_map(|range| range["events"].as_array())
        .flatten()
        .find_map(|event| event["fixed"].as_str().map(|fixed| sanitize(fixed, 64)))
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;

    struct Fixture {
        requests: Vec<Vec<Value>>,
        pages: VecDeque<Value>,
        fetched: Vec<String>,
    }

    impl Feed for Fixture {
        fn batch(&mut self, _: Ecosystem, queries: Vec<Value>) -> io::Result<Value> {
            self.requests.push(queries);
            self.pages
                .pop_front()
                .ok_or_else(|| io::Error::other("unexpected fixture page"))
        }

        fn osv_record(&mut self, entry: &Value) -> io::Result<Value> {
            self.fetched.push(string(&entry["id"]).to_owned());
            Ok(json!({
                "id": entry["id"],
                "database_specific": {"severity": "high"},
                "affected": [{
                    "package": {"ecosystem": "npm", "name": "second"},
                    "ranges": [{"events": [{"fixed": "1.2.3"}]}],
                }],
            }))
        }

        fn almalinux(&mut self) -> io::Result<Value> {
            Err(io::Error::other("unexpected AlmaLinux lookup"))
        }
    }

    #[test]
    fn fetches_remaining_matches_and_hydrates_each_returned_identifier() {
        let packages = [
            Package {
                name: "first".into(),
                version: "0.1.0".into(),
            },
            Package {
                name: "second".into(),
                version: "0.2.0".into(),
            },
        ];
        let mut feed = Fixture {
            requests: Vec::new(),
            pages: VecDeque::from([
                json!({"results":[{},{"next_page_token":"page-2","vulns":[{"id":"FIXTURE-1"}]}]}),
                json!({"results":[{"vulns":[{"id":"FIXTURE-2"}]}]}),
            ]),
            fetched: Vec::new(),
        };
        let findings = check(&packages, Ecosystem::Npm, &mut feed).unwrap();
        assert_eq!(feed.fetched, ["FIXTURE-1", "FIXTURE-2"]);
        assert_eq!(
            feed.requests[1],
            [json!({ "package": {"ecosystem":"npm","name":"second"},
                     "version": "0.2.0", "page_token": "page-2"})]
        );
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[1].fixed_version.as_deref(), Some("1.2.3"));
        assert_eq!(findings[1].sla_hours, 48);
    }

    #[test]
    fn repeated_pagination_token_refuses_an_incomplete_feed() {
        let package = Package {
            name: "example".into(),
            version: "1.0".into(),
        };
        let page = json!({"results":[{"next_page_token":"again"}]});
        let mut feed = Fixture {
            requests: Vec::new(),
            pages: VecDeque::from([page.clone(), page]),
            fetched: Vec::new(),
        };
        assert_eq!(
            check(&[package], Ecosystem::Npm, &mut feed)
                .err()
                .unwrap()
                .to_string(),
            "OSV repeated a page token"
        );
    }
}
