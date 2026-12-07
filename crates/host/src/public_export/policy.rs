//! Read the internal export policy without placing it in the distributable binary.

use std::{io, path::Path};

use regex::RegexSet;
use serde::Deserialize;

use super::tree::Tree;
use crate::command::read_bounded;

pub(super) const POLICY_PATH: &str = "scripts/release/public-export-policy.json";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Policy {
    schema: String,
    pub(super) required_files: Vec<String>,
    pub(super) source_dirs: Vec<String>,
    pub(super) excluded_dir_names: Vec<String>,
    pub(super) excluded_file_suffixes: Vec<String>,
    pub(super) excluded_technical_prefixes: Vec<String>,
    pub(super) excluded_technical_names: Vec<String>,
    pub(super) excluded_operator_names: Vec<String>,
    pub(super) excluded_source_paths: Vec<String>,
    pub(super) forbidden_paths: Vec<String>,
    content_rules: Vec<Rule>,
    pub(super) secret_pattern_allowlist: Vec<String>,
    pub(super) curated_docs: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    label: String,
    pattern: String,
}

impl Policy {
    pub(super) fn load(repo: &Tree) -> io::Result<Self> {
        let (file, _) = repo.regular(Path::new(POLICY_PATH)).map_err(|error| {
            io::Error::other(format!("read internal public export policy: {error}"))
        })?;
        let policy: Self = serde_json::from_slice(&read_bounded(file, 64 * 1024)?)
            .map_err(|_| io::Error::other("invalid internal public export policy"))?;
        if policy.schema != "rustiron-public-export-policy/1"
            || policy.required_files.is_empty()
            || policy.source_dirs.is_empty()
            || policy.forbidden_paths.is_empty()
            || policy.content_rules.is_empty()
            || policy.curated_docs.is_empty()
            || !policy
                .forbidden_paths
                .iter()
                .any(|path| path == POLICY_PATH)
            || !policy
                .excluded_source_paths
                .iter()
                .any(|path| path == POLICY_PATH)
        {
            return Err(io::Error::other("incomplete internal public export policy"));
        }
        for path in policy
            .required_files
            .iter()
            .chain(&policy.source_dirs)
            .chain(&policy.excluded_source_paths)
            .chain(&policy.forbidden_paths)
            .chain(&policy.secret_pattern_allowlist)
            .chain(&policy.curated_docs)
        {
            if path.contains('\\') || path.split('/').any(|part| matches!(part, "" | "." | "..")) {
                return Err(io::Error::other("invalid relative path in export policy"));
            }
        }
        Ok(policy)
    }

    pub(super) fn rule_set(&self) -> io::Result<(Vec<&str>, RegexSet)> {
        let mut labels = Vec::with_capacity(self.content_rules.len());
        let mut patterns = Vec::with_capacity(self.content_rules.len());
        for rule in &self.content_rules {
            if rule.label.is_empty()
                || !rule
                    .label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
            {
                return Err(io::Error::other("invalid public audit rule label"));
            }
            labels.push(rule.label.as_str());
            patterns.push(rule.pattern.as_str());
        }
        let set = RegexSet::new(patterns)
            .map_err(|_| io::Error::other("invalid pattern in public audit rules"))?;
        Ok((labels, set))
    }

    pub(super) fn skip_source_file(&self, path: &str, name: &str) -> bool {
        self.excluded_source_paths.iter().any(|entry| entry == path)
            || name == ".env"
            || name.starts_with(".env.")
            || self
                .excluded_file_suffixes
                .iter()
                .any(|suffix| name.ends_with(suffix))
    }
}
