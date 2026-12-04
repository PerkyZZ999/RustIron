//! Audit the actual snapshot and report rule labels without exposing matched content.

use std::{io, path::Path};

use regex::Regex;
use serde_json::{Value, json};

use super::{MAX_DEPTH, policy::Policy, tree::Tree};
use crate::command::read_bounded;

const MAX_TEXT_BYTES: usize = 2 * 1024 * 1024;
const MAX_FINDINGS: usize = 30;

pub(super) fn run(root: &Path, policy: &Policy) -> io::Result<Value> {
    let mut audit = Audit {
        root: Tree::open(root)?,
        rules: policy.rules()?,
        allowlist: &policy.secret_pattern_allowlist,
        findings: Vec::new(),
        scanned: 0,
    };
    for path in &policy.forbidden_paths {
        if audit.root.forbidden_exists(Path::new(path))? {
            audit.record(format!("forbidden internal path present: {path}"));
        }
    }
    audit.walk(Path::new(""), 0)?;
    audit.curated_links(&policy.curated_docs)?;
    if !audit.findings.is_empty() {
        return Err(io::Error::other(format!(
            "public hygiene audit failed:\n  - {}",
            audit.findings.join("\n  - ")
        )));
    }
    Ok(json!({"scanned_text_files": audit.scanned, "violations": 0, "broken_curated_links": 0}))
}

struct Audit<'a> {
    root: Tree,
    rules: Vec<(&'a str, Regex)>,
    allowlist: &'a [String],
    findings: Vec<String>,
    scanned: usize,
}

impl Audit<'_> {
    fn record(&mut self, finding: String) {
        if self.findings.len() < MAX_FINDINGS {
            self.findings.push(finding);
        }
    }

    fn walk(&mut self, relative: &Path, depth: usize) -> io::Result<()> {
        if depth > MAX_DEPTH {
            return Err(io::Error::other(
                "public export exceeds directory depth limit",
            ));
        }
        for (leaf, kind) in self.root.entries(relative)? {
            let path = relative.join(leaf);
            let label = path
                .to_str()
                .ok_or_else(|| io::Error::other("non-UTF-8 export path"))?;
            if label == ".git" && kind.is_dir() {
                continue;
            }
            if self
                .rules
                .iter()
                .any(|(_, pattern)| pattern.is_match(label))
            {
                self.record("private content matched in an export path".into());
                continue;
            }
            if kind.is_dir() {
                self.walk(&path, depth + 1)?;
            } else if kind.is_file() {
                self.scan_file(label, &path)?;
            } else if kind.is_symlink() {
                self.record(format!("symlink present in export: {label}"));
            } else {
                self.record(format!("non-regular entry present in export: {label}"));
            }
        }
        Ok(())
    }

    fn scan_file(&mut self, label: &str, file: &Path) -> io::Result<()> {
        let (file, stat) = self
            .root
            .regular(file)
            .map_err(|error| io::Error::other(format!("read public file {label}: {error}")))?;
        if u64::try_from(stat.st_size).map_err(io::Error::other)? > MAX_TEXT_BYTES as u64 {
            return Ok(());
        }
        let contents = read_bounded(file, MAX_TEXT_BYTES)?;
        if contents.contains(&0) {
            return Ok(());
        }
        self.scanned += 1;
        let text = String::from_utf8_lossy(&contents);
        let allowed = self.allowlist.iter().any(|path| path == label);
        let matches = self
            .rules
            .iter()
            .filter(|(rule, pattern)| {
                !(allowed && matches!(*rule, "private_key" | "aws_key")) && pattern.is_match(&text)
            })
            .map(|(rule, _)| format!("{rule} matched in {label}"))
            .collect::<Vec<_>>();
        for finding in matches {
            self.record(finding);
        }
        Ok(())
    }

    fn curated_links(&mut self, documents: &[String]) -> io::Result<()> {
        let patterns = [
            Regex::new(r"\[[^\]]+\]\(([^)#\s]+)(?:#[^)\s]*)?\)").map_err(io::Error::other)?,
            Regex::new(r##"\b(?:src|srcset)="([^"#\s]+)(?:#[^"\s]*)?""##)
                .map_err(io::Error::other)?,
        ];
        for name in documents {
            let path = Path::new(name);
            let Ok((file, _)) = self.root.regular(path) else {
                self.record(format!("missing or non-regular curated doc: {name}"));
                continue;
            };
            let text =
                String::from_utf8(read_bounded(file, MAX_TEXT_BYTES)?).map_err(io::Error::other)?;
            let parent = path
                .parent()
                .ok_or_else(|| io::Error::other("curated document has no parent"))?;
            for target in patterns.iter().flat_map(|pattern| {
                pattern
                    .captures_iter(&text)
                    .map(|capture| capture.extract::<1>().1[0])
            }) {
                if ["http://", "https://", "mailto:"]
                    .iter()
                    .any(|prefix| target.starts_with(prefix))
                {
                    continue;
                }
                if !self.root.link_target_exists(&parent.join(target)) {
                    if self
                        .rules
                        .iter()
                        .any(|(_, pattern)| pattern.is_match(target))
                    {
                        self.record(format!("broken curated link in {name}"));
                    } else {
                        self.record(format!("broken curated link: {name} -> {target}"));
                    }
                }
            }
        }
        Ok(())
    }
}
