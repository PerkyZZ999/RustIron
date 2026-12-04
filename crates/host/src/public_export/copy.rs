//! Copy the curated source and render the public documentation.

use std::{
    fs::{self, OpenOptions, Permissions},
    io::{self, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};

use serde_json::{Value, json};

use super::{MAX_DEPTH, policy::Policy, render, tree::Tree};
use crate::command::read_bounded;

const README: &str = "scripts/release/public-README.md";
const SECURITY: &str = "scripts/release/public-SECURITY.md";

pub(super) fn run(repo: &Tree, stage: &Path, policy: &Policy) -> io::Result<Value> {
    let mut copy = Copy {
        repo,
        stage,
        policy,
        files: 0,
    };
    for required in &policy.required_files {
        copy.regular(Path::new(required))?;
    }
    for directory in &policy.source_dirs {
        copy.walk(Path::new(directory), 0)?;
    }

    let technical = copy.docs("docs/technical", |file| {
        !policy
            .excluded_technical_names
            .iter()
            .any(|excluded| file == excluded)
            && !policy
                .excluded_technical_prefixes
                .iter()
                .any(|prefix| file.starts_with(prefix))
    })?;
    let operator = copy.docs("docs/operator", |file| {
        !policy
            .excluded_operator_names
            .iter()
            .any(|excluded| file == excluded)
    })?;

    for (source, target) in [(README, "README.md"), (SECURITY, "SECURITY.md")] {
        let bytes = read_bounded(repo.regular(Path::new(source))?.0, 2 * 1024 * 1024)?;
        write_new(&stage.join(target), &bytes)?;
    }
    write_new(
        &stage.join("docs/README.md"),
        render::docs(&technical, &operator)?.as_bytes(),
    )?;
    write_new(
        &stage.join("docs/operator/README.md"),
        render::operator(&operator)?.as_bytes(),
    )?;
    Ok(json!({
        "schema": "rustiron-public-export/1",
        "exported_files": copy.files + 4,
        "technical_docs": technical.len(),
        "operator_docs": operator.len(),
    }))
}

struct Copy<'a> {
    repo: &'a Tree,
    stage: &'a Path,
    policy: &'a Policy,
    files: usize,
}

impl Copy<'_> {
    fn walk(&mut self, relative: &Path, depth: usize) -> io::Result<()> {
        if depth > MAX_DEPTH {
            return Err(io::Error::other("source exceeds directory depth limit"));
        }
        for (leaf, kind) in self.repo.entries(relative)? {
            if kind.is_symlink() {
                continue;
            }
            let path = relative.join(&leaf);
            if kind.is_dir() {
                if !self
                    .policy
                    .excluded_dir_names
                    .iter()
                    .any(|excluded| excluded == &leaf)
                {
                    self.walk(&path, depth + 1)?;
                }
                continue;
            }
            if !self.policy.skip_source_file(
                path.to_str()
                    .ok_or_else(|| io::Error::other("invalid source filename"))?,
                &leaf,
            ) {
                self.regular(&path)?;
            }
        }
        Ok(())
    }

    fn docs(&mut self, relative: &str, included: impl Fn(&str) -> bool) -> io::Result<Vec<String>> {
        let relative = Path::new(relative);
        let mut names = Vec::new();
        for (basename, kind) in self.repo.entries(relative)? {
            if kind.is_file() && basename.ends_with(".md") && included(&basename) {
                self.regular(&relative.join(&basename))?;
                names.push(basename);
            }
        }
        Ok(names)
    }

    fn regular(&mut self, relative: &Path) -> io::Result<()> {
        let (mut source, stat) = self.repo.regular(relative)?;
        let mode = if stat.st_mode & 0o111 == 0 {
            0o644
        } else {
            0o755
        };
        let mut destination = create_new(&self.stage.join(relative))?;
        io::copy(&mut source, &mut destination)?;
        destination.set_permissions(Permissions::from_mode(mode))?;
        self.files += 1;
        Ok(())
    }
}

fn create_new(path: &Path) -> io::Result<fs::File> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("export file has no parent"))?;
    fs::create_dir_all(parent)?;
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
}

fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = create_new(path)?;
    file.write_all(bytes)?;
    file.set_permissions(Permissions::from_mode(0o644))
}
