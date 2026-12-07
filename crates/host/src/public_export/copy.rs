//! Copy the curated source and render the public documentation.

use std::{
    collections::{BTreeSet, HashSet},
    fs::{self, OpenOptions, Permissions},
    io::{self, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use serde_json::{Value, json};

use super::{MAX_DEPTH, policy::Policy, render, tree::Tree};
use crate::command::read_bounded;

const README: &str = "scripts/release/public-README.md";
const SECURITY: &str = "scripts/release/public-SECURITY.md";

/// Copy the policy's files that Git tracks. `tracked` holds the paths from `git ls-files`.
pub(super) fn run(
    repo: &Tree,
    stage: &Path,
    policy: &Policy,
    tracked: &BTreeSet<String>,
) -> io::Result<Value> {
    let mut copy = Copy {
        repo,
        stage,
        policy,
        tracked,
        created_dirs: HashSet::new(),
        skipped: Vec::new(),
        files: 0,
    };
    for required in &policy.required_files {
        copy.committed(required)?;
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
        copy.committed(source)?;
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
        "skipped_untracked": copy.skipped,
    }))
}

struct Copy<'a> {
    repo: &'a Tree,
    stage: &'a Path,
    policy: &'a Policy,
    tracked: &'a BTreeSet<String>,
    created_dirs: HashSet<PathBuf>,
    skipped: Vec<String>,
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
            let name = path
                .to_str()
                .ok_or_else(|| io::Error::other("invalid source filename"))?;
            if !self.policy.skip_source_file(name, &leaf) && self.is_tracked(name) {
                self.regular(&path)?;
            }
        }
        Ok(())
    }

    fn docs(&mut self, relative: &str, included: impl Fn(&str) -> bool) -> io::Result<Vec<String>> {
        let relative = Path::new(relative);
        let mut names = Vec::new();
        for (basename, kind) in self.repo.entries(relative)? {
            let path = relative.join(&basename);
            if kind.is_file()
                && basename.ends_with(".md")
                && included(&basename)
                && self.is_tracked(
                    path.to_str()
                        .ok_or_else(|| io::Error::other("invalid document filename"))?,
                )
            {
                self.regular(&path)?;
                names.push(basename);
            }
        }
        Ok(names)
    }

    /// Untracked files (build output, local notes) never leave the checkout.
    fn is_tracked(&mut self, path: &str) -> bool {
        let tracked = self.tracked.contains(path);
        if !tracked {
            self.skipped.push(path.to_owned());
        }
        tracked
    }

    fn committed(&self, path: &str) -> io::Result<()> {
        if self.tracked.contains(path) {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "required export file is not tracked by Git: {path}"
            )))
        }
    }

    fn regular(&mut self, relative: &Path) -> io::Result<()> {
        let (mut source, stat) = self.repo.regular(relative)?;
        let mode = if stat.st_mode & 0o111 == 0 {
            0o644
        } else {
            0o755
        };
        let destination_path = self.stage.join(relative);
        let parent = destination_path
            .parent()
            .ok_or_else(|| io::Error::other("export file has no parent"))?;
        if !self.created_dirs.contains(parent) {
            fs::create_dir_all(parent)?;
            self.created_dirs.insert(parent.to_path_buf());
        }
        let mut destination = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&destination_path)?;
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
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)
}

fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = create_new(path)?;
    file.write_all(bytes)?;
    file.set_permissions(Permissions::from_mode(0o644))
}

#[cfg(test)]
mod tests {
    use serde_json::from_value;

    use super::*;

    fn policy() -> Policy {
        from_value(json!({
            "schema": "rustiron-public-export-policy/1",
            "required_files": ["LICENSE"],
            "source_dirs": ["src"],
            "excluded_dir_names": [],
            "excluded_file_suffixes": [],
            "excluded_technical_prefixes": [],
            "excluded_technical_names": [],
            "excluded_operator_names": [],
            "excluded_source_paths": [],
            "forbidden_paths": ["x"],
            "content_rules": [{"label": "x", "pattern": "x"}],
            "secret_pattern_allowlist": [],
            "curated_docs": ["README.md"],
        }))
        .unwrap()
    }

    #[test]
    fn untracked_files_stay_behind_and_untracked_required_files_refuse() {
        let root = std::env::temp_dir().join(crate::workspace::unique_name("export-").unwrap());
        let repo = root.join("repo");
        for (path, body) in [
            ("LICENSE", "license"),
            (README, "readme"),
            (SECURITY, "security"),
            ("src/lib.rs", "code"),
            ("src/default_1.profraw", "coverage"),
            ("docs/technical/A.md", "a"),
            ("docs/technical/NOTES.md", "local"),
            ("docs/operator/B.md", "b"),
        ] {
            let path = repo.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, body).unwrap();
        }
        let mut tracked: BTreeSet<String> = [
            "LICENSE",
            README,
            SECURITY,
            "src/lib.rs",
            "docs/technical/A.md",
            "docs/operator/B.md",
        ]
        .map(str::to_owned)
        .into();
        let tree = Tree::open(&repo).unwrap();

        let stage = root.join("stage");
        let report = run(&tree, &stage, &policy(), &tracked).unwrap();
        assert_eq!(
            report["skipped_untracked"],
            json!(["src/default_1.profraw", "docs/technical/NOTES.md"])
        );
        assert!(stage.join("src/lib.rs").is_file());
        assert!(!stage.join("src/default_1.profraw").exists());
        assert!(!stage.join("docs/technical/NOTES.md").exists());
        let index = fs::read_to_string(stage.join("docs/README.md")).unwrap();
        assert!(index.contains("A.md") && !index.contains("NOTES.md"));

        tracked.remove("LICENSE");
        let error = run(&tree, &root.join("stage2"), &policy(), &tracked).unwrap_err();
        assert_eq!(
            error.to_string(),
            "required export file is not tracked by Git: LICENSE"
        );
        fs::remove_dir_all(root).unwrap();
    }
}
