//! Read-only documentation checks for the internal source tree.

mod contrast;
mod evidence;
mod markdown;

use std::{
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::Args;

const ROOT_DOCUMENTS: &[&str] = &[
    "README.md",
    "HANDOFF.md",
    "AGENTS.md",
    "CLAUDE.md",
    "research/g0/README.md",
    "research/g1/README.md",
];

#[derive(Args)]
pub(crate) struct CheckDocs {
    /// Internal checkout containing docs, the shared instructions, and research records.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
}

impl CheckDocs {
    pub(crate) fn run(&self) -> ExitCode {
        let mut errors = Vec::new();
        match verify(&self.repo, &mut errors) {
            Ok(summary) if errors.is_empty() => {
                println!("{summary}");
                ExitCode::SUCCESS
            }
            Ok(_) => {
                eprintln!("{}", errors.join("\n"));
                ExitCode::FAILURE
            }
            Err(error) => {
                eprintln!("documentation check: {error}");
                ExitCode::FAILURE
            }
        }
    }
}

fn verify(root: &Path, errors: &mut Vec<String>) -> io::Result<String> {
    let mut files = Vec::new();
    collect_markdown(&root.join("docs"), &mut files)?;
    files.sort_unstable();
    files.extend(ROOT_DOCUMENTS.iter().map(|name| root.join(name)));

    let mut check = markdown::Markdown::new(root, errors);
    let mut links = 0;
    for file in &files {
        links += check.document(file)?;
    }

    let preserved = evidence::preserved_documents(root, errors)?;
    let pairs = contrast::check(&root.join("docs/DESIGN.md"), errors)?;
    evidence::lint_receipt(root, errors)?;
    if read_text(&root.join("CLAUDE.md"))? != "@AGENTS.md\n" {
        errors.push("CLAUDE.md must import the shared AGENTS.md without copied rules".into());
    }
    Ok(format!(
        "PASS: {} documents, {links} local links, {preserved} preserved hashes, \
         {pairs} solid contrast pairs, Claude import",
        files.len()
    ))
}

fn collect_markdown(directory: &Path, files: &mut Vec<PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(directory).map_err(|error| path_error(directory, error))? {
        let entry = entry?;
        if entry.file_name() == "node_modules" {
            continue;
        }
        let path = entry.path();
        let kind = entry
            .file_type()
            .map_err(|error| path_error(&path, error))?;
        if entry.file_name().as_encoded_bytes().ends_with(b".md") {
            files.push(path.clone());
        }
        if kind.is_dir() {
            collect_markdown(&path, files)?;
        }
    }
    Ok(())
}

fn path_error(path: &Path, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{}: {error}", path.display()))
}

fn open_regular(path: &Path) -> io::Result<File> {
    let metadata = fs::metadata(path).map_err(|error| path_error(path, error))?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: expected a regular file", path.display()),
        ));
    }
    File::open(path).map_err(|error| path_error(path, error))
}

fn read_text(path: &Path) -> io::Result<String> {
    let mut content = String::new();
    open_regular(path)?
        .read_to_string(&mut content)
        .map_err(|error| path_error(path, error))?;
    if content.contains('\r') {
        content = content.replace("\r\n", "\n").replace('\r', "\n");
    }
    Ok(content)
}
