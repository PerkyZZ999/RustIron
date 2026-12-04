//! Prepare migration artifacts offline and verify an explicitly selected target.

mod media;
mod plan;
mod verify;

use std::{
    fmt::Write as _,
    io,
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::{Args, Subcommand};
use http::Uri;
use serde::{Deserialize, Serialize};

use crate::command::{read_bounded, regular_file};

const SCHEMA: &str = "rustiron-wp-to-emdash/1";
const MANIFEST: &str = "migration-manifest.json";
const CONTENT: &str = "content.json";
const MEDIA_INDEX: &str = "media-index.json";
const REDIRECTS: &str = "redirects.json";
const MAX_DOCUMENT_BYTES: usize = 128 * 1024 * 1024;

#[derive(Args)]
pub(crate) struct Migration {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Plan from a local WXR file and captured uploads.
    Plan(Plan),
    /// Compare a bundle with an explicit HTTP target and optional local database.
    Verify(Verify),
}

#[derive(Args)]
struct Plan {
    #[arg(long)]
    wxr: PathBuf,
    #[arg(long)]
    media_dir: PathBuf,
    #[arg(long)]
    source_origin: String,
    #[arg(long)]
    target_origin: String,
    #[arg(long)]
    out: PathBuf,
    #[arg(long)]
    capture_op: Option<String>,
}

#[derive(Args)]
struct Verify {
    #[arg(long)]
    bundle: PathBuf,
    #[arg(long)]
    base_url: String,
    #[arg(long)]
    host: Option<String>,
    #[arg(long)]
    sqlite: Option<PathBuf>,
}

impl Migration {
    pub(crate) fn run(&self) -> ExitCode {
        let result = match &self.command {
            Command::Plan(options) => plan::prepare(options).and_then(|manifest| render(&manifest)),
            Command::Verify(options) => verify::compare(options).and_then(|report| {
                if report.ok {
                    render(&report)
                } else {
                    let compact = serde_json::to_string(&report).map_err(io::Error::other)?;
                    Err(io::Error::other(compact))
                }
            }),
        };
        match result {
            Ok(json) => {
                print!("{json}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("ERROR: {error}");
                ExitCode::FAILURE
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Manifest {
    schema: String,
    source_origin: String,
    target_origin: String,
    capture_operation_id: Option<String>,
    wxr_sha256: String,
    content_sha256: String,
    media_index_sha256: String,
    redirects_sha256: String,
    counts: Counts,
}

#[derive(Serialize, Deserialize)]
struct Counts {
    posts: usize,
    pages: usize,
    published: usize,
    drafts: usize,
    authors: usize,
    attachments: usize,
    rewritten_links: usize,
    redirects: usize,
}

#[derive(Serialize, Deserialize)]
struct Content {
    authors: Vec<Author>,
    items: Vec<Item>,
}

#[derive(Serialize, Deserialize)]
struct Author {
    login: String,
    display_name: String,
}

#[derive(Serialize, Deserialize)]
struct Item {
    #[serde(rename = "type")]
    kind: String,
    status: String,
    title: String,
    slug: String,
    author: String,
    published_at: String,
    source_path: String,
    target_path: String,
    categories: Vec<Term>,
    tags: Vec<Term>,
    body: String,
    excerpt: String,
}

#[derive(Serialize, Deserialize)]
struct Term {
    slug: String,
    name: String,
}

#[derive(Serialize, Deserialize)]
struct MediaIndex {
    attachments: Vec<Attachment>,
}

#[derive(Serialize, Deserialize)]
struct Attachment {
    title: String,
    source_url: String,
    rel_path: String,
    target_path: String,
    sha256: String,
    bytes: u64,
}

#[derive(Serialize, Deserialize)]
struct Redirects {
    redirects: Vec<Redirect>,
}

#[derive(Serialize, Deserialize)]
struct Redirect {
    from: String,
    to: String,
    status: u16,
}

fn load(path: &Path) -> io::Result<Vec<u8>> {
    let (file, _) = regular_file(path)?;
    read_bounded(file, MAX_DOCUMENT_BYTES)
}

fn render(value: &impl Serialize) -> io::Result<String> {
    let value = serde_json::to_value(value).map_err(io::Error::other)?;
    let pretty = serde_json::to_string_pretty(&value).map_err(io::Error::other)?;
    // The Python bundle schema hashes pretty JSON with ASCII escapes.
    let mut escaped = String::with_capacity(pretty.len() + 1);
    for ch in pretty.chars() {
        if ch.is_ascii() && !ch.is_ascii_control() || ch == '\n' {
            escaped.push(ch);
        } else {
            for unit in ch.encode_utf16(&mut [0; 2]) {
                write!(escaped, "\\u{unit:04x}").map_err(io::Error::other)?;
            }
        }
    }
    escaped.push('\n');
    if escaped.len() > MAX_DOCUMENT_BYTES {
        return Err(io::Error::other(
            "migration document exceeds its size limit",
        ));
    }
    Ok(escaped)
}

fn http_url(value: &str) -> io::Result<Uri> {
    let url: Uri = value
        .parse()
        .map_err(|_| io::Error::other("invalid HTTP URL"))?;
    if !matches!(url.scheme_str(), Some("http" | "https"))
        || !url.authority().is_some_and(|authority| {
            !authority.host().is_empty() && !authority.as_str().contains('@')
        })
        || value
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b'\\')
    {
        return Err(io::Error::other("expected an HTTP URL without credentials"));
    }
    Ok(url)
}
