//! Rustiron build tooling: the pinned native SQLite and the reproducible build check.
//!
//! This binary does not link SQLite, so it runs before the rest of the workspace builds.

mod repro;
mod sqlite;

use std::{
    fs::File,
    io::{self, Read},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::{Parser, Subcommand, ValueEnum};
use rustix::{
    fs::OFlags,
    rand::{GetRandomFlags, getrandom},
};
use serde_json::Value;
use sha2::{Digest, Sha256};

#[derive(Parser)]
#[command(name = "rustiron-build", about = "Rustiron build tooling")]
struct Cli {
    /// Repository checkout.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// The pinned, unmodified upstream SQLite.
    #[command(subcommand)]
    Sqlite(SqliteCommand),
    /// Two complete pinned release builds, each with its own native SQLite.
    Repro {
        #[arg(value_enum)]
        action: Action,
        /// A new directory for `build`, or a completed one for `check`.
        output: PathBuf,
    },
}

#[derive(Subcommand)]
enum SqliteCommand {
    /// Check `target/native/sqlite-VERSION`, building it from the downloaded archive if it is absent.
    Prepare {
        /// Allow one HTTPS download of the pinned archive.
        #[arg(long)]
        fetch: bool,
    },
    /// Build the native library twice without the normal cache, and compare.
    Repro {
        #[arg(value_enum)]
        action: Action,
        /// A new directory for `build`, or a completed one for `check`.
        output: PathBuf,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum Action {
    Build,
    Check,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let root = match cli.repo.canonicalize() {
        Ok(root) => root,
        Err(error) => return failure(&format!("repository: {error}")),
    };
    match cli.command {
        Commands::Sqlite(SqliteCommand::Prepare { fetch }) => {
            let result = sqlite::Pin::load(&root).and_then(|(pin, _)| {
                sqlite::prepare(&root, fetch, &pin.default_destination(&root), &[])
            });
            match result {
                Ok(receipt) => print(&receipt, ExitCode::SUCCESS),
                Err(error) => {
                    eprintln!("ERROR: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        Commands::Sqlite(SqliteCommand::Repro { action, output }) => {
            let output = absolute(&output);
            let result = match action {
                Action::Build => sqlite::build_twice(&root, &output),
                Action::Check => sqlite::compare(&root, &output),
            };
            verdict(
                result,
                "native input or output is missing, or the native build or cache validation failed",
            )
        }
        Commands::Repro { action, output } => {
            let output = absolute(&output);
            verdict(
                repro::run(&root, matches!(action, Action::Build), &output),
                "build, tool/source-input, inventory or private SQLite linkage verification failed; inspect output and use unchanged inputs",
            )
        }
    }
}

fn absolute(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_owned())
}

/// Exit 0 for a reproducible result, 1 for differences, 2 for an error.
fn verdict(result: io::Result<Value>, problem: &str) -> ExitCode {
    match result {
        Ok(result) => {
            let different = result["differences"]
                .as_array()
                .is_none_or(|list| !list.is_empty());
            print(
                &result,
                if different {
                    ExitCode::from(1)
                } else {
                    ExitCode::SUCCESS
                },
            )
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            failure("output exists; choose a fresh output directory")
        }
        Err(error) => failure(&format!("{problem}: {error}")),
    }
}

fn failure(message: &str) -> ExitCode {
    eprintln!("ERROR: {message}");
    ExitCode::from(2)
}

fn print(value: &Value, code: ExitCode) -> ExitCode {
    match serde_json::to_string_pretty(value) {
        Ok(text) => {
            println!("{text}");
            code
        }
        Err(error) => failure(&error.to_string()),
    }
}

/// Read a regular file, without following a final symlink, up to `limit` bytes.
pub(crate) fn read_limited(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let file = open_regular(path)?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(sqlite::invalid("input file is too large"));
    }
    Ok(bytes)
}

pub(crate) fn open_regular(path: &Path) -> io::Result<File> {
    let file = File::options()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(sqlite::invalid("expected a regular file"));
    }
    Ok(file)
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

pub(crate) fn sha256_file(path: &Path) -> io::Result<String> {
    let mut file = open_regular(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0; 16 * 1024];
    loop {
        match file.read(&mut buffer)? {
            0 => return Ok(hex(&hasher.finalize())),
            read => hasher.update(&buffer[..read]),
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Return `prefix` followed by 128 random bits in hex.
pub(crate) fn unique_name(prefix: &str) -> io::Result<String> {
    let mut nonce = [0; 16];
    if getrandom(&mut nonce, GetRandomFlags::empty())? != nonce.len() {
        return Err(io::Error::other("short random read"));
    }
    Ok(format!("{prefix}{:032x}", u128::from_ne_bytes(nonce)))
}
