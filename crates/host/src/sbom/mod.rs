//! Generate and verify the release CycloneDX document against trusted local inputs.

mod provenance;
mod schema;

use std::{
    io::{self, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::{Args, Subcommand};
use serde::Serialize;
use serde_json::{Serializer, Value, ser::PrettyFormatter};
use sha2::{Digest, Sha256};

use crate::{
    command::{read_bounded, regular_file},
    unique_json,
    updater::output,
};

const MAX_BOM_BYTES: usize = 4 * 1024 * 1024;

#[derive(Args)]
pub(crate) struct Sbom {
    /// Checkout containing Cargo.lock, the native SQLite pin, and the pinned schemas.
    #[arg(long, default_value = ".", global = true)]
    repo: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a deterministic CycloneDX 1.6 document from the locked offline Cargo graph.
    Generate { output: PathBuf },
    /// Check Cargo and SQLite input provenance.
    Check { sbom: PathBuf },
    /// Validate the full pinned CycloneDX 1.6 schema offline.
    Validate { sbom: PathBuf },
}

impl Sbom {
    pub(crate) fn run(self) -> ExitCode {
        match self.command {
            Command::Generate { output } => match generate(&self.repo, &output) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("REFUSED {error}");
                    ExitCode::FAILURE
                }
            },
            Command::Check { sbom } => match load_document(&sbom)
                .and_then(|document| provenance::Inputs::load(&self.repo)?.check(&document))
            {
                Ok(()) => {
                    println!("sbom check: PASS");
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    println!("FAIL: {error}\nsbom check: FAIL");
                    ExitCode::FAILURE
                }
            },
            Command::Validate { sbom } => {
                let document = load_document(&sbom);
                match document
                    .map_err(schema::Refusal::Invalid)
                    .and_then(|document| schema::validate(&self.repo, &document))
                {
                    Ok(()) => {
                        println!("PASS: pinned CycloneDX 1.6 schema and all declared formats");
                        ExitCode::SUCCESS
                    }
                    Err(schema::Refusal::Invalid(error)) => {
                        println!("INVALID: {error}");
                        ExitCode::FAILURE
                    }
                    Err(schema::Refusal::Setup(error)) => {
                        eprintln!("ERROR: schema or validator setup invalid: {error}");
                        ExitCode::from(2)
                    }
                }
            }
        }
    }
}

fn generate(repo: &Path, destination: &Path) -> io::Result<()> {
    let inputs = provenance::Inputs::load(repo)?;
    let document = inputs.generate(repo)?;
    // The on-disk format uses one space of indentation and a final newline.
    output::write_file(destination, |file| {
        let mut buffered = io::BufWriter::with_capacity(64 * 1024, file);
        let mut serializer =
            Serializer::with_formatter(&mut buffered, PrettyFormatter::with_indent(b" "));
        document
            .serialize(&mut serializer)
            .map_err(io::Error::other)?;
        buffered.write_all(b"\n")?;
        buffered.flush()
    })
}

fn load_document(path: &Path) -> io::Result<Value> {
    let bytes = read_bounded(
        regular_file(path)
            .map_err(|_| io::Error::other("expected a regular SBOM file"))?
            .0,
        MAX_BOM_BYTES,
    )
    .map_err(|_| io::Error::other("could not read a bounded SBOM file"))?;
    unique_json::parse(&bytes)
        .map_err(|_| io::Error::other("expected UTF-8 JSON with unique object members"))
}

fn sha256(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}
