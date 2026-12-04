//! Build the deterministic signed-plan input for a managed WordPress update.

mod archive;
pub(crate) mod page_cache;
mod release;
pub(crate) mod watch;

use std::{
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    fmt::Write as _,
    io,
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::Args;
use rustiron_contracts::approval::{CORE_SLUG, ComponentSlug, ComponentVersion, UpdateKind};

use crate::update::hash_bytes;

const SCHEMA: &str = "rustiron-wordpress-update/1";
const MAX_COMPONENTS: usize = 8;
const MAX_RECIPE: usize = 256 * 1024 * 1024;

#[derive(Args)]
pub(crate) struct WordPressRecipe {
    /// Existing directory in which to publish recipe.tar.
    out: PathBuf,
    /// Plugin release ZIP and the WordPress.org checksum document.
    #[arg(long, num_args = 4, value_names = ["SLUG", "VERSION", "ZIP", "CHECKSUMS"])]
    plugin: Vec<OsString>,
    /// Theme release ZIP with a matching version in its style.css.
    #[arg(long, num_args = 3, value_names = ["SLUG", "VERSION", "ZIP"])]
    theme: Vec<OsString>,
    /// Core release ZIP, its published SHA-1, and the WordPress.org checksum document.
    #[arg(long, num_args = 4, value_names = ["VERSION", "ZIP", "ZIP_SHA1", "CHECKSUMS"])]
    core: Vec<OsString>,
}

impl WordPressRecipe {
    pub(crate) fn run(self) -> ExitCode {
        match self.build() {
            Ok((manifest, artifact_digest)) => {
                println!("recipe_digest {}", hash_bytes(manifest.as_bytes()));
                println!("recipe_sha256 {artifact_digest}  recipe.tar");
                print!("{manifest}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("REFUSED: {error}");
                ExitCode::FAILURE
            }
        }
    }

    /// Publish `recipe.tar` and return its manifest and file digest.
    fn build(&self) -> io::Result<(String, String)> {
        let inputs = self.inputs()?;
        let mut room = MAX_RECIPE;
        let mut manifest = format!("{SCHEMA}\n");
        let mut components = Vec::with_capacity(inputs.len());
        for input in inputs {
            let component = release::prepare(input, &mut room)?;
            writeln!(
                manifest,
                "{} {} {} {} {}",
                component.kind.as_str(),
                component.slug,
                component.version,
                component.archive_digest,
                hash_bytes(component.listing.as_bytes())
            )
            .map_err(io::Error::other)?;
            components.push(component);
        }
        let artifact_digest = archive::publish(&self.out, &manifest, &components)?;
        Ok((manifest, artifact_digest))
    }

    fn inputs(&self) -> io::Result<Vec<Input<'_>>> {
        let mut inputs = Vec::new();
        for [slug, version, archive, checksums] in self.plugin.as_chunks::<4>().0 {
            inputs.push(Input::new(
                UpdateKind::Plugin,
                text(slug)?,
                text(version)?,
                Path::new(archive),
                Checks::Plugin(Path::new(checksums)),
            )?);
        }
        for [slug, version, archive] in self.theme.as_chunks::<3>().0 {
            inputs.push(Input::new(
                UpdateKind::Theme,
                text(slug)?,
                text(version)?,
                Path::new(archive),
                Checks::Theme,
            )?);
        }
        for [version, archive, published, checksums] in self.core.as_chunks::<4>().0 {
            inputs.push(Input::new(
                UpdateKind::Core,
                CORE_SLUG,
                text(version)?,
                Path::new(archive),
                Checks::Core {
                    published: Path::new(published),
                    checksums: Path::new(checksums),
                },
            )?);
        }
        if !(1..=MAX_COMPONENTS).contains(&inputs.len()) {
            return Err(io::Error::other(
                "the recipe requires one to eight components",
            ));
        }
        if !self.core.is_empty() && inputs.len() != 1 {
            return Err(io::Error::other(
                "a core recipe requires exactly one core component",
            ));
        }
        let mut names = BTreeSet::new();
        if inputs
            .iter()
            .any(|input| !names.insert((input.kind.as_str(), input.slug)))
        {
            return Err(io::Error::other("the recipe contains a repeated component"));
        }
        Ok(inputs)
    }
}

fn text(value: &OsStr) -> io::Result<&str> {
    value
        .to_str()
        .ok_or_else(|| io::Error::other("the component slug or version requires ASCII"))
}

struct Input<'a> {
    kind: UpdateKind,
    slug: &'a str,
    version: &'a str,
    zip: &'a Path,
    checks: Checks<'a>,
}

impl<'a> Input<'a> {
    fn new(
        kind: UpdateKind,
        slug: &'a str,
        version: &'a str,
        zip: &'a Path,
        checks: Checks<'a>,
    ) -> io::Result<Self> {
        ComponentSlug::try_from(slug.to_owned())
            .map_err(|_| io::Error::other("invalid WordPress component slug"))?;
        ComponentVersion::try_from(version.to_owned())
            .map_err(|_| io::Error::other("invalid WordPress component version"))?;
        Ok(Self {
            kind,
            slug,
            version,
            zip,
            checks,
        })
    }
}

enum Checks<'a> {
    Plugin(&'a Path),
    Theme,
    Core {
        published: &'a Path,
        checksums: &'a Path,
    },
}
