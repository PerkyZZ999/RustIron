//! Render the public documentation indexes for the selected files.

use std::{fmt::Write, io};

pub(super) fn docs(technical: &[String], operator: &[String]) -> io::Result<String> {
    let mut document = String::from(
        "# RustIron Documentation\n\n\
         Public technical contracts, design specification, and operator runbooks for RustIron.\n\n\
         ## Overview\n\n\
         - [Project Brief](PROJECT_BRIEF.md)\n\
         - [Design System Tokens](DESIGN.md)\n\
         - [Terminology Glossary](terminology.md)\n\
         - [Console Guide](../console/README.md)\n\
         - [Packaging & Installer Guide](../packaging/README.md)\n\
         - [Security Policy](../SECURITY.md)\n\n\
         ## Technical Specifications\n\n",
    );
    append_links(&mut document, technical, "technical/", true)?;
    document.push_str("\n## Operator Runbooks\n\nSee [Operator Runbooks Index](operator/README.md) for all guides:\n\n");
    append_links(&mut document, operator, "operator/", false)?;
    Ok(document)
}

pub(super) fn operator(files: &[String]) -> io::Result<String> {
    let mut document = String::from(
        "# RustIron Operator Runbooks\n\n\
         Operational procedures for enrolling, updating, backing up, diagnosing, and recovering an AlmaLinux 10 RustIron host.\n\n",
    );
    append_links(&mut document, files, "", false)?;
    Ok(document)
}

fn append_links(
    document: &mut String,
    files: &[String],
    prefix: &str,
    technical: bool,
) -> io::Result<()> {
    for file in files {
        let mut title = file.strip_suffix(".md").unwrap_or(file).replace('-', " ");
        if technical {
            title = title.replace('_', " ");
        }
        let mut capitalize = true;
        let mut label = String::with_capacity(title.len());
        for character in title.chars() {
            if capitalize {
                label.extend(character.to_uppercase());
            } else {
                label.extend(character.to_lowercase());
            }
            capitalize = !character.is_alphabetic();
        }
        writeln!(document, "- [{label}]({prefix}{file})").map_err(io::Error::other)?;
    }
    Ok(())
}
