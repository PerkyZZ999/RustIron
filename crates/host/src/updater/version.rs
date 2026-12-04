//! Compare the release version syntax emitted by the release bundler.

use std::{cmp::Ordering, io};

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Version<'a> {
    core: [Decimal<'a>; 3],
    release: Release<'a>,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Release<'a> {
    Prerelease(Vec<Identifier<'a>>),
    Final,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Identifier<'a> {
    Numeric(Decimal<'a>),
    Text(&'a str),
}

#[derive(PartialEq, Eq)]
struct Decimal<'a>(&'a str);

impl Ord for Decimal<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0
            .len()
            .cmp(&other.0.len())
            .then_with(|| self.0.cmp(other.0))
    }
}

impl PartialOrd for Decimal<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<'a> Version<'a> {
    pub(super) fn parse(text: &'a str) -> io::Result<Self> {
        parse(text).ok_or_else(|| {
            io::Error::other("invalid release version; expected MAJOR.MINOR.PATCH[-prerelease]")
        })
    }

    pub(super) fn requires_host_tool(&self) -> bool {
        self.core >= [Decimal("0"), Decimal("5"), Decimal("0")]
    }
}

fn parse(text: &str) -> Option<Version<'_>> {
    let (core, suffix) = text
        .split_once('-')
        .map_or((text, None), |(a, b)| (a, Some(b)));
    let core = core
        .split('.')
        .map(|piece| {
            (numeric(piece) && (piece.len() == 1 || !piece.starts_with('0')))
                .then_some(Decimal(piece))
        })
        .collect::<Option<Vec<_>>>()?
        .try_into()
        .ok()?;
    let release = match suffix {
        Some(value) => Release::Prerelease(
            value
                .split('.')
                .map(identifier)
                .collect::<Option<Vec<_>>>()?,
        ),
        None => Release::Final,
    };
    Some(Version { core, release })
}

fn identifier(value: &str) -> Option<Identifier<'_>> {
    if numeric(value) {
        return Some(Identifier::Numeric(Decimal(value.trim_start_matches('0'))));
    }
    (!value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'))
    .then_some(Identifier::Text(value))
}

fn numeric(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_the_host_tool_from_the_first_v05_prerelease() {
        for version in ["0.4.0", "0.4.19"] {
            assert!(!Version::parse(version).unwrap().requires_host_tool());
        }
        for version in ["0.5.0-lab.1", "0.5.0", "1.0.0"] {
            assert!(Version::parse(version).unwrap().requires_host_tool());
        }
    }

    #[test]
    fn sorts_numeric_prereleases_and_final_releases() {
        let ordered = [
            "0.3.10",
            "0.4.0-2",
            "0.4.0-alpha.2",
            "0.4.0-alpha.10",
            "0.4.0",
            "10.0.0",
        ];
        for pair in ordered.windows(2) {
            assert!(Version::parse(pair[0]).unwrap() < Version::parse(pair[1]).unwrap());
        }
        for version in ["00.4.0", "0.4", "0.4.0-preview..1", "0.4.0+build", "0.4.0-"] {
            assert!(Version::parse(version).is_err(), "{version}");
        }
    }
}
