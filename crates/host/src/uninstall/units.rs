//! Classify installed directories and the unit paths that removal may touch.

use std::{collections::BTreeSet, io, path::Path};

use rustix::fs::{self, FileType};

use super::record::Record;
pub(super) use crate::inventory::valid_site_account;
use crate::{conflicts::UNIT_ROOTS, target::Target, update};

pub(super) const UNIT_ROOT: &str = "etc/systemd/system";
const HELPER_DROPIN: &str = "etc/systemd/system/rustiron-admin-helper.service.d";

#[derive(Default, serde::Serialize)]
pub(super) struct Paths {
    pub(super) site_dropins: Vec<String>,
    pub(super) enrollment: Vec<String>,
    pub(super) accounts: BTreeSet<String>,
}

pub(super) fn installed_directories(target: &Target, record: &Record, problems: &mut Vec<String>) {
    for directory in &record.created_directories {
        match entries(target, directory) {
            Ok(entries) => {
                for name in entries {
                    let path = format!("{directory}/{name}");
                    if !record.payload.contains_key(&path)
                        && !record.created_directories.contains(&path)
                    {
                        problems.push(format!("/{path} was not installed"));
                    }
                }
            }
            Err(error) => problems.push(format!("unreadable /{directory}: {error}")),
        }
    }
}

pub(super) fn scan(
    target: &Target,
    record: &Record,
    problems: &mut Vec<String>,
) -> io::Result<Paths> {
    let management: BTreeSet<_> = record
        .payload
        .keys()
        .filter_map(|path| path.strip_prefix("usr/lib/systemd/system/"))
        .collect();
    let mut paths = Paths::default();
    for &root in UNIT_ROOTS {
        for name in entries(target, root)? {
            let path = format!("{root}/{name}");
            if name.starts_with("rustiron-") {
                if record.payload.contains_key(&path) {
                    continue;
                }
                if path == HELPER_DROPIN && real_directory(target, &path)? {
                    paths.enrollment.push(path);
                } else if root == UNIT_ROOT
                    && let Some(account) = account(&name, "rustiron-site-php@", ".service.d")
                    && real_directory(target, &path)?
                {
                    paths.accounts.insert(account.to_owned());
                    paths.site_dropins.push(path);
                } else {
                    problems.push(format!("/{path} was not installed"));
                }
            } else if [".wants", ".requires", ".upholds"]
                .iter()
                .any(|suffix| name.ends_with(suffix))
                && real_directory(target, &path)?
            {
                for link in entries(target, &path)?
                    .into_iter()
                    .filter(|entry| entry.starts_with("rustiron-"))
                {
                    if let Some(account) = account(&link, "rustiron-site-php@", ".socket")
                        .or_else(|| account(&link, "rustiron-site-sandbox-check@", ".timer"))
                    {
                        paths.accounts.insert(account.to_owned());
                    } else if !management.iter().any(|unit| unit_matches(unit, &link)) {
                        problems.push(format!("/{path}/{link} was not installed"));
                    }
                }
            }
        }
    }
    Ok(paths)
}

fn unit_matches(unit: &str, name: &str) -> bool {
    unit == name
        || unit.split_once("@.").is_some_and(|(prefix, kind)| {
            name.strip_prefix(prefix)
                .and_then(|rest| rest.strip_prefix('@'))
                .and_then(|rest| rest.strip_suffix(kind))
                .is_some_and(|rest| rest.ends_with('.'))
        })
}

fn account<'a>(name: &'a str, prefix: &str, suffix: &str) -> Option<&'a str> {
    let account = name.strip_prefix(prefix)?.strip_suffix(suffix)?;
    valid_site_account(account).then_some(account)
}

fn real_directory(target: &Target, path: &str) -> io::Result<bool> {
    Ok(update::metadata(target, path)?
        .is_some_and(|stat| FileType::from_raw_mode(stat.st_mode) == FileType::Directory))
}

pub(super) fn entries(target: &Target, relative: &str) -> io::Result<Vec<String>> {
    let folder = match target.folder(Path::new(relative)) {
        Ok(folder) => folder,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut names = Vec::new();
    for entry in fs::Dir::new(folder)? {
        let entry = entry?;
        let name = entry.file_name().to_str().map_err(io::Error::other)?;
        if !matches!(name, "." | "..") {
            names.push(name.to_owned());
        }
    }
    names.sort_unstable();
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_recognizes_site_account_names_and_matching_templates() {
        assert_eq!(
            account(
                "rustiron-site-php@rs_shop_2.socket",
                "rustiron-site-php@",
                ".socket"
            ),
            Some("rs_shop_2")
        );
        assert_eq!(
            account(
                "rustiron-site-php@rs_2shop.socket",
                "rustiron-site-php@",
                ".socket"
            ),
            None
        );
        assert!(unit_matches(
            "rustiron-store-relay@.socket",
            "rustiron-store-relay@rs_shop.socket"
        ));
        assert!(!unit_matches(
            "rustiron-store-relay@.socket",
            "rustiron-store-relay@rs_shop.service"
        ));
    }
}
