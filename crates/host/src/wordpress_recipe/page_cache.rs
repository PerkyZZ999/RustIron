//! Prepare the LiteSpeed Cache page-cache recipe for the recipe store (W368).
//!
//! The operator fetches the plugin archive and the WordPress.org per-file
//! checksum list (docs/operator/09-PRODUCT-ENROLLMENT.md). This needs no
//! network and writes two new files into OUTDIR: an uncompressed USTAR archive
//! of exactly the listed files under `litespeed-cache/`, sorted, with fixed
//! metadata, so the executor can pin its SHA-256; and the unchanged checksum
//! list. The executor checks every unpacked file against the list again.

use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Write as _},
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::Args;
use serde_json::Value;

use super::{
    MAX_RECIPE, archive,
    release::{load, release_files},
};
use crate::update::hash_bytes;

const PLUGIN: &str = "litespeed-cache";
const VERSION: &str = "7.9.3";
// Measured on the W368 throwaway VM from downloads.wordpress.org, 2026-11-13 UTC.
const PINS: Pins<'static> = Pins {
    zip: "8ab0373e41a3e9d4329d8fa6f99f3afd096cc21ac2befb0a84dc005d8afb36d7",
    list: "41dc8e796d55435e69abefd7274c075c694c2a7f451084095be9bfd38112d982",
};
const TAR_NAME: &str = "litespeed-cache-7.9.3.tar";
const LIST_NAME: &str = "litespeed-cache-7.9.3.checksums.json";
const MAX_FILES: usize = 2000;
const MAX_FILE_BYTES: usize = 8 * 1024 * 1024;
const MAX_LIST_BYTES: usize = 16 * 1024 * 1024;
const TAR_RECORD: usize = 20 * 512;

#[derive(Args)]
pub(crate) struct PageCacheRecipe {
    /// The reviewed `litespeed-cache.7.9.3.zip`.
    zip: PathBuf,
    /// The WordPress.org checksum list for 7.9.3.
    checksums: PathBuf,
    /// Existing directory that receives the two recipe-store files.
    out: PathBuf,
}

struct Pins<'a> {
    zip: &'a str,
    list: &'a str,
}

impl PageCacheRecipe {
    pub(crate) fn run(self) -> ExitCode {
        match self.prepare() {
            Ok(digest) => {
                println!("{digest}  {TAR_NAME}");
                println!("{}  {LIST_NAME}", PINS.list);
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("REFUSED: {error}");
                ExitCode::FAILURE
            }
        }
    }

    fn prepare(&self) -> io::Result<String> {
        let zip = load(&self.zip, MAX_RECIPE)?;
        let list = load(&self.checksums, MAX_LIST_BYTES)?;
        let tar = convert(&zip, &list, &PINS)?;
        write_new(&self.out.join(TAR_NAME), &tar)?;
        write_new(&self.out.join(LIST_NAME), &list)?;
        Ok(hash_bytes(&tar))
    }
}

fn safe_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 255
        && path.split('/').count() <= 16
        && path.split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && part
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        })
}

fn parse_list(list: &[u8]) -> io::Result<BTreeMap<String, String>> {
    let listed: Value =
        serde_json::from_slice(list).map_err(|_| io::Error::other("checksum list is not JSON"))?;
    let files = match (&listed["plugin"], &listed["version"], &listed["files"]) {
        (Value::String(plugin), Value::String(version), Value::Object(files))
            if plugin == PLUGIN && version == VERSION =>
        {
            files
        }
        _ => {
            return Err(io::Error::other(
                "checksum list names another plugin or version",
            ));
        }
    };
    if !(1..=MAX_FILES).contains(&files.len()) {
        return Err(io::Error::other("checksum list size"));
    }
    files
        .iter()
        .map(|(path, sums)| match sums["sha256"].as_str() {
            Some(digest)
                if safe_path(path)
                    && digest.len() == 64
                    && digest
                        .bytes()
                        .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) =>
            {
                Ok((path.clone(), digest.to_owned()))
            }
            _ => Err(io::Error::other("checksum list entry")),
        })
        .collect()
}

fn convert(zip: &[u8], list: &[u8], pins: &Pins<'_>) -> io::Result<Vec<u8>> {
    if hash_bytes(zip) != pins.zip {
        return Err(io::Error::other(
            "plugin archive digest differs from the pin",
        ));
    }
    if hash_bytes(list) != pins.list {
        return Err(io::Error::other(
            "checksum list digest differs from the pin",
        ));
    }
    let listed = parse_list(list)?;
    let mut room = MAX_RECIPE;
    let files = release_files(zip, PLUGIN, false, &mut room)?;
    if files.values().any(|data| data.len() > MAX_FILE_BYTES) {
        return Err(io::Error::other("member too large"));
    }
    if !files.keys().eq(listed.keys()) {
        return Err(io::Error::other(
            "archive files differ from the checksum list",
        ));
    }
    if files
        .iter()
        .any(|(path, data)| hash_bytes(data) != listed[path])
    {
        return Err(io::Error::other(
            "archive file differs from its listed SHA-256",
        ));
    }
    let mut tar = tar::Builder::new(Vec::new());
    for (path, data) in &files {
        archive::member(&mut tar, &format!("{PLUGIN}/{path}"), data)?;
    }
    let mut bytes = tar.into_inner()?;
    // Python's tarfile pads the archive to whole 20-block records.
    bytes.resize(bytes.len().next_multiple_of(TAR_RECORD), 0);
    Ok(bytes)
}

fn write_new(path: &Path, data: &[u8]) -> io::Result<()> {
    use rustix::{
        fs::{self, AtFlags, Mode, OFlags, RenameFlags},
        io::Errno,
    };

    let parent_path = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let final_name = path
        .file_name()
        .ok_or_else(|| io::Error::other("output path has no file name"))?;
    let parent = fs::open(
        parent_path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    if fs::statat(&parent, final_name, AtFlags::SYMLINK_NOFOLLOW).is_ok() {
        return Err(io::Error::other("output file exists"));
    }
    let staged = crate::workspace::unique_name(".rustiron-pagecache-")?;
    let fd = fs::openat(
        &parent,
        staged.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?;
    let result = (|| -> io::Result<()> {
        let mut file = File::from(fd);
        file.write_all(data)?;
        fs::fchmod(&file, Mode::from_raw_mode(0o644))?;
        file.sync_all()?;
        match fs::renameat_with(
            &parent,
            staged.as_str(),
            &parent,
            final_name,
            RenameFlags::NOREPLACE,
        ) {
            Ok(()) => fs::fsync(&parent).map_err(Into::into),
            Err(Errno::EXIST) => Err(io::Error::other("output file exists")),
            Err(error) => Err(error.into()),
        }
    })();
    if result.is_err() {
        let _ = fs::unlinkat(&parent, staged.as_str(), AtFlags::empty());
    }
    result
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Read as _};
    use std::os::unix::fs::PermissionsExt as _;

    use serde_json::json;
    use zip::{ZipWriter, write::SimpleFileOptions};

    use super::*;

    const FILES: [(&str, &[u8]); 4] = [
        ("litespeed-cache.php", b"<?php // main\n"),
        ("readme.txt", b"=== readme ===\n"),
        ("src/base.cls.php", b"<?php // base\n"),
        ("data/const.default.json", b"{}\n"),
    ];

    fn make_zip(files: &[(&str, &[u8])], extra: &[(&str, &[u8])], prefix: &str) -> Vec<u8> {
        let mut archive = ZipWriter::new(Cursor::new(Vec::new()));
        let options = SimpleFileOptions::default();
        archive.add_directory(prefix, options).unwrap();
        for (name, data) in files.iter().rev() {
            archive
                .start_file(format!("{prefix}{name}"), options)
                .unwrap();
            archive.write_all(data).unwrap();
        }
        for (name, data) in extra {
            archive.start_file(*name, options).unwrap();
            archive.write_all(data).unwrap();
        }
        archive.finish().unwrap().into_inner()
    }

    fn make_list(files: &[(&str, &[u8])], plugin: &str, version: &str) -> Vec<u8> {
        let listed: serde_json::Map<String, Value> = files
            .iter()
            .map(|(name, data)| ((*name).to_owned(), json!({"sha256": hash_bytes(data)})))
            .collect();
        serde_json::to_vec(&json!({"plugin": plugin, "version": version, "files": listed})).unwrap()
    }

    fn convert_pinned(zip: &[u8], list: &[u8]) -> io::Result<Vec<u8>> {
        let (zip_pin, list_pin) = (hash_bytes(zip), hash_bytes(list));
        let pins = Pins {
            zip: &zip_pin,
            list: &list_pin,
        };
        convert(zip, list, &pins)
    }

    fn standard() -> (Vec<u8>, Vec<u8>) {
        (
            make_zip(&FILES, &[], "litespeed-cache/"),
            make_list(&FILES, PLUGIN, VERSION),
        )
    }

    #[test]
    fn the_tar_holds_exactly_the_listed_files_with_fixed_metadata() {
        let (zip, list) = standard();
        let tar = convert_pinned(&zip, &list).unwrap();
        assert_eq!(tar.len() % TAR_RECORD, 0);
        let mut archive = tar::Archive::new(tar.as_slice());
        let mut names = Vec::new();
        for entry in archive.entries().unwrap() {
            let mut entry = entry.unwrap();
            let header = entry.header();
            assert_eq!(header.entry_type(), tar::EntryType::Regular);
            assert_eq!(header.mode().unwrap(), 0o644);
            assert_eq!(
                (
                    header.mtime().unwrap(),
                    header.uid().unwrap(),
                    header.gid().unwrap()
                ),
                (0, 0, 0)
            );
            assert_eq!(header.username().unwrap(), Some(""));
            let name = entry.path().unwrap().to_string_lossy().into_owned();
            let mut data = Vec::new();
            entry.read_to_end(&mut data).unwrap();
            let relative = name.strip_prefix("litespeed-cache/").unwrap();
            assert_eq!(FILES.iter().find(|f| f.0 == relative).unwrap().1, data);
            names.push(name);
        }
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted);
        assert_eq!(names.len(), FILES.len());
    }

    #[test]
    fn the_same_input_gives_the_same_bytes() {
        let (zip, list) = standard();
        let mut reordered = FILES;
        reordered.reverse();
        let other = make_zip(&reordered, &[], "litespeed-cache/");
        assert_eq!(
            convert_pinned(&zip, &list).unwrap(),
            convert_pinned(&other, &list).unwrap()
        );
    }

    #[test]
    fn wrong_pins_or_names_refuse() {
        let (zip, list) = standard();
        let zero = "0".repeat(64);
        let (zip_pin, list_pin) = (hash_bytes(&zip), hash_bytes(&list));
        for (zip_pin, list_pin) in [(&zero, &list_pin), (&zip_pin, &zero)] {
            let pins = Pins {
                zip: zip_pin,
                list: list_pin,
            };
            assert!(convert(&zip, &list, &pins).is_err());
        }
        for (plugin, version) in [(PLUGIN, "7.9.4"), ("other", VERSION)] {
            let list = make_list(&FILES, plugin, version);
            assert!(convert_pinned(&zip, &list).is_err());
        }
    }

    #[test]
    fn the_archive_must_match_the_list_exactly() {
        let list = make_list(&FILES, PLUGIN, VERSION);
        let mut changed = FILES;
        changed[1].1 = b"changed\n";
        let cases = [
            make_zip(&changed, &[], "litespeed-cache/"),
            make_zip(&FILES[..3], &[], "litespeed-cache/"),
            make_zip(
                &FILES,
                &[("litespeed-cache/evil.php", b"<?php\n")],
                "litespeed-cache/",
            ),
            make_zip(&FILES, &[("other/x.php", b"x")], "litespeed-cache/"),
            make_zip(
                &FILES,
                &[("litespeed-cache/../x.php", b"x")],
                "litespeed-cache/",
            ),
            make_zip(&FILES, &[], "litespeed/"),
        ];
        for zip in cases {
            assert!(convert_pinned(&zip, &list).is_err());
        }
        let mut archive = ZipWriter::new(Cursor::new(Vec::new()));
        archive
            .add_symlink(
                "litespeed-cache/link.php",
                "/etc/passwd",
                SimpleFileOptions::default(),
            )
            .unwrap();
        let linked = archive.finish().unwrap().into_inner();
        assert!(convert_pinned(&linked, &list).is_err());
    }

    #[test]
    fn the_list_must_be_closed_and_safe() {
        let zip = make_zip(&FILES, &[], "litespeed-cache/");
        let entry = |files: Value| {
            serde_json::to_vec(&json!({"plugin": PLUGIN, "version": VERSION, "files": files}))
                .unwrap()
        };
        let zero = "0".repeat(64);
        let bad = [
            b"not json".to_vec(),
            serde_json::to_vec(&json!({"plugin": PLUGIN, "version": VERSION})).unwrap(),
            entry(json!({"a.php": {"sha256": [zero]}})),
            entry(json!({"/abs.php": {"sha256": zero}})),
            entry(json!({"a/../b.php": {"sha256": zero}})),
            entry(json!({"a b.php": {"sha256": zero}})),
            entry(json!({"a@b.php": {"sha256": zero}})),
            entry(json!({"a.php": {"sha256": zero.to_uppercase()}})),
            entry(json!({})),
        ];
        for list in bad {
            assert!(convert_pinned(&zip, &list).is_err());
        }
    }

    #[test]
    fn outputs_are_new_files_with_fixed_modes() {
        let directory =
            std::env::temp_dir().join(crate::workspace::unique_name("page-cache-").unwrap());
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join(TAR_NAME);
        write_new(&path, b"tar").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(
            (std::fs::read(&path).unwrap(), mode),
            (b"tar".to_vec(), 0o644)
        );
        assert_eq!(
            write_new(&path, b"again").unwrap_err().to_string(),
            "output file exists"
        );
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn the_pins_are_the_reviewed_7_9_3_values() {
        assert_eq!(VERSION, "7.9.3");
        assert_eq!(TAR_NAME, format!("{PLUGIN}-{VERSION}.tar"));
        assert_eq!(LIST_NAME, format!("{PLUGIN}-{VERSION}.checksums.json"));
        assert_eq!(
            PINS.list,
            "41dc8e796d55435e69abefd7274c075c694c2a7f451084095be9bfd38112d982"
        );
    }
}
