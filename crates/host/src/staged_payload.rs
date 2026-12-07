//! Verification of a private staged payload against its canonical SHA256SUMS.

use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read, Seek},
    os::fd::{AsFd, OwnedFd},
    path::{Component, Path},
};

use rustix::fs::{self, AtFlags, Dir, FileType, Mode, OFlags, Stat};
use sha2::{Digest, Sha256};

const MANIFEST: &str = "SHA256SUMS";
const SIGNATURE: &str = "SHA256SUMS.sig";
const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const FILE: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);
const MODE_BITS: u32 = 0o7777;
// A validated payload uses a fixed inventory with shallow paths.
const MAX_TREE_DEPTH: usize = 128;

struct Entry {
    digest: String,
    shape: Shape,
}

#[derive(Clone, Copy)]
struct Shape {
    mode: u32,
    uid: u32,
    gid: u32,
}

impl From<Stat> for Shape {
    fn from(stat: Stat) -> Self {
        Self {
            mode: stat.st_mode & MODE_BITS,
            uid: stat.st_uid,
            gid: stat.st_gid,
        }
    }
}

impl Shape {
    fn root_owned(self) -> bool {
        self.uid == 0 && self.gid == 0
    }
}

#[derive(Default)]
struct Inventory {
    files: BTreeMap<String, Entry>,
    directories: BTreeMap<String, Shape>,
}

#[derive(Clone, Copy)]
enum Tree {
    Stage,
    Install,
}

/// A private staging directory and the verified bytes it presented.
/// Keep the staging directory private with no concurrent writers.
pub struct StagedPayload {
    directory: OwnedFd,
    entries: BTreeMap<String, Entry>,
    manifest: Vec<u8>,
    manifest_mode: u32,
}

impl StagedPayload {
    /// Open a mode-0700 directory and compare its canonical manifest with the on-disk bytes.
    pub fn open(path: &Path) -> io::Result<Self> {
        let directory = fs::open(path, DIRECTORY, Mode::empty())?;
        if fs::fstat(&directory)?.st_mode & MODE_BITS != 0o700 {
            return Err(invalid("staging root must have mode 0700"));
        }
        let mut inventory = Inventory::default();
        walk(&directory, "", 0, Tree::Stage, &mut inventory)?;
        let entries = inventory.files;
        if entries.is_empty() {
            return Err(invalid("empty release"));
        }
        let manifest = entries
            .iter()
            .map(|(name, entry)| format!("{}  {name}\n", entry.digest))
            .collect::<String>()
            .into_bytes();
        let (manifest_file, manifest_stat) = open_regular(&directory, MANIFEST)?;
        let actual = read_bounded(manifest_file, manifest.len())?;
        if actual != manifest {
            return Err(invalid("staged bytes differ from the manifest"));
        }
        Ok(Self {
            directory,
            entries,
            manifest,
            manifest_mode: manifest_stat.st_mode & MODE_BITS,
        })
    }

    /// Return the exact bytes that must be covered by the release signature.
    pub fn manifest(&self) -> &[u8] {
        &self.manifest
    }

    /// Return the mode of the manifest that was checked against the inventoried bytes.
    pub fn manifest_mode(&self) -> u32 {
        self.manifest_mode
    }

    /// Read the single-link release signature without following symlinks.
    pub fn signature(&self, max_bytes: usize) -> io::Result<Vec<u8>> {
        self.signature_with_mode(max_bytes).map(|(bytes, _)| bytes)
    }

    /// Return the release signature and the mode of the same file.
    pub fn signature_with_mode(&self, max_bytes: usize) -> io::Result<(Vec<u8>, u32)> {
        let (file, stat) = open_regular(&self.directory, SIGNATURE)?;
        let bytes = read_bounded(file, max_bytes)?;
        if bytes.is_empty() || bytes.len() > max_bytes {
            return Err(invalid(
                "release signature SHA256SUMS.sig is empty or too large",
            ));
        }
        Ok((bytes, stat.st_mode & MODE_BITS))
    }

    /// Require the exact expected names and modes, and report any drift.
    pub fn verify_inventory(&self, expected: &BTreeMap<&str, u32>) -> io::Result<()> {
        let missing: Vec<_> = expected
            .keys()
            .copied()
            .filter(|name| !self.entries.contains_key(*name))
            .collect();
        let extra: Vec<_> = self
            .entries
            .keys()
            .filter(|name| !expected.contains_key(name.as_str()))
            .collect();
        if !missing.is_empty() || !extra.is_empty() {
            return Err(invalid(format!(
                "unexpected payload inventory (missing={missing:?}, extra={extra:?})"
            )));
        }
        for (name, mode) in expected {
            if self
                .entries
                .get(*name)
                .is_none_or(|entry| entry.shape.mode != *mode)
            {
                return Err(invalid(format!("unexpected mode for {name}")));
            }
        }
        Ok(())
    }

    /// Return the staged SHA-256 digest of an inventoried file.
    pub fn digest(&self, name: &str) -> Option<&str> {
        self.entries.get(name).map(|entry| entry.digest.as_str())
    }

    /// Return the mode of an inventoried file.
    pub fn mode(&self, name: &str) -> Option<u32> {
        self.entries.get(name).map(|entry| entry.shape.mode)
    }

    /// Return the verified files in manifest order with their modes.
    pub fn files(&self) -> impl Iterator<Item = (&str, u32)> {
        self.entries
            .iter()
            .map(|(name, entry)| (name.as_str(), entry.shape.mode))
    }

    /// Copy an inventoried file to a new empty file. Verify its bytes before setting its mode.
    /// The destination must be open for reading and writing.
    pub fn copy_file(&self, name: &str, destination: &mut File) -> io::Result<()> {
        copy_file(
            &self.directory,
            &self.entries,
            name,
            destination,
            Tree::Stage,
        )
    }
}

/// One expected file from the verified staged inputs.
#[derive(serde::Deserialize, serde::Serialize, PartialEq, Eq)]
pub struct ExpectedFile {
    /// Mode including special permission bits.
    pub mode: u32,
    /// Lowercase SHA-256 from the staged manifest.
    pub sha256: String,
}

/// An assembled, root-owned offline tree checked against the verified staging inputs.
pub struct InstallRoot {
    directory: OwnedFd,
    entries: BTreeMap<String, Entry>,
}

impl InstallRoot {
    /// Require exact file and directory inventories with root ownership, modes and digests.
    pub fn open(
        path: &Path,
        files: &BTreeMap<&str, ExpectedFile>,
        directories: &BTreeMap<String, u32>,
    ) -> io::Result<Self> {
        let directory = fs::open(path, DIRECTORY, Mode::empty())?;
        let root = Shape::from(fs::fstat(&directory)?);
        if !root.root_owned() || root.mode != 0o700 {
            return Err(invalid("install root must be owner-only with mode 0700"));
        }
        let mut inventory = Inventory::default();
        walk(&directory, "", 0, Tree::Install, &mut inventory)?;
        for (name, expected) in files {
            let entry = inventory
                .files
                .get(*name)
                .ok_or_else(|| invalid(format!("missing install root file {name}")))?;
            if !entry.shape.root_owned()
                || entry.shape.mode != expected.mode
                || entry.digest != expected.sha256
            {
                return Err(invalid(format!("install root file differs: {name}")));
            }
        }
        if let Some(name) = inventory
            .files
            .keys()
            .find(|name| !files.contains_key(name.as_str()))
        {
            return Err(invalid(format!("unexpected install root file {name}")));
        }
        for (name, mode) in directories {
            if inventory
                .directories
                .get(name)
                .is_none_or(|entry| !entry.root_owned() || entry.mode != *mode)
            {
                return Err(invalid(format!("install root directory differs: {name}")));
            }
        }
        if let Some(name) = inventory
            .directories
            .keys()
            .find(|name| !directories.contains_key(*name))
        {
            return Err(invalid(format!("unexpected install root directory {name}")));
        }
        Ok(Self {
            directory,
            entries: inventory.files,
        })
    }

    /// Recheck ownership, mode and digest as the installer copies a verified file.
    /// The destination must be a new empty file open for reading and writing.
    pub fn copy_file(&self, name: &str, destination: &mut File) -> io::Result<()> {
        copy_file(
            &self.directory,
            &self.entries,
            name,
            destination,
            Tree::Install,
        )
    }
}

fn copy_file(
    root: &OwnedFd,
    entries: &BTreeMap<String, Entry>,
    name: &str,
    destination: &mut File,
    tree: Tree,
) -> io::Result<()> {
    let entry = entries
        .get(name)
        .ok_or_else(|| invalid(format!("file is absent from the inventory: {name}")))?;
    let (mut source, stat) = open_payload(root, Path::new(name))?;
    let shape = Shape::from(stat);
    if shape.mode != entry.shape.mode {
        return Err(invalid(format!("source mode changed for {name}")));
    }
    if matches!(tree, Tree::Install) && !shape.root_owned() {
        return Err(invalid(format!("source ownership changed for {name}")));
    }
    io::copy(&mut source, destination)?;
    destination.rewind()?;
    if sha256(destination.try_clone()?)? != entry.digest {
        return Err(invalid(format!("source bytes changed for {name}")));
    }
    fs::fchmod(destination, Mode::from_raw_mode(entry.shape.mode))?;
    Ok(())
}

fn open_payload(root: &OwnedFd, path: &Path) -> io::Result<(File, Stat)> {
    let mut components = path.components().peekable();
    let mut directory = root.try_clone()?;
    while let Some(Component::Normal(name)) = components.next() {
        if components.peek().is_none() {
            return open_regular(&directory, name);
        }
        directory = fs::openat(&directory, name, DIRECTORY, Mode::empty())?;
    }
    Err(invalid("invalid relative payload path"))
}

fn walk(
    directory: &OwnedFd,
    prefix: &str,
    depth: usize,
    tree: Tree,
    inventory: &mut Inventory,
) -> io::Result<()> {
    if depth > MAX_TREE_DEPTH {
        return Err(invalid("staged payload tree is too deep"));
    }
    for entry in Dir::read_from(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        let name = name.to_str().map_err(io::Error::other)?;
        if name
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b'\\')
        {
            return Err(invalid("unsupported file name"));
        }
        let path = format!("{prefix}{name}");
        let stat = fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW)?;
        if FileType::from_raw_mode(stat.st_mode) == FileType::Directory {
            let child = fs::openat(directory, name, DIRECTORY, Mode::empty())?;
            walk(&child, &format!("{path}/"), depth + 1, tree, inventory)?;
            if matches!(tree, Tree::Install) {
                inventory
                    .directories
                    .insert(path, Shape::from(fs::fstat(&child)?));
            }
            continue;
        }
        require_regular(&stat)?;
        if matches!(tree, Tree::Stage) && prefix.is_empty() && matches!(name, MANIFEST | SIGNATURE)
        {
            continue;
        }
        let (file, stat) = open_regular(directory, name)?;
        inventory.files.insert(
            path,
            Entry {
                digest: sha256(file)?,
                shape: Shape::from(stat),
            },
        );
    }
    Ok(())
}

fn require_regular(stat: &Stat) -> io::Result<()> {
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile || stat.st_nlink != 1 {
        return Err(invalid("expected single-link regular files"));
    }
    Ok(())
}

fn open_regular(directory: impl AsFd, name: impl rustix::path::Arg) -> io::Result<(File, Stat)> {
    let fd = fs::openat(directory, name, FILE, Mode::empty())?;
    let stat = fs::fstat(&fd)?;
    require_regular(&stat)?;
    Ok((File::from(fd), stat))
}

fn read_bounded(file: File, limit: usize) -> io::Result<Vec<u8>> {
    let mut contents = Vec::new();
    file.take((limit as u64).saturating_add(1))
        .read_to_end(&mut contents)?;
    Ok(contents)
}

/// Compute a file's lowercase SHA-256 digest, streaming from its current offset.
pub fn sha256(mut file: File) -> io::Result<String> {
    let mut digest = Sha256::new();
    let mut buffer = [0; 16 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let finished = digest.finalize();
            let mut out = String::with_capacity(64);
            for byte in finished {
                out.push(HEX[(byte >> 4) as usize] as char);
                out.push(HEX[(byte & 0x0f) as usize] as char);
            }
            return Ok(out);
        }
        digest.update(&buffer[..read]);
    }
}

fn invalid(message: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
