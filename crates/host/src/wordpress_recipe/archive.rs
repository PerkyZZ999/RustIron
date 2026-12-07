//! Publish the verified recipe as a deterministic, single USTAR file.

use std::{
    fs::File,
    io::{self, Seek, Write},
    path::Path,
};

use rustiron_host::staged_payload::sha256;
use rustix::{
    fs::{self, Mode, OFlags, RenameFlags},
    io::Errno,
};

use crate::target::remove_temp;

use super::{MAX_RECIPE, release::Prepared};

const RECIPE: &str = "recipe.tar";
const TAR_RECORD: u64 = 20 * 512;
const DIR: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const NEW: OFlags = OFlags::RDWR
    .union(OFlags::CREATE)
    .union(OFlags::EXCL)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

pub(super) fn publish(
    directory: &Path,
    manifest: &str,
    components: &[Prepared<'_>],
) -> io::Result<String> {
    let directory = fs::open(directory, DIR, Mode::empty())?;
    let name = crate::workspace::unique_name(".rustiron-wordpress-")?;
    let mut file = File::from(fs::openat(
        &directory,
        name.as_str(),
        NEW,
        Mode::RUSR | Mode::WUSR,
    )?);
    let result = (|| {
        write_recipe(&mut file, manifest, components)?;
        fs::fchmod(&file, Mode::from_raw_mode(0o644))?;
        file.sync_all()?;
        file.rewind()?;
        let digest = sha256(file)?;
        match fs::renameat_with(
            &directory,
            name.as_str(),
            &directory,
            RECIPE,
            RenameFlags::NOREPLACE,
        ) {
            Ok(()) => Ok(digest),
            Err(Errno::EXIST) => Err(io::Error::other("the recipe file exists")),
            Err(error) => Err(error.into()),
        }
    })();
    if result.is_err() {
        remove_temp(&directory, &name)?;
    } else {
        fs::fsync(&directory)?;
    }
    result
}

fn write_recipe(file: &mut File, manifest: &str, components: &[Prepared<'_>]) -> io::Result<()> {
    let buffered = io::BufWriter::with_capacity(64 * 1024, file);
    let mut tar = tar::Builder::new(buffered);
    member(&mut tar, "manifest", manifest.as_bytes())?;
    for component in components {
        let kind = component.kind.as_str();
        let slug = component.slug;
        member(
            &mut tar,
            &format!("{kind}-{slug}.files"),
            component.listing.as_bytes(),
        )?;
        for (path, bytes) in &component.files {
            member(&mut tar, &format!("{kind}/{slug}/{path}"), bytes)?;
        }
    }
    let mut buffered = tar.into_inner()?;
    buffered.flush()?;
    let file = buffered
        .into_inner()
        .map_err(io::IntoInnerError::into_error)?;
    // Preserve the prior tool's USTAR record padding after the end markers.
    let size = file.stream_position()?.next_multiple_of(TAR_RECORD);
    if size > MAX_RECIPE as u64 {
        return Err(io::Error::other("recipe exceeds the 256 MiB limit"));
    }
    file.set_len(size)?;
    Ok(())
}

pub(super) fn member(
    tar: &mut tar::Builder<impl Write>,
    path: &str,
    data: &[u8],
) -> io::Result<()> {
    let mut header = tar::Header::new_ustar();
    header.set_entry_type(tar::EntryType::Regular);
    if path.len() <= 100 {
        header.set_path(path)?;
    } else {
        let fields = header.as_ustar_mut().expect("new USTAR header");
        // Match the legacy writer's first split that fits the two USTAR fields.
        let prefix = path
            .match_indices('/')
            .map(|(offset, _)| offset)
            .find(|offset| {
                *offset <= fields.prefix.len() && path.len() - offset - 1 <= fields.name.len()
            })
            .ok_or_else(|| io::Error::other("recipe member path does not fit USTAR"))?;
        let bytes = path.as_bytes();
        fields.prefix[..prefix].copy_from_slice(&bytes[..prefix]);
        let name = &bytes[prefix + 1..];
        fields.name[..name.len()].copy_from_slice(name);
    }
    header.set_size(data.len() as u64);
    header.set_mode(0o644);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    header.set_cksum();
    // Python's USTAR writer uses six checksum digits followed by NUL and a space.
    let checksum = header.cksum()?;
    header.as_mut_bytes()[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
    tar.append(&header, data)
}
