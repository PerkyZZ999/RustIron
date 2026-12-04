//! Bounded reads of local regular files for the coordinator.

use std::{fs::OpenOptions, io::Read, os::unix::fs::OpenOptionsExt, path::Path};

use rustiron_contracts::{ErrorCode, local};

pub(crate) fn read_regular(path: &Path, limit: usize) -> Result<Vec<u8>, ErrorCode> {
    let flags = (rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::NOFOLLOW)
        .bits()
        .try_into()
        .map_err(|_| ErrorCode::InvalidRequest)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
        .map_err(local::io_code)?;
    if !file.metadata().map_err(local::io_code)?.is_file() {
        return Err(ErrorCode::InvalidRequest);
    }
    let mut bytes = Vec::new();
    file.take((limit as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(local::io_code)?;
    if bytes.len() > limit {
        return Err(ErrorCode::RequestTooLarge);
    }
    Ok(bytes)
}
