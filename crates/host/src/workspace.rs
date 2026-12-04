//! Private scratch directories shared by host commands.

use std::{
    fs::{self, DirBuilder},
    io,
    os::unix::fs::DirBuilderExt,
    path::Path,
};

use rustix::rand::{GetRandomFlags, getrandom};

pub(crate) fn run<T>(
    parent: &Path,
    use_workspace: impl FnOnce(&Path) -> io::Result<T>,
) -> io::Result<T> {
    let path = create(parent)?;
    let result = use_workspace(&path);
    match (result, fs::remove_dir_all(&path)) {
        (Ok(data), Ok(())) => Ok(data),
        (Err(error), Ok(())) | (Ok(_), Err(error)) => Err(error),
        (Err(error), Err(cleanup)) => Err(io::Error::other(format!(
            "{error}; failed to remove updater workspace: {cleanup}"
        ))),
    }
}

pub(crate) fn create(parent: &Path) -> io::Result<std::path::PathBuf> {
    let path = parent.join(unique_name("rustiron-updater-work-")?);
    DirBuilder::new().mode(0o700).create(&path)?;
    Ok(path)
}

/// Return `prefix` followed by 128 random bits in hex, for a new private name.
pub(crate) fn unique_name(prefix: &str) -> io::Result<String> {
    let mut nonce = [0; 16];
    if getrandom(&mut nonce, GetRandomFlags::empty())? != nonce.len() {
        return Err(io::Error::other(format!("short random read for {prefix}")));
    }
    Ok(format!("{prefix}{:032x}", u128::from_ne_bytes(nonce)))
}

#[cfg(test)]
mod tests {
    #[test]
    fn unique_names_keep_the_prefix_and_differ() {
        let first = super::unique_name(".rustiron-test-").unwrap();
        let second = super::unique_name(".rustiron-test-").unwrap();
        assert_eq!(first.len(), ".rustiron-test-".len() + 32);
        assert!(first.starts_with(".rustiron-test-"));
        assert_ne!(first, second);
    }
}
