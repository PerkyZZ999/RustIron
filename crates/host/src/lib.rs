//! Rustiron installation and host maintenance tooling.

// Shared helpers that the binary also uses; not a supported library interface.
#[doc(hidden)]
pub mod command;
pub mod receipt_check;
#[doc(hidden)]
pub mod sshsig;
pub mod staged_payload;
pub mod uninstall_archive;
#[doc(hidden)]
pub mod unique_json;
#[doc(hidden)]
pub mod workspace;
