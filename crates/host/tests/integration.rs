//! Consolidated integration test harness for `rustiron-host`.
//!
//! All 11 test modules stay at their original paths under `tests/` while
//! compiling and linking into one test binary (`autotests = false`).

mod app_pack;
mod emdash_migration;
mod emdash_recipe;
mod install_wizard;
mod preflight_cli;
mod public_export;
mod release_bundle;
mod sbom;
mod staged_payload;
mod uninstall_archive;
mod wordpress_recipe;
