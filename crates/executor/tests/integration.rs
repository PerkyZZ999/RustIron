//! Consolidated integration test binary for `rustiron-executor`.
//!
//! `product_profile` remains a separate `[[test]]` target so product-profile
//! gates can build and run `--test product_profile` in isolation.

mod support;

mod admission;
mod app_admission;
mod blast_radius;
mod config_activate_abuse;
#[cfg(rustiron_lab_records)]
mod coordinator_unit;
mod ejected_label;
mod ejected_vhost;
mod error_codes;
mod host_layout;
mod inventory_worker;
#[cfg(rustiron_lab_records)]
mod lab_audit_check;
mod ols_activation_faults;
mod ols_adoption;
mod ols_boot_guard;
mod ols_bootstrap;
mod ols_bootstrap_reconcile;
mod ols_config_test;
mod ols_drift;
mod ols_empty_history;
mod ols_history;
mod ols_render;
mod php_capacity;
mod php_preflight;
#[cfg(rustiron_lab_records)]
mod php_unit_template;
mod provision_steps;
mod readopt;
mod receipt_signature;
mod store_units;
mod unsafe_scope;
