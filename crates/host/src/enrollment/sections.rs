//! Render provisioning, migration, backup, and admission limits.

use std::{collections::BTreeSet, io, net::IpAddr};

use clap::Args;
use serde_json::{Value, json};

use super::{digest, identifier, missing_required, network::address};

#[derive(Args)]
pub(super) struct Provisioning {
    #[arg(long)]
    wordpress_sha256: Option<String>,
    #[arg(long)]
    uid_range: Option<String>,
    #[arg(long)]
    category_range: Option<String>,
    #[arg(long, allow_negative_numbers = true)]
    quota_block_hard_kib: Option<i64>,
    #[arg(long, allow_negative_numbers = true)]
    quota_inode_hard: Option<i64>,
}

impl Provisioning {
    pub(super) fn render(&self) -> io::Result<Option<Value>> {
        let (recipe, uid, category, block, inode) = (
            self.wordpress_sha256.as_deref(),
            self.uid_range.as_deref(),
            self.category_range.as_deref(),
            self.quota_block_hard_kib,
            self.quota_inode_hard,
        );
        if matches!(
            (recipe, uid, category, block, inode),
            (None, None, None, None, None)
        ) {
            return Ok(None);
        }
        let (Some(recipe), Some(uid), Some(category), Some(block), Some(inode)) =
            (recipe, uid, category, block, inode)
        else {
            return Err(io::Error::other(
                "provisioning needs the recipe digest, both ranges and both quota limits",
            ));
        };
        let (uid_min, uid_max) = number_range("--uid-range", uid, 2000, 59_999)?;
        let (category_min, category_max) = number_range("--category-range", category, 1, 1023)?;
        let block = bounded(
            "--quota-block-hard-kib",
            block,
            64 * 1024,
            16 * 1024 * 1024 * 1024,
            "-",
        )?;
        let inode = bounded("--quota-inode-hard", inode, 1000, 100_000_000, "-")?;
        Ok(Some(json!({
            "wordpress_713_sha256": digest("--wordpress-sha256", recipe)?,
            "uid_min": uid_min, "uid_max": uid_max, "category_min": category_min, "category_max": category_max,
            "quota": {"block_hard_kib": block, "inode_hard": inode},
        })))
    }
}

#[derive(Args)]
pub(super) struct Migration {
    #[arg(long)]
    migration_php_versions: Option<String>,
    #[arg(long)]
    migration_static_alias_http: bool,
}

impl Migration {
    pub(super) fn render(
        &self,
        provisioning: bool,
        ols: Option<&Value>,
    ) -> io::Result<Option<Value>> {
        let Some(versions) = self.migration_php_versions.as_deref() else {
            if self.migration_static_alias_http {
                return Err(io::Error::other(
                    "static alias HTTP needs --migration-php-versions",
                ));
            }
            return Ok(None);
        };
        if !provisioning {
            return Err(io::Error::other(
                "the migration section needs the provisioning section",
            ));
        }
        let versions: Vec<_> = versions.split(',').collect();
        if !(1..=8).contains(&versions.len())
            || versions.iter().collect::<BTreeSet<_>>().len() != versions.len()
            || !versions.iter().all(|version| php_version(version))
        {
            return Err(io::Error::other(
                "--migration-php-versions must be 1 to 8 distinct X.Y versions (5.0 to 9.99)",
            ));
        }
        let mut migration = json!({ "php_versions": versions });
        if self.migration_static_alias_http {
            let loopback = ols
                .and_then(|value| value["address"].as_str())
                .and_then(|listener| address("--ols-address", listener).ok())
                .is_some_and(|(host, _)| IpAddr::is_loopback(&host));
            if !loopback {
                return Err(io::Error::other(
                    "static alias HTTP needs an OLS loopback listener",
                ));
            }
            migration["static_alias_http"] = json!(true);
        }
        Ok(Some(migration))
    }
}

fn php_version(text: &str) -> bool {
    text.split_once('.').is_some_and(|(major, minor)| {
        matches!(major.as_bytes(), [b'5'..=b'9'])
            && (1..=2).contains(&minor.len())
            && minor.bytes().all(|byte| byte.is_ascii_digit())
    })
}

#[derive(Args)]
pub(super) struct ProductBackup {
    #[arg(long)]
    product_backup_destination_id: Option<String>,
    #[arg(long)]
    product_backup_digest: Option<String>,
}

impl ProductBackup {
    pub(super) fn render(&self) -> io::Result<Option<Value>> {
        match (
            self.product_backup_destination_id.as_deref(),
            self.product_backup_digest.as_deref(),
        ) {
            (None, None) => Ok(None),
            (Some(id), Some(pin)) => Ok(Some(json!({
                "destination_id": identifier("--product-backup-destination-id", id)?,
                "destination_policy_digest": digest("--product-backup-digest", pin)?,
            }))),
            _ => Err(io::Error::other(
                "the product backup pin needs the destination ID and its digest",
            )),
        }
    }
}

#[derive(Args)]
#[group(skip)]
pub(super) struct BlastRadius {
    #[arg(long, allow_negative_numbers = true)]
    blast_radius_window_seconds: Option<i64>,
    #[arg(long, allow_negative_numbers = true)]
    blast_radius_max_admissions: Option<i64>,
    #[arg(long, allow_negative_numbers = true)]
    blast_radius_max_ols_reloads: Option<i64>,
    #[arg(long, allow_negative_numbers = true)]
    blast_radius_max_served_sites: Option<i64>,
    #[arg(long, allow_negative_numbers = true)]
    blast_radius_max_total_admissions: Option<i64>,
    #[arg(long, allow_negative_numbers = true)]
    blast_radius_max_total_ols_reloads: Option<i64>,
}

impl BlastRadius {
    fn required(&self) -> [(Option<i64>, &'static str, &'static str, i64, i64); 4] {
        [
            (
                self.blast_radius_window_seconds,
                "--blast-radius-window-seconds",
                "window_seconds",
                60,
                86_400,
            ),
            (
                self.blast_radius_max_admissions,
                "--blast-radius-max-admissions",
                "max_admissions_per_window",
                1,
                1000,
            ),
            (
                self.blast_radius_max_ols_reloads,
                "--blast-radius-max-ols-reloads",
                "max_ols_reloads_per_window",
                1,
                64,
            ),
            (
                self.blast_radius_max_served_sites,
                "--blast-radius-max-served-sites",
                "max_served_sites_per_activation",
                1,
                32,
            ),
        ]
    }

    pub(super) fn missing_required(&self) -> Option<&'static str> {
        missing_required(
            &self
                .required()
                .map(|(value, flag, ..)| (value.is_some(), flag)),
        )
    }

    pub(super) fn render(&self) -> io::Result<Option<Value>> {
        let required = self.required();
        let optional = [
            (
                self.blast_radius_max_total_admissions,
                "--blast-radius-max-total-admissions",
                "max_total_admissions",
                1,
                10_000,
            ),
            (
                self.blast_radius_max_total_ols_reloads,
                "--blast-radius-max-total-ols-reloads",
                "max_total_ols_reloads",
                1,
                1000,
            ),
        ];
        if required
            .iter()
            .chain(&optional)
            .all(|(value, ..)| value.is_none())
        {
            return Ok(None);
        }
        if self.missing_required().is_some() {
            return Err(io::Error::other(
                "blast-radius needs --blast-radius-window-seconds, --blast-radius-max-admissions, --blast-radius-max-ols-reloads, and --blast-radius-max-served-sites",
            ));
        }
        let mut section = serde_json::Map::new();
        for (value, flag, field, low, high) in required.into_iter().chain(optional) {
            if let Some(value) = value {
                section.insert(
                    field.to_owned(),
                    json!(bounded(flag, value, low, high, "..")?),
                );
            }
        }
        Ok(Some(Value::Object(section)))
    }
}

fn number_range(flag: &str, text: &str, low: u64, high: u64) -> io::Result<(u64, u64)> {
    let parse = |part: &str| -> Option<u64> {
        ((1..=10).contains(&part.len()) && part.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| part.parse().ok())
            .flatten()
    };
    let (first, last) = text
        .split_once('-')
        .and_then(|(first, last)| Some((parse(first)?, parse(last)?)))
        .ok_or_else(|| io::Error::other(format!("{flag} must be MIN-MAX")))?;
    if !(low <= first && first <= last && last <= high) {
        return Err(io::Error::other(format!(
            "{flag} must be ordered inside {low}-{high}"
        )));
    }
    Ok((first, last))
}

fn bounded(flag: &str, value: i64, low: i64, high: i64, separator: &str) -> io::Result<i64> {
    if !(low..=high).contains(&value) {
        return Err(io::Error::other(format!(
            "{flag} must be {low}{separator}{high}"
        )));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_product_backup_pin_renders_the_object_the_executor_loads() {
        // W374: crates/executor/tests/product_profile/backup.rs loads this object.
        let pin = "b".repeat(64);
        let backup = ProductBackup {
            product_backup_destination_id: Some("offsite_fixture".into()),
            product_backup_digest: Some(pin.clone()),
        };
        assert_eq!(
            backup.render().unwrap(),
            Some(json!({"destination_id": "offsite_fixture", "destination_policy_digest": pin}))
        );
        let none = ProductBackup {
            product_backup_destination_id: None,
            product_backup_digest: None,
        };
        assert_eq!(none.render().unwrap(), None);
        let half = ProductBackup {
            product_backup_destination_id: Some("offsite_fixture".into()),
            product_backup_digest: None,
        };
        assert!(half.render().is_err());
    }
}
