//! Review the version floor and support dates in the local stack matrix.

use std::{cmp::Ordering, io};

use serde::Deserialize;
use serde_json::Value;

use super::{Finding, sanitize, string};

const DAY: i128 = 86_400;
const SOURCE: &str = "support_matrix";

#[derive(Deserialize)]
struct Matrix {
    reviewed: Option<String>,
    reviewed_unix: u64,
    review_days: u64,
    warn_before_end_days: u64,
    components: Vec<Component>,
}

#[derive(Deserialize)]
struct Component {
    name: String,
    series: String,
    minimum: String,
    end_of_life: Option<String>,
    end_of_life_unix: Option<u64>,
    #[serde(default)]
    when_installed: bool,
}

pub(super) fn check(
    matrix: &Value,
    now: i64,
    observation: Option<&Value>,
) -> io::Result<Vec<Finding>> {
    if matrix["schema"] != "rustiron-support-matrix/1" {
        return Err(io::Error::other("unsupported support-matrix schema"));
    }
    let matrix = serde_json::from_value::<Matrix>(matrix.clone())
        .map_err(|_| io::Error::other("invalid support-matrix timing fields or components"))?;
    let now = i128::from(now);
    let mut findings = Vec::new();
    if now > i128::from(matrix.reviewed_unix) + i128::from(matrix.review_days) * DAY {
        findings.push(Finding {
            source: SOURCE,
            component: SOURCE.into(),
            installed_version: sanitize(matrix.reviewed.as_deref().unwrap_or_default(), 32),
            advisory_id: "MATRIX-REVIEW-OVERDUE".into(),
            severity: "moderate",
            sla_hours: 168,
            fixed_version: None,
            summary: format!("Support matrix review is past its {}-day review window.", matrix.review_days),
            next_action: "Review upstream versions and EOL dates in crates/control/support-matrix.json.",
        });
    }
    let machine = observation.map_or(&Value::Null, |obs| &obs["machine"]);
    for component in &matrix.components {
        if component.when_installed && machine["stack"][&component.name].is_null() {
            continue;
        }
        if let Some(finding) = component.support_window(now, matrix.warn_before_end_days) {
            findings.push(finding);
        }
        if let Some(actual) = component.observed(machine)
            && let Some(finding) = component.installed_version(actual)
        {
            findings.push(finding);
        }
    }
    Ok(findings)
}

impl Component {
    fn support_window(&self, now: i128, warn_days: u64) -> Option<Finding> {
        let end = i128::from(self.end_of_life_unix?);
        let name = &self.name;
        let series = &self.series;
        let date = self.end_of_life.as_deref().unwrap_or("None");
        let (kind, severity, sla_hours, summary, next_action) = if now >= end {
            (
                "EOL-EXPIRED",
                "critical",
                48,
                format!("{name} series {series} reached end of life ({date})."),
                "Plan a supported-series upgrade and rehearse on a disposable VM.",
            )
        } else if now + i128::from(warn_days) * DAY >= end {
            (
                "EOL-SOON",
                "moderate",
                168,
                format!("{name} series {series} is within {warn_days} days of EOL ({date})."),
                "Prepare next supported-series decision and lab upgrade rehearsal.",
            )
        } else {
            return None;
        };
        Some(Finding {
            source: SOURCE,
            component: name.clone(),
            installed_version: series.clone(),
            advisory_id: format!("{kind}-{}", name.to_uppercase()),
            severity,
            sla_hours,
            fixed_version: None,
            summary,
            next_action,
        })
    }

    fn observed<'a>(&self, machine: &'a Value) -> Option<&'a str> {
        let stack = &machine["stack"];
        match self.name.as_str() {
            "os" if machine["os"].is_object() => machine["os"]["version"].as_str(),
            "php" if stack["php"].is_array() => {
                let versions = stack["php"].as_array()?;
                versions
                    .iter()
                    .filter_map(Value::as_str)
                    .filter(|version| self.in_series(version))
                    .max_by(|a, b| {
                        compare_versions(a, b).unwrap_or_else(|| {
                            match (is_version(a), is_version(b)) {
                                (true, false) => Ordering::Greater,
                                (false, true) => Ordering::Less,
                                _ => Ordering::Equal,
                            }
                        })
                    })
                    .or_else(|| versions.first().map(string))
            }
            name => stack[name].as_str(),
        }
    }

    fn in_series(&self, actual: &str) -> bool {
        actual == self.series
            || actual
                .strip_prefix(&self.series)
                .is_some_and(|suffix| suffix.starts_with('.'))
    }

    fn installed_version(&self, actual: &str) -> Option<Finding> {
        let name = &self.name;
        let safe_actual = sanitize(actual, 64);
        let (kind, summary, next_action) = if !self.in_series(actual) {
            (
                "UNSUPPORTED-SERIES",
                format!(
                    "Observed {name} {safe_actual} is outside supported series {}.",
                    self.series
                ),
                "Rehearse upgrade to supported series on disposable VM before owner approval.",
            )
        } else if compare_versions(actual, &self.minimum) == Some(Ordering::Less) {
            (
                "BELOW-MINIMUM",
                format!(
                    "Observed {name} {safe_actual} is older than reviewed minimum {}.",
                    self.minimum
                ),
                "Apply reviewed stack update procedure and re-observe host.",
            )
        } else {
            return None;
        };
        Some(Finding {
            source: SOURCE,
            component: name.clone(),
            installed_version: safe_actual,
            advisory_id: format!("{kind}-{}", name.to_uppercase()),
            severity: "high",
            sla_hours: 48,
            fixed_version: Some(self.minimum.clone()),
            summary,
            next_action,
        })
    }
}

fn is_version(text: &str) -> bool {
    text.split('.')
        .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

fn compare_versions(left: &str, right: &str) -> Option<Ordering> {
    if !is_version(left) || !is_version(right) {
        return None;
    }
    let mut right = right.split('.');
    for part in left.split('.') {
        let order = super::decimal_order(part, right.next().unwrap_or("0"));
        if order != Ordering::Equal {
            return Some(order);
        }
    }
    Some(
        if right.any(|part| super::decimal_order(part, "0") == Ordering::Greater) {
            Ordering::Less
        } else {
            Ordering::Equal
        },
    )
}
