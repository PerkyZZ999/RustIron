//! W878 (item 117): plan creation for DNS zone imports and record changes.

use super::*;

/// Fields shared by the two schema 1 DNS plans.
#[derive(clap::Args)]
pub(crate) struct DnsPlan {
    #[command(flatten)]
    header: PlanHeader,
    /// Lowercase zone name without a final dot.
    #[arg(long)]
    zone: String,
    #[arg(long)]
    valid_from: u64,
    #[arg(long)]
    expires_at: u64,
    #[arg(long)]
    limitation: Vec<String>,
}

impl DnsPlan {
    fn draft(self, verb: &str) -> serde_json::Value {
        let limitations = if self.limitation.is_empty() {
            vec!["operator-supplied DNS inputs; Rustiron did not observe the host".to_owned()]
        } else {
            self.limitation
        };
        self.header.draft(
            1,
            serde_json::json!({
                "verb": verb,
                "zone": self.zone,
                "risk_class": "lab_only",
                "valid_from": self.valid_from,
                "expires_at": self.expires_at,
                "limitations": limitations,
            }),
        )
    }
}

pub(super) fn read_dns_input(path: &Path, limit: usize) -> Result<Vec<u8>, ExitCode> {
    file_input::read(path, limit).map_err(|error| {
        let name = match error {
            ErrorCode::RequestTooLarge => "DNS_INPUT_TOO_LARGE",
            _ => "INVALID_DNS_INPUT",
        };
        fail(error.exit_code(), name)
    })
}

pub(crate) fn dns_zone_import(request: DnsPlan, zone_file: &Path) -> ExitCode {
    let Ok(zone) = ZoneName::try_from(request.zone.clone()) else {
        return fail(ErrorCode::InvalidRequest.exit_code(), "INVALID_PLAN");
    };
    let bytes = match read_dns_input(zone_file, MAX_ZONE_BYTES) {
        Ok(bytes) => bytes,
        Err(status) => return status,
    };
    let Ok(parsed) = parse_zone(&zone, &bytes) else {
        return fail(ErrorCode::InvalidRequest.exit_code(), "INVALID_ZONE_FILE");
    };
    let mut draft = request.draft("dns_zone_import");
    draft["zone_sha256"] = parsed.sha256.as_str().into();
    draft["record_sets"] = parsed.record_sets.len().into();
    draft["expected_effects"] = serde_json::json!({
        "creates_zone": true,
        "answers_queries": true,
        "changes_other_zones": false,
        "changes_delegation": false,
    });
    emit_canonical(&draft)
}

pub(crate) fn dns_change(request: DnsPlan, operations_file: &Path) -> ExitCode {
    let bytes = match read_dns_input(operations_file, MAX_REQUEST_BYTES) {
        Ok(bytes) => bytes,
        Err(status) => return status,
    };
    let Ok(operations) = serde_json::from_slice::<Vec<SetOperation>>(&bytes) else {
        return fail(
            ErrorCode::InvalidRequest.exit_code(),
            "INVALID_DNS_OPERATIONS",
        );
    };
    let mut draft = request.draft("dns_change");
    draft["operations"] = serde_json::json!(operations);
    draft["expected_effects"] = serde_json::json!({
        "changes_records": true,
        "changes_soa_or_ns": false,
        "changes_other_zones": false,
        "changes_delegation": false,
    });
    emit_canonical(&draft)
}
