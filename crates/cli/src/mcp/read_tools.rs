//! W879 (item 118): the read-only tools: coordinator queries, the host summary views, plan inspection, diagnoses, and the bounded runner they share.

use super::*;

pub(super) fn coordinator_tool(id: Value, socket: Option<&Path>, command: ReadCommand) -> Value {
    coordinator_tool_with(id, socket, command, |wire| wire)
}

/// D-104 (W779): one `host_summary` read, shown through `view`. A view only
/// selects or counts fields; it never adds host data.
pub(super) fn summary_tool(
    id: Value,
    socket: Option<&Path>,
    view: impl FnOnce(&Value) -> Value,
) -> Value {
    coordinator_tool_with(id, socket, ReadCommand::HostSummary, |mut wire| {
        let selected = view(&wire["data"]["value"]);
        wire["data"]["value"] = selected;
        wire
    })
}

pub(super) fn summary_host_view(summary: &Value) -> Value {
    let sites = summary["sites"].as_array().cloned().unwrap_or_default();
    let mut by_state = serde_json::Map::new();
    for site in &sites {
        let state = site["state"].as_str().unwrap_or("unknown").to_owned();
        let count = by_state.get(&state).and_then(Value::as_u64).unwrap_or(0) + 1;
        by_state.insert(state, json!(count));
    }
    let findings = summary["certificates"].as_array().map_or(0, |all| {
        all.iter().filter(|c| !c["finding"].is_null()).count()
    });
    json!({
        "observed_at": summary["observed_at"],
        "journal_last_time": summary["journal_last_time"],
        "signature_verifier_matches": summary["signature_verifier_matches"],
        "backup_destination_enrolled": summary["backup_destination_enrolled"],
        "backup_retention_days": summary["backup_retention_days"],
        "sites": sites,
        "counts": {
            "sites": sites.len(),
            "sites_by_state": by_state,
            "certificates": summary["certificates"].as_array().map_or(0, Vec::len),
            "certificates_with_finding": findings,
            "sites_with_backups": summary["backups"].as_array().map_or(0, Vec::len),
        },
    })
}

pub(super) fn summary_backup_view(summary: &Value, site_id: Option<&Id>) -> Value {
    let wanted =
        |row: &Value| site_id.is_none_or(|id| row["site_id"].as_str() == Some(id.as_str()));
    let backups: Vec<Value> = summary["backups"]
        .as_array()
        .map(|rows| rows.iter().filter(|row| wanted(row)).cloned().collect())
        .unwrap_or_default();
    let covered: std::collections::BTreeSet<&str> = summary["backups"]
        .as_array()
        .map(|rows| {
            rows.iter()
                .filter_map(|row| row["site_id"].as_str())
                .collect()
        })
        .unwrap_or_default();
    // Owned sites (succeeded or adopted) that have no recorded capture or probe.
    let without: Vec<Value> = summary["sites"]
        .as_array()
        .map(|rows| {
            rows.iter()
                .filter(|row| matches!(row["state"].as_str(), Some("succeeded" | "adopted")))
                .filter(|row| wanted(row))
                .filter_map(|row| row["site_id"].as_str())
                .filter(|site| !covered.contains(site))
                .map(|site| json!(site))
                .collect()
        })
        .unwrap_or_default();
    json!({
        "observed_at": summary["observed_at"],
        "backup_destination_enrolled": summary["backup_destination_enrolled"],
        "backup_retention_days": summary["backup_retention_days"],
        "backups": backups,
        "owned_sites_without_backups": without,
    })
}

pub(super) fn coordinator_tool_with(
    id: Value,
    socket: Option<&Path>,
    command: ReadCommand,
    view: impl FnOnce(Value) -> Value,
) -> Value {
    let Some(path) = socket else {
        return tool_error(
            id,
            "COORDINATOR_NOT_CONFIGURED",
            "No local coordinator socket configured.",
        );
    };
    let seq = REQ_SEQ.fetch_add(1, Ordering::Relaxed);
    let Ok(request_id) = Id::try_from(format!("mcp-{}-{seq}", std::process::id())) else {
        return tool_error(id, "INVALID_REQUEST", "Request ID out of bounds.");
    };
    let request = Request {
        request_id,
        command,
    };
    let response = exchange_read(path, &request).unwrap_or_else(|code| Response {
        request_id: None,
        result: Err(ApiError::new(code)),
    });
    let Ok(encoded) = encode_response(&response) else {
        return tool_error(id, "RESPONSE_TOO_LARGE", "Response encoding failed.");
    };
    let Ok(wire_json) = serde_json::from_slice::<Value>(&encoded) else {
        return tool_error(id, "INVALID_RESPONSE", "Response JSON parse failed.");
    };
    let is_error = response.result.is_err();
    tool_result(
        id,
        if is_error { wire_json } else { view(wire_json) },
        is_error,
    )
}

pub(super) fn exchange_read(path: &Path, request: &Request) -> Result<Response, ErrorCode> {
    let deadline = Instant::now() + DEADLINE;
    let uid = local::operator_uid()?;
    let mut stream = local::connect(path, uid, deadline)?;
    let bytes = encode_request(request).map_err(|error| error.api_error().code())?;
    local::write_frame(
        &mut stream,
        &bytes,
        MAX_REQUEST_BYTES,
        ErrorCode::RequestTooLarge,
        deadline,
    )?;
    let reply = local::read_frame(
        &mut stream,
        MAX_RESPONSE_BYTES,
        ErrorCode::ResponseTooLarge,
        deadline,
    )?;
    let response = decode_response(&reply).map_err(|error| error.api_error().code())?;
    if response
        .request_id
        .as_ref()
        .is_some_and(|actual| actual != &request.request_id)
    {
        return Err(ErrorCode::InvalidRequest);
    }
    let kind_matches = matches!(
        (&request.command, &response.result),
        (ReadCommand::Doctor, Ok(ReadData::Doctor(_)))
            | (ReadCommand::SiteList { .. }, Ok(ReadData::SiteList(_)))
            | (
                ReadCommand::SiteInspect { .. },
                Ok(ReadData::SiteInspect(_))
            )
            | (ReadCommand::HostSummary, Ok(ReadData::HostSummary(_)))
            | (_, Err(_))
    ) || matches!(
        (&request.command, &response.result),
        (ReadCommand::OperationStatus { operation_id }, Ok(ReadData::OperationStatus(status)))
            if *operation_id == status.operation_id
    ) || matches!(
        (&request.command, &response.result),
        (ReadCommand::EvidenceExport { operation_id }, Ok(ReadData::EvidenceExport(evidence)))
            if *operation_id == evidence.operation_id
    );
    if !kind_matches {
        return Err(ErrorCode::InvalidRequest);
    }
    Ok(response)
}

pub(super) fn tool_plan_inspect(id: Value, plan_json: &str) -> Value {
    let bytes = plan_json.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_REQUEST_BYTES {
        return tool_error(id, "INVALID_PLAN_INPUT", "Plan input empty or over bound.");
    }
    let Some((verb, digest, lines)) = plan_summary::describe(bytes) else {
        return tool_error(
            id,
            "INVALID_PLAN_INPUT",
            "Plan did not match any closed Rustiron contract.",
        );
    };
    let escaped_lines: Vec<Value> = lines
        .into_iter()
        .map(|(label, value)| json!({ "label": label, "value": escape_human(&value) }))
        .collect();
    tool_result(
        id,
        json!({
            "verb": verb,
            "plan_digest": digest,
            "fields": escaped_lines,
            "authority": "none_read_only"
        }),
        false,
    )
}

/// W786 (v0.3 item 49, D-107): the host's diagnoses from the installed
/// `rustiron-control --host-status --diagnose` (unprivileged host checks, no
/// repairs). The program and its two arguments are fixed; the environment is empty; the run
/// is bounded in time and output. Problems are listed, passed checks counted.
pub(super) fn tool_diagnoses(id: Value, program: &Path) -> Value {
    match run_diagnose(program) {
        Ok(diagnosis) => {
            let findings = diagnosis["findings"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            let (passed, problems): (Vec<Value>, Vec<Value>) =
                findings.into_iter().partition(|f| f["state"] == "ok");
            tool_result(
                id,
                json!({
                    "summary": diagnosis["summary"],
                    "observed_at": diagnosis["observed_at"],
                    "repairs": "none: diagnoses change nothing",
                    "problems": problems,
                    "passed_checks": passed.len(),
                }),
                false,
            )
        }
        Err(code) => tool_error(id, code, "The host diagnosis is not available here."),
    }
}

pub(super) fn run_diagnose(program: &Path) -> Result<Value, &'static str> {
    // `--host-status` is the mode; `--diagnose` turns that status into findings.
    let run = run_bounded(
        program,
        &["--host-status", "--diagnose"],
        DIAGNOSE_MAX_BYTES,
        DIAGNOSE_TIMEOUT,
    )
    .map_err(|failure| match failure {
        RunFailure::NotAvailable => "DIAGNOSE_NOT_AVAILABLE",
        RunFailure::Failed => "DIAGNOSE_FAILED",
        RunFailure::TimedOut => "DIAGNOSE_TIMED_OUT",
    })?;
    if !run.success || run.truncated {
        return Err("DIAGNOSE_FAILED");
    }
    let diagnosis: Value = serde_json::from_slice(&run.bytes).map_err(|_| "DIAGNOSE_FAILED")?;
    if !diagnosis["findings"].is_array() {
        return Err("DIAGNOSE_FAILED");
    }
    Ok(diagnosis)
}

/// What a fixed program wrote, up to `max` bytes; `truncated` when it wrote more.
pub(crate) struct BoundedRun {
    pub(crate) bytes: Vec<u8>,
    pub(crate) truncated: bool,
    pub(crate) success: bool,
}

pub(crate) enum RunFailure {
    NotAvailable,
    Failed,
    TimedOut,
}

/// Runs one fixed program with fixed arguments, an empty environment, no
/// stdin, and no stderr, bounded in time and output (W786, W837).
pub(crate) fn run_bounded(
    program: &Path,
    args: &[&str],
    max: u64,
    timeout: Duration,
) -> Result<BoundedRun, RunFailure> {
    use std::{
        io::Read,
        process::{Command, Stdio},
    };
    if !program.is_absolute() || !program.is_file() {
        return Err(RunFailure::NotAvailable);
    }
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| RunFailure::NotAvailable)?;
    let stdout = child.stdout.take().ok_or(RunFailure::Failed)?;
    // Dropping the pipe after `max + 1` bytes stops a program that writes more.
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let read = stdout.take(max + 1).read_to_end(&mut bytes);
        read.map(|_| bytes)
    });
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|_| RunFailure::Failed)? {
            break status;
        }
        if started.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err(RunFailure::TimedOut);
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut bytes = reader
        .join()
        .map_err(|_| RunFailure::Failed)?
        .map_err(|_| RunFailure::Failed)?;
    let truncated = bytes.len() as u64 > max;
    bytes.truncate(usize::try_from(max).unwrap_or(usize::MAX));
    Ok(BoundedRun {
        bytes,
        truncated,
        success: status.success(),
    })
}

/// W904-F1: the receipt as exact JSON, hex-encoded. Every MCP string is
/// escaped (W644), which turns the armored signature's line breaks into `\n`
/// and breaks verification; hex has no character to escape, so an agent
/// decodes `receipt_json_hex` and checks the signature on that.
pub(super) fn evidence_view(mut wire: Value) -> Value {
    if let Some(receipt) = wire["data"]["value"].get("receipt")
        && let Ok(bytes) = serde_json::to_vec(receipt)
    {
        let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        wire["data"]["value"]["receipt_json_hex"] = Value::String(hex);
    }
    wire
}

/// W904-F2: the executor handles one request at a time, so a status query
/// waits behind a running operation (a backup takes minutes) and comes back
/// as `DEPENDENCY_UNAVAILABLE`. Say so, so an agent retries instead of
/// treating the operation as lost.
pub(super) const BUSY_HINT: &str = "The executor handles one request at a time. While an operation runs (a backup can take minutes), a status query waits and returns this error. Retry after a minute; the operation's state is not affected.";

pub(super) fn with_busy_hint(mut reply: Value) -> Value {
    let content = &mut reply["result"]["structuredContent"];
    if content["result"]["error"]["code"] == "DEPENDENCY_UNAVAILABLE" {
        content["result"]["hint"] = Value::String(BUSY_HINT.to_owned());
        let text = serde_json::to_string(content).unwrap_or_else(|_| "{}".to_owned());
        reply["result"]["content"][0]["text"] = Value::String(text);
    }
    reply
}
