//! W852 (item 79): the stored status samples and their JSON files, and merging the host status with the executor observation.

use super::*;

pub(crate) fn read_json(path: &Path, limit: usize) -> Result<Value, ErrorCode> {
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
    file.take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(local::io_code)?;
    if bytes.len() > limit {
        return Err(ErrorCode::RequestTooLarge);
    }
    serde_json::from_slice(&bytes).map_err(|_| ErrorCode::InvalidRequest)
}

pub(crate) fn write_json(path: &Path, value: &Value) -> Result<(), ErrorCode> {
    let parent = path.parent().ok_or(ErrorCode::InvalidRequest)?;
    if !parent.metadata().map_err(local::io_code)?.is_dir() {
        return Err(ErrorCode::InvalidRequest);
    }
    if path
        .symlink_metadata()
        .is_ok_and(|meta| meta.file_type().is_symlink())
    {
        return Err(ErrorCode::InvalidRequest);
    }
    let name = path.file_name().ok_or(ErrorCode::InvalidRequest)?;
    let temporary = parent.join(format!("{}.tmp", name.to_string_lossy()));
    let _ = fs::remove_file(&temporary);
    {
        let flags = rustix::fs::OFlags::NOFOLLOW
            .bits()
            .try_into()
            .map_err(|_| ErrorCode::InvalidRequest)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(flags)
            .open(&temporary)
            .map_err(local::io_code)?;
        file.write_all(value.to_string().as_bytes())
            .map_err(local::io_code)?;
        file.write_all(b"\n").map_err(local::io_code)?;
    }
    fs::rename(&temporary, path).map_err(local::io_code)
}

pub(super) fn used_percent(total: Option<u64>, available: Option<u64>) -> Option<u8> {
    let total = total?;
    let available = available?;
    if total == 0 {
        return None;
    }
    let ratio = (total.saturating_sub(available) as f64 / total as f64) * 100.0;
    Some(ratio.round().clamp(0.0, 100.0) as u8)
}

pub(super) fn cpu_percent(status: &Value) -> Option<u8> {
    let count = status["cpu"]["count"].as_u64()?;
    let load = status["cpu"]["load"].as_array()?.get(1)?.as_f64()?;
    if count == 0 {
        return None;
    }
    Some(((load / count as f64) * 100.0).round().clamp(0.0, 100.0) as u8)
}

pub(crate) fn sample(status: &Value) -> Value {
    json!({
        "t": status["observed_at"],
        "cpu": cpu_percent(status),
        "mem": used_percent(
            status["memory"]["total_bytes"].as_u64(),
            status["memory"]["available_bytes"].as_u64(),
        ),
        "disk": used_percent(
            status["disk"]["total_bytes"].as_u64(),
            status["disk"]["available_bytes"].as_u64(),
        ),
    })
}

/// A missing file and a zero-length file both mean there is no sample history.
/// A symlink or a non-empty file with the wrong schema is still refused.
pub(super) fn stored_samples(path: &Path) -> Result<Vec<Value>, ErrorCode> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(local::io_code(error)),
    };
    if !metadata.file_type().is_file() {
        return Err(ErrorCode::InvalidRequest);
    }
    if metadata.len() == 0 {
        return Ok(Vec::new());
    }
    let existing = read_json(path, MAX_STATUS_BYTES)?;
    if existing["schema"] != SAMPLE_SCHEMA {
        return Err(ErrorCode::UnsupportedVersion);
    }
    Ok(existing["samples"].as_array().cloned().unwrap_or_default())
}

pub(crate) fn record_samples(path: &Path, status: &Value) -> Result<Value, ErrorCode> {
    let next = sample(status);
    let mut samples = stored_samples(path)?;
    if samples
        .last()
        .is_some_and(|last| last["t"] == next["t"] && !next["t"].is_null())
    {
        samples.pop();
    }
    samples.push(next);
    if samples.len() > MAX_SAMPLES {
        samples.drain(0..samples.len() - MAX_SAMPLES);
    }
    let document = json!({ "schema": SAMPLE_SCHEMA, "samples": samples });
    write_json(path, &document)?;
    Ok(document)
}

pub(crate) fn merge_observation(
    observation: Value,
    mut status: Value,
    samples: Option<&Value>,
) -> Result<Value, ErrorCode> {
    if observation["schema"] != OBSERVATION_SCHEMA {
        return Err(ErrorCode::UnsupportedVersion);
    }
    if status["schema"] != STATUS_SCHEMA {
        return Err(ErrorCode::InvalidRequest);
    }
    if let Some(document) = samples {
        if document["schema"] != SAMPLE_SCHEMA {
            return Err(ErrorCode::UnsupportedVersion);
        }
        status["samples"] = document["samples"].clone();
    }
    let mut merged = observation;
    annotate_site_http(&mut merged);
    annotate_proxy_ports(&mut merged, proc_tcp_tables().as_deref());
    annotate_app_units(&mut merged);
    merged["machine"] = status;
    Ok(merged)
}
