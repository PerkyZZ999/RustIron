//! Read one correlated response from the local coordinator.

use std::{path::Path, time::Instant};

use rustiron_contracts::{
    ErrorCode, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, ReadCommand, ReadData, Request, Response,
    decode_response, encode_request,
    local::{self, DEADLINE},
};

pub(crate) fn exchange_read(path: &Path, request: &Request) -> Result<Response, ErrorCode> {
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
