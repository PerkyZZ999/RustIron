//! Peer-checked transport to an executor; not exposed on the operator socket.

use std::{
    fs,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};

use rustiron_contracts::{
    ApiError, ErrorCode, Id, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES,
    execution::{
        StatusQuery, StatusResponse, SubmissionReply, decode_status_response,
        decode_submission_reply, encode_status_query, encode_submission,
    },
    local::{self, DEADLINE},
};

const SUBMISSION_REPLY_WAIT: Duration = Duration::from_secs(600);

/// A failed submission, classified by whether any request bytes may have left.
#[derive(Debug, Eq, PartialEq)]
pub enum SubmitFailure {
    /// The supplied data could not form a bounded submission.
    InvalidInput,
    /// The request was not sent because the local identity or connection failed.
    NotSent,
    /// Sending began or a reply was unusable; the effect requires reconciliation.
    OutcomeUnknown,
}

/// Immutable local executor endpoint, configured by the coordinator itself.
/// Production always requires a root-owned socket and a root kernel peer.
#[derive(Clone)]
pub struct ExecutorTransport {
    socket: PathBuf,
    owner_uid: u32,
    peer_uid: u32,
}

impl ExecutorTransport {
    /// Selects an absolute executor socket path; no request can override it.
    pub fn new(socket: PathBuf) -> Result<Self, ErrorCode> {
        if !socket.is_absolute() || socket.file_name().is_none() {
            return Err(ErrorCode::InvalidRequest);
        }
        Ok(Self {
            socket,
            owner_uid: 0,
            peer_uid: 0,
        })
    }

    #[cfg(test)]
    fn fixture(socket: PathBuf, owner_uid: u32, peer_uid: u32) -> Self {
        Self {
            socket,
            owner_uid,
            peer_uid,
        }
    }

    fn connect(&self, deadline: Instant) -> Result<std::os::unix::net::UnixStream, ErrorCode> {
        check_socket(&self.socket, self.owner_uid)?;
        local::connect_peer(&self.socket, self.peer_uid, deadline)
    }

    /// Reads a correlated recorded outcome, without applying any operation.
    pub fn status(&self, query: &StatusQuery) -> Result<StatusResponse, ErrorCode> {
        self.status_until(query, Instant::now() + DEADLINE)
    }

    pub(crate) fn status_until(
        &self,
        query: &StatusQuery,
        deadline: Instant,
    ) -> Result<StatusResponse, ErrorCode> {
        local::operator_uid()?;
        let bytes = encode_status_query(query).map_err(|_| ErrorCode::InvalidRequest)?;
        let mut stream = self.connect(deadline)?;
        local::write_frame(
            &mut stream,
            &bytes,
            MAX_REQUEST_BYTES,
            ErrorCode::RequestTooLarge,
            deadline,
        )
        .map_err(|_| ErrorCode::DependencyUnavailable)?;
        let reply = local::read_frame(
            &mut stream,
            MAX_RESPONSE_BYTES,
            ErrorCode::ResponseTooLarge,
            deadline,
        )
        .map_err(|_| ErrorCode::DependencyUnavailable)?;
        decode_status_response(&reply, query).map_err(|_| ErrorCode::DependencyUnavailable)
    }

    pub(crate) fn evidence_until(
        &self,
        query: &rustiron_contracts::execution::EvidenceQuery,
        deadline: Instant,
    ) -> Result<Result<rustiron_contracts::execution::EvidenceValue, ApiError>, ErrorCode> {
        local::operator_uid()?;
        let bytes = rustiron_contracts::execution::encode_evidence_query(query)
            .map_err(|_| ErrorCode::InvalidRequest)?;
        let mut stream = self.connect(deadline)?;
        local::write_frame(
            &mut stream,
            &bytes,
            MAX_REQUEST_BYTES,
            ErrorCode::RequestTooLarge,
            deadline,
        )
        .map_err(|_| ErrorCode::DependencyUnavailable)?;
        let reply = local::read_frame(
            &mut stream,
            MAX_RESPONSE_BYTES,
            ErrorCode::ResponseTooLarge,
            deadline,
        )
        .map_err(|_| ErrorCode::DependencyUnavailable)?;
        rustiron_contracts::execution::decode_evidence_response(&reply, query)
            .map_err(|_| ErrorCode::DependencyUnavailable)
    }

    /// One framed read exchange; the caller encodes and decodes.
    fn exchange(&self, bytes: &[u8], deadline: Instant) -> Result<Vec<u8>, ErrorCode> {
        local::operator_uid()?;
        let mut stream = self.connect(deadline)?;
        local::write_frame(
            &mut stream,
            bytes,
            MAX_REQUEST_BYTES,
            ErrorCode::RequestTooLarge,
            deadline,
        )
        .map_err(|_| ErrorCode::DependencyUnavailable)?;
        local::read_frame(
            &mut stream,
            MAX_RESPONSE_BYTES,
            ErrorCode::ResponseTooLarge,
            deadline,
        )
        .map_err(|_| ErrorCode::DependencyUnavailable)
    }

    /// D-103 (W778): the executor journal's owned sites, read-only.
    pub(crate) fn site_records_until(
        &self,
        query: &rustiron_contracts::execution::SiteRecordsQuery,
        deadline: Instant,
    ) -> Result<Result<Vec<rustiron_contracts::execution::SiteRecord>, ApiError>, ErrorCode> {
        let bytes = rustiron_contracts::execution::encode_site_records_query(query)
            .map_err(|_| ErrorCode::InvalidRequest)?;
        let reply = self.exchange(&bytes, deadline)?;
        rustiron_contracts::execution::decode_site_records_response(&reply, query)
            .map_err(|_| ErrorCode::DependencyUnavailable)
    }

    /// D-104 (W779): the executor's bounded host summary, read-only.
    pub(crate) fn host_summary_until(
        &self,
        query: &rustiron_contracts::summary::HostSummaryQuery,
        deadline: Instant,
    ) -> Result<Result<rustiron_contracts::summary::HostSummary, ApiError>, ErrorCode> {
        let bytes = rustiron_contracts::summary::encode_host_summary_query(query)
            .map_err(|_| ErrorCode::InvalidRequest)?;
        let reply = self.exchange(&bytes, deadline)?;
        rustiron_contracts::summary::decode_host_summary_response(&reply, query)
            .map_err(|_| ErrorCode::DependencyUnavailable)
    }

    /// Forwards one already-signed grant and plan without signing or retrying.
    pub fn submit(
        &self,
        operation_id: &Id,
        idempotency_key: &Id,
        plan: &[u8],
        grant: &[u8],
        signature: &str,
    ) -> Result<SubmissionReply, SubmitFailure> {
        let bytes = encode_submission(operation_id, idempotency_key, plan, grant, signature)
            .map_err(|_| SubmitFailure::InvalidInput)?;
        self.submit_encoded(operation_id, &bytes)
    }

    pub(crate) fn submit_encoded(
        &self,
        operation_id: &Id,
        bytes: &[u8],
    ) -> Result<SubmissionReply, SubmitFailure> {
        local::operator_uid().map_err(|_| SubmitFailure::NotSent)?;
        let deadline = Instant::now() + DEADLINE;
        let mut stream = self.connect(deadline).map_err(|_| SubmitFailure::NotSent)?;
        local::write_frame(
            &mut stream,
            bytes,
            MAX_REQUEST_BYTES,
            ErrorCode::RequestTooLarge,
            deadline,
        )
        .map_err(|_| SubmitFailure::OutcomeUnknown)?;
        let reply = local::read_frame(
            &mut stream,
            MAX_RESPONSE_BYTES,
            ErrorCode::ResponseTooLarge,
            Instant::now() + SUBMISSION_REPLY_WAIT,
        )
        .map_err(|_| SubmitFailure::OutcomeUnknown)?;
        decode_submission_reply(&reply, operation_id).map_err(|_| SubmitFailure::OutcomeUnknown)
    }
}

fn check_socket(path: &Path, owner_uid: u32) -> Result<(), ErrorCode> {
    let parent = path.parent().ok_or(ErrorCode::InvalidRequest)?;
    if !path.is_absolute() || path.file_name().is_none() {
        return Err(ErrorCode::InvalidRequest);
    }
    let mut current = PathBuf::from("/");
    for component in parent.components() {
        match component {
            Component::RootDir => continue,
            Component::Normal(part) => current.push(part),
            _ => return Err(ErrorCode::InvalidRequest),
        }
        let metadata = fs::symlink_metadata(&current).map_err(local::io_code)?;
        let final_directory = current == parent;
        let trusted_owner = metadata.uid() == 0 || metadata.uid() == owner_uid;
        let writable = metadata.mode() & 0o022 != 0;
        let sticky_ancestor =
            !final_directory && metadata.uid() == 0 && metadata.mode() & 0o1000 != 0;
        if !metadata.is_dir()
            || !trusted_owner
            || (writable && !sticky_ancestor)
            || (final_directory && metadata.uid() != owner_uid)
        {
            return Err(ErrorCode::UnauthorizedPeer);
        }
    }
    if parent == Path::new("/") {
        return Err(ErrorCode::UnauthorizedPeer);
    }
    let metadata = fs::symlink_metadata(path).map_err(local::io_code)?;
    if !metadata.file_type().is_socket()
        || metadata.uid() != owner_uid
        || metadata.nlink() != 1
        || !matches!(metadata.mode() & 0o7777, 0o600 | 0o660)
    {
        return Err(ErrorCode::UnauthorizedPeer);
    }
    Ok(())
}

#[cfg(test)]
mod path_tests;
#[cfg(test)]
mod tests;
