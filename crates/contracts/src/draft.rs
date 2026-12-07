//! W828 (D-109): the coordinator's bounded inbox of unsigned agent drafts.
//! A draft is shown data for a human. It grants no authority and the
//! coordinator never forwards it to the executor.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json, value::RawValue};

use crate::{
    Id, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, ProtocolError, approval::PreparedPlan,
    codec::validate_json,
};

/// Drafts kept at once; a new draft is refused when the inbox is full.
pub const MAX_DRAFTS: usize = 16;
/// Largest plan a draft may hold, so a full list fits one reply.
pub const MAX_DRAFT_PLAN_BYTES: usize = 32 * 1024;
/// Longest agent reason, in characters.
pub const MAX_REASON_CHARS: usize = 280;

/// One coordinator draft request.
#[derive(Debug, Eq, PartialEq)]
pub enum DraftRequest {
    /// Keep one unsigned draft.
    Put {
        /// Operator request correlation ID.
        request_id: Id,
        /// The canonical plan bytes, checked by `PreparedPlan::decode`.
        plan: Vec<u8>,
        /// The proposing agent, shown to the owner.
        agent_id: Id,
        /// The agent's one-line reason, shown as its words.
        reason: String,
    },
    /// List the drafts that have not expired.
    List {
        /// Operator request correlation ID.
        request_id: Id,
    },
}

/// What happened to a proposed draft.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PutOutcome {
    /// Kept as a new draft.
    Kept,
    /// The same plan was already kept; nothing changed.
    AlreadyKept,
    /// The inbox holds `MAX_DRAFTS` drafts; nothing was kept.
    InboxFull,
    /// The plan's window has ended; nothing was kept.
    Expired,
}

/// One kept draft, as stored and as listed.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Draft {
    /// The plan digest (64 lowercase hex), also the draft's name.
    pub draft_id: String,
    /// The proposing agent.
    pub agent_id: Id,
    /// The agent's reason; shown, never followed.
    pub reason: String,
    /// When the coordinator kept it (Unix seconds).
    pub stored_at: u64,
    /// The plan's `expires_at`; the draft leaves the inbox then.
    pub expires_at: u64,
    /// The exact canonical plan bytes.
    pub plan: String,
}

#[derive(Deserialize)]
struct MethodPeek<'a> {
    #[serde(default, borrow)]
    method: Option<std::borrow::Cow<'a, str>>,
}

/// Peeks the top-level `"method"` string of a JSON request frame without
/// materializing a `serde_json::Value` tree.
pub fn peek_method(bytes: &[u8]) -> Option<std::borrow::Cow<'_, str>> {
    serde_json::from_slice::<MethodPeek<'_>>(bytes)
        .ok()
        .and_then(|peek| peek.method)
}

/// The method of a draft request, or `None` for any other frame.
pub fn draft_method(bytes: &[u8]) -> Option<&'static str> {
    match peek_method(bytes)?.as_ref() {
        "draft_put" => Some("draft_put"),
        "draft_list" => Some("draft_list"),
        _ => None,
    }
}

/// A reason is one line of at most `MAX_REASON_CHARS` printable characters.
pub fn valid_reason(reason: &str) -> bool {
    !reason.trim().is_empty()
        && reason.chars().count() <= MAX_REASON_CHARS
        && !reason.chars().any(char::is_control)
}

/// The plan's digest and `expires_at` when it is a closed, bounded plan.
pub fn check_draft_plan(plan: &[u8]) -> Result<(String, u64), ProtocolError> {
    if plan.len() > MAX_DRAFT_PLAN_BYTES {
        return Err(ProtocolError::RequestTooLarge);
    }
    let prepared = PreparedPlan::decode(plan).map_err(|_| ProtocolError::InvalidMessage)?;
    if prepared.as_bytes() != plan {
        return Err(ProtocolError::InvalidMessage);
    }
    let expires_at = crate::approval::plan_window_bounds(plan)
        .map(|(_, until)| until)
        .ok_or(ProtocolError::InvalidMessage)?;
    Ok((prepared.digest().as_str().to_owned(), expires_at))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRequest<'a> {
    schema_version: u16,
    request_id: Id,
    method: String,
    #[serde(borrow)]
    params: &'a RawValue,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PutParams<'a> {
    #[serde(borrow)]
    plan: &'a RawValue,
    agent_id: Id,
    reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListParams {}

/// Decodes a closed draft request; the plan must be a closed, canonical plan.
pub fn decode_draft_request(bytes: &[u8]) -> Result<DraftRequest, ProtocolError> {
    validate_json(bytes, MAX_REQUEST_BYTES, ProtocolError::RequestTooLarge)?;
    let wire: WireRequest<'_> =
        serde_json::from_slice(bytes).map_err(|_| ProtocolError::InvalidMessage)?;
    if wire.schema_version != 1 {
        return Err(ProtocolError::UnsupportedVersion);
    }
    match wire.method.as_str() {
        "draft_list" => {
            serde_json::from_str::<ListParams>(wire.params.get())
                .map_err(|_| ProtocolError::InvalidMessage)?;
            Ok(DraftRequest::List {
                request_id: wire.request_id,
            })
        }
        "draft_put" => {
            let params: PutParams<'_> = serde_json::from_str(wire.params.get())
                .map_err(|_| ProtocolError::InvalidMessage)?;
            let plan = params.plan.get().as_bytes().to_vec();
            check_draft_plan(&plan)?;
            if !valid_reason(&params.reason) {
                return Err(ProtocolError::InvalidMessage);
            }
            Ok(DraftRequest::Put {
                request_id: wire.request_id,
                plan,
                agent_id: params.agent_id,
                reason: params.reason,
            })
        }
        _ => Err(ProtocolError::InvalidMessage),
    }
}

/// Encodes a draft request; it is checked by decoding it again.
pub fn encode_draft_request(request: &DraftRequest) -> Result<Vec<u8>, ProtocolError> {
    let value = match request {
        DraftRequest::List { request_id } => {
            json!({"schema_version": 1, "request_id": request_id, "method": "draft_list", "params": {}})
        }
        DraftRequest::Put {
            request_id,
            plan,
            agent_id,
            reason,
        } => {
            let plan: Value =
                serde_json::from_slice(plan).map_err(|_| ProtocolError::InvalidMessage)?;
            json!({"schema_version": 1, "request_id": request_id, "method": "draft_put",
                "params": {"plan": plan, "agent_id": agent_id, "reason": reason}})
        }
    };
    let bytes = serde_json::to_vec(&value).map_err(|_| ProtocolError::InvalidMessage)?;
    // `json!` sorts keys like the canonical form, so the plan bytes survive.
    if decode_draft_request(&bytes)? != *request {
        return Err(ProtocolError::InvalidMessage);
    }
    Ok(bytes)
}

/// Encodes a successful draft reply of `kind` (`draft_put` or `draft_list`).
pub fn encode_draft_reply(
    request_id: &Id,
    kind: &str,
    value: Value,
) -> Result<Vec<u8>, ProtocolError> {
    let bytes = serde_json::to_vec(&json!({"schema_version": 1, "request_id": request_id,
        "status": "ok", "data": {"kind": kind, "value": value}, "error": null}))
    .map_err(|_| ProtocolError::InvalidMessage)?;
    if bytes.len() > MAX_RESPONSE_BYTES {
        return Err(ProtocolError::ResponseTooLarge);
    }
    Ok(bytes)
}

/// The correlated reply value, or the error code the coordinator sent.
pub fn decode_draft_reply(bytes: &[u8], request_id: &Id, kind: &str) -> Result<Value, String> {
    let invalid = || "INVALID_MESSAGE".to_owned();
    validate_json(bytes, MAX_RESPONSE_BYTES, ProtocolError::ResponseTooLarge)
        .map_err(|_| invalid())?;
    let value: Value = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    if value["schema_version"] != 1 || value["request_id"] != json!(request_id) {
        return Err(invalid());
    }
    match value["status"].as_str() {
        Some("ok") if value["data"]["kind"] == kind => Ok(value["data"]["value"].clone()),
        Some("error") => Err(value["error"]["code"]
            .as_str()
            .map_or_else(invalid, str::to_owned)),
        _ => Err(invalid()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(expires_at: u64) -> Vec<u8> {
        let draft = json!({
            "expected_effects": {"changes_files": false, "network_access": false, "sets_quota": true, "traffic_activation": false},
            "expires_at": expires_at, "host_epoch": "epoch_1", "host_id": "host_lab",
            "limitations": ["test"], "plan_id": "plan_d1", "profile_digest": "a".repeat(64),
            "quota_limits": {"block_hard_kib": 1_048_576, "inode_hard": 100_000},
            "requester": "operator", "risk_class": "lab_only", "schema_version": 1,
            "site_id": "blog7", "valid_from": 1000, "verb": "site_quota",
        });
        PreparedPlan::decode(draft.to_string().as_bytes())
            .unwrap()
            .as_bytes()
            .to_vec()
    }

    fn id(text: &str) -> Id {
        Id::try_from(text.to_owned()).unwrap()
    }

    #[test]
    fn requests_round_trip_and_keep_the_exact_plan_bytes() {
        let put = DraftRequest::Put {
            request_id: id("req_1"),
            plan: plan(2000),
            agent_id: id("claude_pilot"),
            reason: "The backup is 5 days old.".into(),
        };
        let bytes = encode_draft_request(&put).unwrap();
        assert_eq!(draft_method(&bytes), Some("draft_put"));
        assert_eq!(decode_draft_request(&bytes).unwrap(), put);
        let list = DraftRequest::List {
            request_id: id("req_2"),
        };
        assert_eq!(
            decode_draft_request(&encode_draft_request(&list).unwrap()).unwrap(),
            list
        );
        let (digest, expires_at) = check_draft_plan(&plan(2000)).unwrap();
        assert_eq!((digest.len(), expires_at), (64, 2000));
    }

    #[test]
    fn a_draft_needs_a_closed_plan_and_a_one_line_reason() {
        let put = |plan: Vec<u8>, reason: &str| {
            let plan: Value = serde_json::from_slice(&plan).unwrap_or(json!({"x": 1}));
            serde_json::to_vec(
                &json!({"schema_version": 1, "request_id": "r", "method": "draft_put",
                "params": {"plan": plan, "agent_id": "a", "reason": reason}}),
            )
            .unwrap()
        };
        assert!(decode_draft_request(&put(plan(2000), "ok")).is_ok());
        assert!(decode_draft_request(&put(b"{}".to_vec(), "ok")).is_err());
        assert!(decode_draft_request(&put(plan(2000), "two\nlines")).is_err());
        assert!(decode_draft_request(&put(plan(2000), &"x".repeat(281))).is_err());
        assert!(decode_draft_request(&put(plan(2000), " ")).is_err());
        assert!(valid_reason(&"é".repeat(280)));
        let other = br#"{"schema_version":1,"request_id":"r","method":"plan_apply","params":{}}"#;
        assert_eq!(draft_method(other), None);
    }

    #[test]
    fn replies_are_correlated_and_errors_return_their_code() {
        let reply = encode_draft_reply(&id("r1"), "draft_put", json!({"outcome": "kept"})).unwrap();
        assert_eq!(
            decode_draft_reply(&reply, &id("r1"), "draft_put").unwrap()["outcome"],
            "kept"
        );
        assert!(decode_draft_reply(&reply, &id("r2"), "draft_put").is_err());
        assert!(decode_draft_reply(&reply, &id("r1"), "draft_list").is_err());
        let error = br#"{"schema_version":1,"request_id":"r1","status":"error","data":null,"error":{"code":"INVALID_REQUEST"}}"#;
        assert_eq!(
            decode_draft_reply(error, &id("r1"), "draft_put"),
            Err("INVALID_REQUEST".into())
        );
    }
}
