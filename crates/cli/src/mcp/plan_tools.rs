//! W879 (item 118): the plan tools: drafts, proposals, the blast-radius envelope, and applying an owner-approved plan.

use super::*;

/// W780 (item 50): one unsigned plan from the `plan create` builders, with its
/// review fields and blast radius. Nothing is signed, stored, or submitted.
pub(super) fn tool_plan_draft(
    id: Value,
    socket: Option<&Path>,
    verb: &str,
    flags: &serde_json::Map<String, Value>,
) -> Value {
    let bytes = match plan_draft::draft(verb, flags) {
        Ok(bytes) => bytes,
        Err(refused) => return tool_error(id, refused.code, &refused.message),
    };
    let (Ok(text), Some((plan_verb, digest, lines)), Some(envelope)) = (
        std::str::from_utf8(&bytes),
        plan_summary::describe(&bytes),
        envelope_for_plan(&bytes),
    ) else {
        return tool_error(
            id,
            "PLAN_REFUSED",
            "The draft did not match a closed contract.",
        );
    };
    let fields: Vec<Value> = lines
        .into_iter()
        .map(|(label, value)| json!({ "label": label, "value": escape_human(&value) }))
        .collect();
    let mut result = json!({
        "unsigned_plan": text,
        "verb": plan_verb,
        "plan_digest": digest,
        "fields": fields,
        "envelope": envelope,
        "authority": "none_unsigned_draft",
        "next_step": "Show this plan to the operator. It is unsigned: the operator reviews it with `rustiron plan review-file`, then signs it offline and applies it. This tool cannot sign, store, or submit it.",
    });
    if plan_verb == "config_activate" {
        result["served_sites_check"] = served_sites_check(socket, &bytes);
    }
    tool_result(id, result, false)
}

/// W828 (D-109): the draft of `rustiron_plan_draft`, left in the coordinator's
/// inbox for the owner. It carries no authority and is never forwarded.
pub(super) fn tool_plan_propose(
    id: Value,
    socket: Option<&Path>,
    policy: &WritePolicy,
    args: &PlanProposeArgs,
) -> Value {
    use rustiron_contracts::draft::{
        DraftRequest, decode_draft_reply, encode_draft_request, valid_reason,
    };
    let Some(path) = socket else {
        return tool_error(
            id,
            "COORDINATOR_NOT_CONFIGURED",
            "No local coordinator socket configured.",
        );
    };
    if !valid_reason(&args.reason) {
        return tool_error(
            id,
            "INVALID_REASON",
            "Give one line of at most 280 characters.",
        );
    }
    let plan = match plan_draft::draft(&args.verb, &args.flags) {
        Ok(bytes) => bytes,
        Err(refused) => return tool_error(id, refused.code, &refused.message),
    };
    let agent = policy.agent_id.as_deref().unwrap_or("mcp_agent");
    let seq = REQ_SEQ.fetch_add(1, Ordering::Relaxed);
    let (Ok(request_id), Ok(agent_id)) = (
        Id::try_from(format!("mcp-{}-{seq}", std::process::id())),
        Id::try_from(agent.to_owned()),
    ) else {
        return tool_error(id, "INVALID_REQUEST", "Request or agent ID out of bounds.");
    };
    let request = DraftRequest::Put {
        request_id: request_id.clone(),
        plan,
        agent_id,
        reason: args.reason.clone(),
    };
    let exchange = || -> Result<Value, String> {
        let bytes =
            encode_draft_request(&request).map_err(|e| format!("{:?}", e.api_error().code()))?;
        let deadline = Instant::now() + DEADLINE;
        let uid = local::operator_uid().map_err(|code| format!("{code:?}"))?;
        let mut stream = local::connect(path, uid, deadline).map_err(|code| format!("{code:?}"))?;
        local::write_frame(
            &mut stream,
            &bytes,
            MAX_REQUEST_BYTES,
            ErrorCode::RequestTooLarge,
            deadline,
        )
        .map_err(|code| format!("{code:?}"))?;
        let reply = local::read_frame(
            &mut stream,
            MAX_RESPONSE_BYTES,
            ErrorCode::ResponseTooLarge,
            deadline,
        )
        .map_err(|code| format!("{code:?}"))?;
        decode_draft_reply(&reply, &request_id, "draft_put")
    };
    match exchange() {
        Ok(value) => {
            let kept = matches!(value["outcome"].as_str(), Some("kept" | "already_kept"));
            tool_result(
                id,
                json!({
                    "draft_id": value["draft_id"],
                    "outcome": value["outcome"],
                    "authority": "none_unsigned_draft",
                    "next_step": if kept {
                        "Tell the owner a draft waits in the Console (Operations, Drafts from AI agents). They check it with `rustiron plan review-file` on their own computer, make the grant, sign it, and submit it. Do not describe it as approved."
                    } else {
                        "The draft was not kept. With inbox_full, ask the owner to deal with the waiting drafts first; with expired, draft again with a later window."
                    },
                }),
                !kept,
            )
        }
        Err(code) => tool_error(id, "DRAFT_NOT_KEPT", &code),
    }
}

/// W819 (v0.4 item 75): a `config_activate` generation serves only the sites it
/// names. Compare them with the sites this host's journal records as managed,
/// so a draft that would stop serving a site says which, before anyone signs.
/// Read-only; on any read failure the check says it was not done.
pub(super) fn served_sites_check(socket: Option<&Path>, plan: &[u8]) -> Value {
    let Ok(plan) = rustiron_contracts::approval::OlsPlan::decode(plan) else {
        return json!({ "status": "not_checked", "reason": "not an OLS activation plan" });
    };
    let named: std::collections::BTreeSet<&str> = plan
        .site_ids()
        .iter()
        .map(rustiron_contracts::approval::SiteId::as_str)
        .collect();
    let Some(path) = socket else {
        return json!({ "status": "not_checked", "reason": "no coordinator socket" });
    };
    match managed_site_ids(path) {
        Ok(managed) => served_sites_verdict(&named, &managed),
        Err(code) => json!({ "status": "not_checked", "reason": format!("{code:?}") }),
    }
}

/// Every managed site in the journal, page by page (at most 10 pages of 100).
pub(super) fn managed_site_ids(path: &Path) -> Result<Vec<String>, ErrorCode> {
    let limit = PageLimit::try_from(rustiron_contracts::MAX_PAGE_SIZE)
        .map_err(|_| ErrorCode::InvalidRequest)?;
    let mut cursor = None;
    let mut managed = Vec::new();
    for _ in 0..10 {
        let seq = REQ_SEQ.fetch_add(1, Ordering::Relaxed);
        let request_id = Id::try_from(format!("mcp-{}-{seq}", std::process::id()))
            .map_err(|_| ErrorCode::InvalidRequest)?;
        let request = Request {
            request_id,
            command: ReadCommand::SiteList { limit, cursor },
        };
        let Ok(ReadData::SiteList(page)) = exchange_read(path, &request)?.result else {
            return Err(ErrorCode::DependencyUnavailable);
        };
        managed.extend(
            page.items
                .iter()
                .filter(|site| {
                    matches!(
                        site.ownership,
                        rustiron_contracts::Ownership::Created
                            | rustiron_contracts::Ownership::ExplicitlyAdopted
                    )
                })
                .map(|site| site.site_id.as_str().to_owned()),
        );
        match page.next_cursor {
            None => return Ok(managed),
            next => cursor = next,
        }
    }
    Err(ErrorCode::ResponseTooLarge)
}

pub(super) fn served_sites_verdict(
    named: &std::collections::BTreeSet<&str>,
    managed: &[String],
) -> Value {
    let missing: Vec<&str> = managed
        .iter()
        .map(String::as_str)
        .filter(|site| !named.contains(site))
        .collect();
    if missing.is_empty() {
        json!({ "status": "ok", "served_sites_not_named": [] })
    } else {
        json!({
            "status": "sites_would_stop",
            "served_sites_not_named": missing,
            "warning": "This generation names only some of the managed sites. A site it does not name stops being served by OLS. Name every site, or check how this host serves its sites before anyone signs (W807).",
        })
    }
}

pub(super) fn tool_plan_envelope(id: Value, plan_json: &str) -> Value {
    let bytes = plan_json.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_REQUEST_BYTES {
        return tool_error(id, "INVALID_PLAN_INPUT", "Plan input empty or over bound.");
    }
    let Some(envelope) = envelope_for_plan(bytes) else {
        return tool_error(
            id,
            "INVALID_PLAN_INPUT",
            "Plan did not match any closed Rustiron contract.",
        );
    };
    let Ok(payload) = serde_json::to_value(&envelope) else {
        return tool_error(id, "INVALID_RESPONSE", "Envelope serialization failed.");
    };
    tool_result(id, payload, false)
}

pub(super) fn tool_plan_apply_approved(
    id: Value,
    socket: Option<&Path>,
    policy: &WritePolicy,
    args: ApprovedApplyArgs,
) -> Value {
    let target_tier = match args.target_tier.as_str() {
        "nonproduction" => WriteTier::Nonproduction,
        "production" => WriteTier::Production,
        "destructive" => {
            return tool_error(
                id,
                "DESTRUCTIVE_TIER_REFUSED",
                "Destructive verbs are unavailable over MCP without separate stronger confirmation and recovery design.",
            );
        }
        _ => {
            return tool_error(
                id,
                "INVALID_TARGET_TIER",
                "target_tier must be nonproduction or production.",
            );
        }
    };
    if target_tier > policy.tier {
        return tool_error(
            id,
            "TIER_ESCALATION_DENIED",
            "Requested target_tier exceeds this MCP server's configured --write-tier.",
        );
    }

    let Ok(operation_id) = Id::try_from(args.operation_id) else {
        return tool_error(id, "INVALID_OPERATION_ID", "Invalid operation_id.");
    };
    let Ok(idempotency_key) = Id::try_from(args.idempotency_key) else {
        return tool_error(id, "INVALID_IDEMPOTENCY_KEY", "Invalid idempotency_key.");
    };

    let plan_bytes = args.plan_json.as_bytes();
    let grant_bytes = args.grant_json.as_bytes();
    if plan_bytes.is_empty() || grant_bytes.is_empty() {
        return tool_error(
            id,
            "INVALID_PLAN_INPUT",
            "plan_json and grant_json are required.",
        );
    }

    // Verify canonical plan contract + D-098 envelope.
    let Some((verb, plan_digest, _)) = plan_summary::describe(plan_bytes) else {
        return tool_error(
            id,
            "INVALID_PLAN_INPUT",
            "plan_json did not match any closed Rustiron contract.",
        );
    };
    let Some(envelope) = envelope_for_plan(plan_bytes) else {
        return tool_error(
            id,
            "INVALID_PLAN_INPUT",
            "Could not derive D-098 blast-radius envelope for plan_json.",
        );
    };

    // P19 Stop: destructive verbs remain unavailable.
    if DESTRUCTIVE_VERBS.contains(&verb) || DESTRUCTIVE_VERBS.contains(&envelope.verb.as_str()) {
        return tool_error(
            id,
            "DESTRUCTIVE_TIER_REFUSED",
            "Destructive verb refused by P19 policy.",
        );
    }

    // P19: agent cannot expand configured D-098 budgets.
    if envelope.max_changes > policy.max_changes
        || envelope.ols_reloads > policy.max_ols_reloads
        || envelope.max_operations > 1
    {
        return tool_error(
            id,
            "BUDGET_EXPANSION_REFUSED",
            "Plan blast-radius envelope exceeds configured MCP write budget.",
        );
    }

    // Verify detached SSHSIG envelope framing.
    if !args.signature.contains("-----BEGIN SSH SIGNATURE-----")
        || !args.signature.contains("-----END SSH SIGNATURE-----")
    {
        return tool_error(
            id,
            "INVALID_SIGNATURE",
            "Detached SSHSIG signature markers are required.",
        );
    }

    // W693 (R13): the grant must pass the closed contract decoder for this
    // plan's verb before any field is read: unknown and duplicate members,
    // non-canonical bytes, `max_operations != 1`, a self-issued grant and an
    // over-long window are all refused. Signature, binding and replay checks
    // still rest on the executor.
    if !closed_grant(verb, grant_bytes) {
        return tool_error(
            id,
            "INVALID_GRANT",
            "grant_json is not a closed grant for this plan's verb.",
        );
    }
    let Ok(grant_val) = serde_json::from_slice::<Value>(grant_bytes) else {
        return tool_error(id, "INVALID_GRANT", "grant_json is not valid JSON.");
    };
    if grant_val["plan_digest"].as_str() != Some(plan_digest.as_str()) {
        return tool_error(
            id,
            "DIGEST_MISMATCH",
            "grant.plan_digest does not match canonical plan_json digest.",
        );
    }

    let issuer = grant_val["issuer"].as_str().unwrap_or("");
    let agent_id = policy.agent_id.as_deref().unwrap_or("");
    if issuer.is_empty() || issuer == agent_id {
        return tool_error(
            id,
            "SELF_APPROVAL_REFUSED",
            "Agent cannot self-approve; grant issuer must be a distinct external signer.",
        );
    }

    let now = policy.now_override.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    });
    let Some(expires_at) = grant_val["expires_at"].as_u64() else {
        return tool_error(
            id,
            "GRANT_EXPIRED_OR_INVALID_WINDOW",
            "Grant must specify numeric expires_at.",
        );
    };
    let valid_from = grant_val["valid_from"].as_u64().unwrap_or(0);
    let max_ttl = if target_tier == WriteTier::Production {
        MAX_PROD_GRANT_TTL_SECS
    } else {
        MAX_NONPROD_GRANT_TTL_SECS
    };
    if now > expires_at
        || (valid_from > 0 && now < valid_from)
        || (valid_from > 0 && expires_at.saturating_sub(valid_from) > max_ttl)
    {
        return tool_error(
            id,
            "GRANT_EXPIRED_OR_INVALID_WINDOW",
            "Grant is expired, not yet valid, or exceeds tier TTL cap.",
        );
    }

    // Forward byte-exact plan + grant to local coordinator `plan_apply`.
    let Some(path) = socket else {
        return tool_error(
            id,
            "COORDINATOR_NOT_CONFIGURED",
            "No local coordinator socket configured.",
        );
    };
    let seq = REQ_SEQ.fetch_add(1, Ordering::Relaxed);
    let Ok(request_id) = Id::try_from(format!("mcp-apply-{}-{seq}", std::process::id())) else {
        return tool_error(id, "INVALID_REQUEST", "Request ID out of bounds.");
    };
    let apply_req = ApplyRequest {
        request_id,
        operation_id: operation_id.clone(),
        idempotency_key,
        plan: plan_bytes.to_vec(),
        grant: grant_bytes.to_vec(),
        signature: args.signature,
    };
    match exchange_apply(path, &apply_req) {
        Ok(outcome) => {
            let is_error = !matches!(outcome, ApplyOutcome::ExecutorReply { .. });
            let wrapped = sanitize_json_value(json!({
                "authority": "externally_signed_grant_only",
                "tier": target_tier.as_str(),
                "self_approval_allowed": false,
                "budget_expansion_allowed": false,
                "destructive_allowed": false,
                "untrusted_data": true,
                "result": {
                    "operation_id": operation_id.as_str(),
                    "verb": verb,
                    "plan_digest": plan_digest,
                    "outcome": outcome
                }
            }));
            let text = serde_json::to_string(&wrapped).unwrap_or_else(|_| "{}".to_owned());
            jsonrpc_ok(
                id,
                json!({
                    "content": [{ "type": "text", "text": text }],
                    "structuredContent": wrapped,
                    "isError": is_error
                }),
            )
        }
        Err(code) => {
            let code_str = serde_json::to_value(code)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_else(|| "COORDINATOR_ERROR".to_owned());
            tool_error(id, &code_str, code.message())
        }
    }
}

pub(super) fn exchange_apply(
    path: &Path,
    request: &ApplyRequest,
) -> Result<ApplyOutcome, ErrorCode> {
    let deadline = Instant::now() + DEADLINE;
    let uid = local::operator_uid()?;
    let mut stream = local::connect(path, uid, deadline)?;
    let bytes = encode_apply_request(request).map_err(|error| error.api_error().code())?;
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
    let response = decode_apply_response(&reply, &request.request_id, &request.operation_id)
        .map_err(|error| error.api_error().code())?;
    Ok(response.outcome)
}
