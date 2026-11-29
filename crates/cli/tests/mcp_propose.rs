//! W828 (D-109): `rustiron_plan_propose` leaves an unsigned draft in a real
//! coordinator's inbox, and only a host-local server offers the tool.

use rustiron_contracts::{
    Id,
    draft::{DraftRequest, decode_draft_reply, encode_draft_request},
    local,
};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    os::unix::fs::DirBuilderExt,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

fn run_mcp(args: &[&str], lines: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rustiron-mcp"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let input: Vec<u8> = lines
        .iter()
        .flat_map(|line| [line.to_string().into_bytes(), b"\n".to_vec()].concat())
        .collect();
    let writer = thread::spawn(move || stdin.write_all(&input));
    let output = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn list_drafts(socket: &Path) -> Value {
    let request_id = Id::try_from("req_list_1".to_owned()).unwrap();
    let bytes = encode_draft_request(&DraftRequest::List {
        request_id: request_id.clone(),
    })
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let uid = local::operator_uid().unwrap();
    let mut stream = local::connect(socket, uid, deadline).unwrap();
    local::write_frame(
        &mut stream,
        &bytes,
        1 << 18,
        rustiron_contracts::ErrorCode::RequestTooLarge,
        deadline,
    )
    .unwrap();
    let reply = local::read_frame(
        &mut stream,
        1 << 20,
        rustiron_contracts::ErrorCode::ResponseTooLarge,
        deadline,
    )
    .unwrap();
    decode_draft_reply(&reply, &request_id, "draft_list").unwrap()
}

fn propose(id: u64, reason: &str, now: u64) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {
        "name": "rustiron_plan_propose",
        "arguments": {"verb": "app-lifecycle", "reason": reason, "flags": {
            "plan-id": "plan_w828", "host-id": "host_lab", "host-epoch": "epoch_1",
            "profile-digest": "a".repeat(64), "requester": "operator",
            "site-id": "emdash1", "action": "restart",
            "valid-from": now, "expires-at": now + 1800,
        }},
    }})
}

#[test]
fn a_proposed_draft_reaches_the_inbox_once_and_carries_no_authority() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let dir = std::env::temp_dir().join(format!("ri-w828-{}-{now}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let socket = dir.join("control.sock");
    let listener = rustiron_control::bind(&socket).unwrap();
    let inbox = rustiron_control::drafts::DraftInbox::open(&dir.join("drafts")).unwrap();
    let coordinator = rustiron_control::Coordinator::new(None).with_drafts(inbox);
    thread::spawn(move || {
        let _ = coordinator.serve(listener);
    });

    let args = [
        "--socket",
        socket.to_str().unwrap(),
        "--agent-id",
        "claude_pilot",
    ];
    let replies = run_mcp(
        &args,
        &[
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
            propose(2, "The app answered 502 for 10 minutes.", now),
            propose(3, "The app answered 502 for 10 minutes.", now),
            propose(4, "two\nlines", now),
        ],
    );
    let names: Vec<&str> = replies[0]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    assert!(names.contains(&"rustiron_plan_propose"));
    // The read tier still offers no way to apply anything.
    assert!(!names.contains(&"rustiron_plan_apply_approved"));

    let first = &replies[1]["result"]["structuredContent"]["result"];
    assert_eq!(first["outcome"], "kept", "{:?}", replies[1]);
    assert_eq!(first["authority"], "none_unsigned_draft");
    assert_eq!(
        replies[2]["result"]["structuredContent"]["result"]["outcome"],
        "already_kept"
    );
    assert_eq!(replies[3]["result"]["isError"], true);

    let drafts = list_drafts(&socket)["drafts"].clone();
    assert_eq!(drafts.as_array().unwrap().len(), 1);
    assert_eq!(drafts[0]["agent_id"], "claude_pilot");
    assert_eq!(drafts[0]["reason"], "The app answered 502 for 10 minutes.");
    assert_eq!(drafts[0]["draft_id"], first["draft_id"]);
    assert!(
        drafts[0]["plan"]
            .as_str()
            .unwrap()
            .contains("\"verb\":\"app_lifecycle\"")
    );

    // Without a coordinator socket the tool is not offered.
    let offline = run_mcp(
        &[],
        &[json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})],
    );
    assert!(
        !offline[0]["result"]["tools"]
            .to_string()
            .contains("rustiron_plan_propose")
    );
    fs::remove_dir_all(&dir).unwrap();
}
