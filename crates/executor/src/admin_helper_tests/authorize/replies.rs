//! Helper replies and relayed capture and probe outcomes.

use super::*;

#[test]
fn replies_carry_a_payload_or_a_known_code() {
    assert_eq!(parse_reply("ok\n"), Ok(Reply::Done(None)));
    assert_eq!(
        parse_reply("ok {\"a\":1}\n"),
        Ok(Reply::Done(Some("{\"a\":1}".to_owned())))
    );
    assert_eq!(
        parse_reply("REPLAY_DENIED\n"),
        Ok(Reply::Refused(ExecutorError::ReplayDenied))
    );
    for bad in ["ok", "ok\nok\n", "WHATEVER\n", ""] {
        assert_eq!(parse_reply(bad), Err(ExecutorError::Unavailable), "{bad:?}");
    }
    let long = format!("ok {}\n", "x".repeat(MAX_ADMIN_REPLY_BYTES));
    assert_eq!(parse_reply(&long), Err(ExecutorError::Unavailable));
    for error in ExecutorError::ALL {
        assert_eq!(
            parse_reply(&format!("{}\n", error.code())),
            Ok(Reply::Refused(error))
        );
    }
}

/// W272: what the helper writes is exactly what the executor reads, for
/// every reply shape it sends, and the ceiling sits at the full line.
#[test]
fn reply_lines_round_trip_through_the_shared_wire() {
    let mut lines = vec![
        ReplyLine::Done(None),
        ReplyLine::Done(Some("")),
        ReplyLine::Done(Some("{\"a\":1}")),
    ];
    let codes: Vec<&str> = ExecutorError::ALL.iter().map(|e| e.code()).collect();
    lines.extend(codes.iter().map(|code| ReplyLine::Code(code)));
    for line in lines {
        assert_eq!(decode_reply(&line.encode()), Some(line), "{line:?}");
    }
    let at_ceiling = "x".repeat(MAX_ADMIN_REPLY_BYTES - 4);
    let encoded = ReplyLine::Done(Some(&at_ceiling)).encode();
    assert_eq!(encoded.len(), MAX_ADMIN_REPLY_BYTES);
    assert!(decode_reply(&encoded).is_some());
    // A newline inside a payload is never readable as a different reply.
    assert_eq!(
        decode_reply(&ReplyLine::Done(Some("a\nREPLAY_DENIED")).encode()),
        None
    );
}

/// W391: relayed retention evidence round-trips; evidence that does not
/// name the snapshot is dropped and the capture stays succeeded.
#[test]
fn relayed_retention_evidence_round_trips_and_a_bad_one_is_dropped() {
    use crate::capture::CaptureOutcome as O;
    let mut snapshot = relay_snapshot("srv/sites/rs_blog/html/index.php");
    snapshot.retention = Some(rustiron_journal::RetentionEvidence {
        before_days: 30,
        after_days: 30,
        objects: vec![rustiron_journal::ObjectRetention {
            kind: rustiron_journal::RetainedObjectKind::Snapshot,
            object_id: "ab".repeat(32),
            version_id: "76b01aea-db7c-4b38-b41d-3c031085d108".to_owned(),
            retain_until: 1_797_183_776,
        }],
    });
    let outcome = O::Succeeded(snapshot);
    assert_eq!(
        decode_capture(&encode_capture(&outcome), ROOT_FOR_RELAY),
        outcome
    );
    let changed = encode_capture(&outcome).replace(&"ab".repeat(32), &"cd".repeat(32));
    let O::Succeeded(other) = decode_capture(
        &changed.replacen(&"cd".repeat(32), &"ab".repeat(32), 1),
        ROOT_FOR_RELAY,
    ) else {
        panic!("capture must stay succeeded");
    };
    assert_eq!(other.retention, None);
}

#[test]
fn a_relayed_manifest_round_trips_and_a_bad_one_is_dropped_not_fatal() {
    use crate::capture::CaptureOutcome as O;
    let snapshot = relay_snapshot("srv/sites/rs_blog/html/index.php");
    assert!(snapshot.manifest.is_some());
    let outcome = O::Succeeded(snapshot.clone());
    assert_eq!(
        decode_capture(&encode_capture(&outcome), ROOT_FOR_RELAY),
        outcome
    );
    // Another site's root, or a tampered digest, drops only the manifest.
    let O::Succeeded(other) = decode_capture(&encode_capture(&outcome), "/srv/sites/rs_other")
    else {
        panic!("capture must stay succeeded");
    };
    assert_eq!(other.manifest, None);
    let digest = &snapshot.manifest.as_ref().unwrap().sha256;
    let tampered = encode_capture(&outcome).replace(digest.as_str(), &"0".repeat(64));
    let O::Succeeded(tampered) = decode_capture(&tampered, ROOT_FOR_RELAY) else {
        panic!("capture must stay succeeded");
    };
    assert_eq!(
        (tampered.id, tampered.manifest),
        (snapshot.id.clone(), None)
    );
    // A manifest that would overflow the reply is left out of it.
    let mut huge = snapshot.clone();
    let built = huge.manifest.as_mut().unwrap();
    built.bytes = vec![b'a'; MAX_ADMIN_REPLY_BYTES];
    let line = encode_capture(&O::Succeeded(huge));
    assert!(
        line.len() < 1024 && !line.contains("manifest"),
        "{}",
        line.len()
    );
}

#[test]
fn capture_outcomes_round_trip_and_unknown_is_uncertain() {
    use crate::capture::{CaptureOutcome as O, CapturedSnapshot};
    let snap = "ab".repeat(32);
    for outcome in [
        O::Succeeded(CapturedSnapshot {
            id: snap.clone(),
            files: Some(3),
            bytes: None,
            manifest: None,
            consistency: rustiron_journal::CaptureConsistency::Matched,
            retention: None,
        }),
        O::NotStarted(ExecutorError::Unavailable),
        O::Uncertain {
            error: ExecutorError::StepFailed,
            snapshot: Some(snap),
        },
        O::Uncertain {
            error: ExecutorError::Unavailable,
            snapshot: None,
        },
    ] {
        assert_eq!(
            decode_capture(&encode_capture(&outcome), ROOT_FOR_RELAY),
            outcome
        );
    }
    let uncertain = O::Uncertain {
        error: ExecutorError::Unavailable,
        snapshot: None,
    };
    for bad in [
        "",
        "{}",
        "{\"outcome\":\"succeeded\",\"id\":\"short\"}",
        "{\"outcome\":\"failed\"}",
    ] {
        assert_eq!(decode_capture(bad, ROOT_FOR_RELAY), uncertain, "{bad}");
    }
}

#[test]
fn each_consistency_label_round_trips_and_a_missing_one_is_never_matched() {
    use crate::capture::{CaptureOutcome as O, CapturedSnapshot};
    use rustiron_journal::{CaptureConsistency as C, UnmatchedReason as R};
    for consistency in [
        C::Matched,
        C::Unmatched(R::DatabaseChanged),
        C::Unmatched(R::MarkerUnavailable),
    ] {
        let outcome = O::Succeeded(CapturedSnapshot {
            id: "ab".repeat(32),
            files: None,
            bytes: None,
            manifest: None,
            consistency,
            retention: None,
        });
        assert_eq!(
            decode_capture(&encode_capture(&outcome), ROOT_FOR_RELAY),
            outcome
        );
    }
    let id = "ab".repeat(32);
    for line in [
        format!("{{\"outcome\":\"succeeded\",\"id\":\"{id}\"}}"),
        format!(
            "{{\"outcome\":\"succeeded\",\"id\":\"{id}\",\"consistency\":{{\"label\":\"matched\",\"reason\":\"x\"}}}}"
        ),
        format!(
            "{{\"outcome\":\"succeeded\",\"id\":\"{id}\",\"consistency\":{{\"label\":\"unmatched\",\"reason\":\"freeze_missed\"}}}}"
        ),
        format!("{{\"outcome\":\"succeeded\",\"id\":\"{id}\",\"consistency\":\"matched\"}}"),
    ] {
        let O::Succeeded(snapshot) = decode_capture(&line, ROOT_FOR_RELAY) else {
            panic!("a label problem must not change the outcome: {line}");
        };
        assert_eq!(
            snapshot.consistency,
            C::Unmatched(R::MarkerUnavailable),
            "{line}"
        );
    }
}

#[test]
fn freeze_not_held_relays_only_for_a_frozen_capture_and_a_lost_label_is_never_held() {
    use crate::capture::{CaptureOutcome as O, CapturedSnapshot};
    use rustiron_journal::{CaptureConsistency as C, UnmatchedReason as R};
    let outcome = O::Succeeded(CapturedSnapshot {
        id: "ab".repeat(32),
        files: None,
        bytes: None,
        manifest: None,
        consistency: C::Unmatched(R::FreezeNotHeld),
        retention: None,
    });
    let line = encode_capture(&outcome);
    assert_eq!(decode_capture_for(&line, ROOT_FOR_RELAY, true), outcome);
    let O::Succeeded(plain) = decode_capture(&line, ROOT_FOR_RELAY) else {
        panic!("outcome changed");
    };
    assert_eq!(plain.consistency, C::Unmatched(R::MarkerUnavailable));
    let id = "ab".repeat(32);
    for lost in [
        format!("{{\"outcome\":\"succeeded\",\"id\":\"{id}\"}}"),
        format!("{{\"outcome\":\"succeeded\",\"id\":\"{id}\",\"consistency\":\"matched\"}}"),
    ] {
        let O::Succeeded(snapshot) = decode_capture_for(&lost, ROOT_FOR_RELAY, true) else {
            panic!("outcome changed: {lost}");
        };
        assert_eq!(
            snapshot.consistency,
            C::Unmatched(R::FreezeNotHeld),
            "{lost}"
        );
    }
}

#[test]
fn refused_probe_is_failed_and_unknown_stays_running() {
    let (receipt, state) =
        probe_outcome(Reply::Refused(ExecutorError::Unavailable), "rp_00aa11").unwrap();
    assert_eq!(state, ProbeState::Failed);
    assert_eq!(receipt["refused"], "EXECUTOR_DEPENDENCY_UNAVAILABLE");
    assert_eq!(
        probe_outcome(Reply::Done(Some("junk".to_owned())), "rp_00aa11"),
        Err(ExecutorError::Unavailable)
    );
    assert_eq!(
        probe_outcome(Reply::Done(None), "rp_00aa11"),
        Err(ExecutorError::Unavailable)
    );
}

#[test]
fn probe_replies_need_a_final_state_and_a_receipt() {
    let receipt = serde_json::json!({"hostname": "blog1.example"});
    for state in [
        ProbeState::Passed,
        ProbeState::Failed,
        ProbeState::CleanupIncomplete,
    ] {
        assert_eq!(
            decode_probe(&encode_probe(&receipt, state)),
            Some((receipt.clone(), state))
        );
    }
    assert_eq!(
        decode_probe(&encode_probe(&receipt, ProbeState::Running)),
        None
    );
    assert_eq!(decode_probe("{\"state\":\"passed\",\"receipt\":1}"), None);
    assert_eq!(decode_probe("nope"), None);
}

#[test]
fn exactly_one_record_is_required() {
    let none = OperationRecords::default();
    assert_eq!(
        single_record(&none).err(),
        Some(ExecutorError::BindingDenied)
    );
    let both = OperationRecords {
        provision: Some(provision(ProvisionStep::Account, StepState::Intent)),
        probe: Some(probe(ProbeState::Running)),
        capture: None,
        probe_source: None,
        ..Default::default()
    };
    assert_eq!(
        single_record(&both).err(),
        Some(ExecutorError::BindingDenied)
    );
    let one = OperationRecords {
        provision: both.provision.clone(),
        probe: None,
        capture: None,
        probe_source: None,
        ..Default::default()
    };
    assert!(matches!(single_record(&one), Ok(Record::Provision(_))));
    // W200: an OLS operation is one record; with any other it is refused.
    let ols = OperationRecords {
        operation: Some(ols(RecordedState::Intent, false)),
        ..Default::default()
    };
    assert!(matches!(single_record(&ols), Ok(Record::Ols(_))));
    // W387: an OLS operation with its own ejection row is an ejection.
    let ejection = OperationRecords {
        ejection: Some(rustiron_contracts::approval::SiteId::try_from("blog9".to_owned()).unwrap()),
        ..ols.clone()
    };
    assert!(matches!(
        single_record(&ejection),
        Ok(Record::Ejection(_, site)) if site.as_str() == "blog9"
    ));
    let stray = OperationRecords {
        ejection: ejection.ejection.clone(),
        ..Default::default()
    };
    assert_eq!(
        single_record(&stray).err(),
        Some(ExecutorError::BindingDenied),
        "an ejection site without its operation"
    );
    let static_eject = OperationRecords {
        static_ejection: Some(Hostname::try_from("static.example.test".to_owned()).unwrap()),
        ..ejection
    };
    assert!(matches!(
        single_record(&static_eject),
        Ok(Record::Ejection(_, site)) if site.as_str() == "blog9"
    ));
    let stray_static = OperationRecords {
        static_ejection: static_eject.static_ejection.clone(),
        ..ols.clone()
    };
    assert_eq!(
        single_record(&stray_static).err(),
        Some(ExecutorError::BindingDenied),
        "a static ejection hostname without its ejection site"
    );
    let orphan_static = OperationRecords {
        static_ejection: static_eject.static_ejection,
        ..Default::default()
    };
    assert_eq!(
        single_record(&orphan_static).err(),
        Some(ExecutorError::BindingDenied),
        "a static ejection hostname without its operation"
    );
    let mixed = OperationRecords {
        provision: both.provision,
        operation: ols.operation,
        ..Default::default()
    };
    assert_eq!(
        single_record(&mixed).err(),
        Some(ExecutorError::BindingDenied)
    );
}
