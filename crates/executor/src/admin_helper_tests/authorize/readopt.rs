//! Re-adoption observation.

use super::*;

/// W377 (B06): the helper's `readopt_observe` decision matrix. Only a
/// `verifying` re-adoption of the named operation, from the executor
/// peer, may be observed; the site and root come from the journaled
/// row; no other step is ever authorized for a re-adoption, and the
/// observation step for no other record.
#[test]
fn readopt_observe_follows_the_journal_state_only() {
    for site_form in [true, false] {
        for state in [
            ReadoptState::Verifying,
            ReadoptState::Adopted,
            ReadoptState::Refused,
        ] {
            let row = readoption(state, site_form);
            for step in AdminStep::ALL {
                let decided = authorize(EXECUTOR, EXECUTOR, &ask(step), Record::Readoption(&row));
                if step == AdminStep::ReadoptObserve && state == ReadoptState::Verifying {
                    let action = decided.unwrap();
                    let (account, root) = if site_form {
                        ("rs_blog1", PathBuf::from("/srv/sites/rs_blog1"))
                    } else {
                        ("ols_lab_listener", PathBuf::from(crate::ols::INCLUDE_DIR))
                    };
                    assert_eq!(action.account, account);
                    assert_eq!(action.root, root);
                } else {
                    assert_eq!(
                        decided.err(),
                        Some(ExecutorError::BindingDenied),
                        "{site_form} {state:?} {step:?}"
                    );
                }
            }
        }
    }
    let verifying = readoption(ReadoptState::Verifying, true);
    assert_eq!(
        authorize(
            1000,
            EXECUTOR,
            &ask(AdminStep::ReadoptObserve),
            Record::Readoption(&verifying)
        )
        .err(),
        Some(ExecutorError::PeerDenied)
    );
    let other = AdminRequest {
        operation_id: id("op_b"),
        step: AdminStep::ReadoptObserve,
    };
    assert_eq!(
        authorize(EXECUTOR, EXECUTOR, &other, Record::Readoption(&verifying)).err(),
        Some(ExecutorError::BindingDenied)
    );
    let observe = ask(AdminStep::ReadoptObserve);
    let provision = provision(ProvisionStep::Account, StepState::Intent);
    let (probe, capture) = (probe(ProbeState::Running), capture(CaptureState::Running));
    let attempted = ols(RecordedState::Intent, false);
    for record in [
        Record::Provision(&provision),
        Record::Probe(&probe),
        Record::Capture(&capture),
        Record::Ols(&attempted),
    ] {
        assert_eq!(
            authorize(EXECUTOR, EXECUTOR, &observe, record).err(),
            Some(ExecutorError::BindingDenied),
            "{record:?}"
        );
    }
}

/// W377: an adopted provision row shares its re-adoption's ID and is
/// not a second record; any other record beside a re-adoption is.
#[test]
fn a_readoption_is_one_record_beside_only_its_own_adopted_provision() {
    let row = readoption(ReadoptState::Adopted, true);
    let mut adopted = provision(ProvisionStep::Account, StepState::Done);
    adopted.state = ProvisionState::Adopted;
    let records = OperationRecords {
        provision: Some(adopted.clone()),
        readoption: Some(row.clone()),
        ..Default::default()
    };
    assert!(matches!(single_record(&records), Ok(Record::Readoption(_))));
    // A running provision under the same ID is not the adopted row.
    let running = provision(ProvisionStep::Account, StepState::Intent);
    let mixed = OperationRecords {
        provision: Some(running),
        readoption: Some(row.clone()),
        ..Default::default()
    };
    assert_eq!(
        single_record(&mixed).err(),
        Some(ExecutorError::BindingDenied)
    );
    // An adopted provision of another operation is not this one's.
    adopted.intent.operation_id = id("op_b");
    let foreign = OperationRecords {
        provision: Some(adopted),
        readoption: Some(row.clone()),
        ..Default::default()
    };
    assert_eq!(
        single_record(&foreign).err(),
        Some(ExecutorError::BindingDenied)
    );
    let with_capture = OperationRecords {
        capture: Some(capture(CaptureState::Running)),
        readoption: Some(row),
        ..Default::default()
    };
    assert_eq!(
        single_record(&with_capture).err(),
        Some(ExecutorError::BindingDenied)
    );
}

#[test]
fn planned_number_comes_from_the_last_step_only() {
    let mut record = provision(ProvisionStep::Labels, StepState::Intent);
    record.steps[0].resource = "uid=3001".to_owned();
    record.steps.last_mut().unwrap().resource = "level=s0:c205".to_owned();
    assert_eq!(planned(Record::Provision(&record), "level=s0:c"), Ok(205));
    assert_eq!(
        planned(Record::Provision(&record), "uid="),
        Err(ExecutorError::BindingDenied)
    );
}
