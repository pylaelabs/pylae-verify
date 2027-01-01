//! What the action leaf of format 5 seals: whoever changes the action's id, its
//! session, the MCP version of that session, the approval that let the call
//! through or the trace of the decision, and makes the manifest again, does not
//! get the bundle to pass. The calls are over HTTP, whose rows also carry the
//! session the client named, and over stdio, whose rows do not.

use serde_json::{json, Value};

use crate::build::{
    call, deployment, Chain, ALLOWED, APPROVED, BLOCKED_OVER_STDIO, ERASED, OTHER_APPROVAL,
    OTHER_SESSION, SESSION, TRUNCATED, WITHOUT_PARAMS,
};
use crate::{intact, verify};

const ACTIONS: [(&str, i64); 6] = [
    ("allowed over HTTP", ALLOWED),
    ("blocked over stdio", BLOCKED_OVER_STDIO),
    ("approved", APPROVED),
    ("truncated", TRUNCATED),
    ("without parameters", WITHOUT_PARAMS),
    ("erased", ERASED),
];

/// Changes `column` of every action to each of `values`, where that is a
/// change, and holds the verifier to finding the leaf.
#[track_caller]
fn every_change_is_found(column: &str, values: &[Value]) {
    let whole = deployment(5);
    intact(&whole);
    let mut changes = 0;
    for (action, slot) in ACTIONS {
        for value in values {
            if whole.clone().row(slot)[column] == *value {
                continue;
            }
            changes += 1;
            verify(&whole.changing(slot, column, value.clone())).finds_the_leaf(
                slot,
                &format!("{column} of the action {action} set to {value}"),
            );
        }
    }
    assert!(changes >= ACTIONS.len(), "{column}: {changes} changes");
}

/// **Promise:** the id of an action is sealed.
///
/// **Kill mutation:** leave `id` out of the leaf.
#[test]
fn the_id_of_an_action_cannot_be_changed() {
    every_change_is_found("id", &[Chain::id(99).into()]);
}

/// **Promise:** nor can it be changed in the row and in the snapshot at once,
/// which format 4 does not see, nor exchanged between two actions.
#[test]
fn the_id_of_an_action_cannot_be_changed_in_every_row_that_names_it() {
    let changed = |built| {
        let mut c = Chain::new(built);
        let mut blocked = call().blocked();
        blocked.snapshot = true;
        let slot = c.action(&blocked);
        c.action(&call().blocked());
        c.seal();
        let mut other = c.changing(slot, "id", Chain::id(99).into());
        other.snapshots[0]["action_id"] = Chain::id(99).into();
        let mut exchanged = c.clone();
        exchanged.row(1)["id"] = "aside".into();
        exchanged.row(2)["id"] = Chain::id(1).into();
        exchanged.actions[0]["id"] = Chain::id(2).into();
        exchanged.snapshots[0]["action_id"] = Chain::id(2).into();
        (c, other, exchanged)
    };

    let (whole, other, exchanged) = changed(4);
    for (case, c) in [
        ("whole", whole),
        ("other id", other),
        ("exchanged", exchanged),
    ] {
        verify(&c).concludes(0, "OK", &format!("format 4 does not seal the id: {case}"));
    }

    let (whole, other, exchanged) = changed(5);
    intact(&whole);
    verify(&other).finds_the_leaf(1, "another id in the row and in the snapshot");
    verify(&exchanged)
        .finds_the_leaf(1, "the ids of two actions exchanged")
        .finds_the_leaf(2, "the ids of two actions exchanged");
}

/// **Promise:** the session Pylae minted for an action is sealed.
///
/// **Kill mutation:** leave `internal_session_id` out of the leaf.
#[test]
fn the_session_of_an_action_cannot_be_changed() {
    every_change_is_found("internal_session_id", &[OTHER_SESSION.into(), Value::Null]);
}

/// **Promise:** a row that carries the session the client named carries the
/// one the leaf seals, over HTTP, over stdio and after an erasure.
///
/// **Kill mutation:** drop the comparison of the two.
#[test]
fn the_session_a_row_names_beside_the_sealed_one_is_the_same_session() {
    let whole = deployment(5);
    intact(&whole);
    for (action, slot) in ACTIONS {
        for named in [OTHER_SESSION, "not a session"] {
            verify(&whole.changing(slot, "session_id", named.into())).concludes(
                1,
                "FAILED",
                &format!("the action {action} naming the session {named:?}"),
            );
        }
    }
}

/// **Promise:** both changed together to another session are found too, and so
/// is a named session where the leaf seals that there is none.
#[test]
fn a_session_named_where_none_is_sealed_is_found() {
    let whole = deployment(5);
    intact(&whole);
    let both = whole
        .changing(ALLOWED, "session_id", OTHER_SESSION.into())
        .changing(ALLOWED, "internal_session_id", OTHER_SESSION.into());
    verify(&both).finds_the_leaf(ALLOWED, "both sessions changed to the same one");

    let mut none = call();
    none.internal_session = None;
    none.session = None;
    let mut c = Chain::new(5);
    let slot = c.action(&none);
    intact(&c);
    verify(&c.changing(slot, "session_id", SESSION.into())).concludes(
        1,
        "FAILED",
        "a session named beside none",
    );
}

/// **Outside the promise, and held as such:** the same session written another
/// way is the same session, and emptying what the client named is not seen. The
/// sealed session is still there.
#[test]
fn the_named_session_may_be_spelled_another_way_or_emptied_unseen() {
    let whole = deployment(5);
    let shouted = SESSION.to_uppercase();
    assert_ne!(shouted, SESSION);
    for (case, value) in [("in upper case", json!(shouted)), ("emptied", Value::Null)] {
        verify(&whole.changing(ALLOWED, "session_id", value)).concludes(0, "OK", case);
    }
    verify(&whole.changing(BLOCKED_OVER_STDIO, "session_id", SESSION.into())).concludes(
        0,
        "OK",
        "the sealed session, named over stdio",
    );
}

/// **Promise:** the MCP version negotiated for the session is sealed.
///
/// **Kill mutation:** leave `mcp_protocol_version` out of the leaf.
#[test]
fn the_mcp_version_of_an_action_cannot_be_changed() {
    every_change_is_found("mcp_protocol_version", &["2024-11-05".into(), Value::Null]);
}

/// **Promise:** the approval that let a call through is sealed: it cannot be
/// exchanged for another, taken away, or put on a call that had none.
///
/// **Kill mutation:** leave `approved_escalation_id` out of the leaf.
#[test]
fn the_approval_of_an_action_cannot_be_changed() {
    every_change_is_found(
        "approved_escalation_id",
        &[OTHER_APPROVAL.into(), Value::Null],
    );
}

/// **Promise:** the trace of the decision is sealed while the action is not
/// erased: a value of it changed, a member taken away, all of it taken away, or
/// one put where there was none.
///
/// **Kill mutations:** take `evaluation_trace_hash` from the row of an action
/// that was not erased; leave it out of the leaf.
#[test]
fn the_trace_of_a_decision_cannot_be_changed_while_the_action_is_not_erased() {
    let whole = deployment(5);
    intact(&whole);
    for (action, slot) in ACTIONS {
        if slot == ERASED {
            continue;
        }
        for trace in [
            json!({ "final_decision": "allow", "policy_name": "another" }),
            json!({ "final_decision": "allow" }),
            json!({}),
            Value::Null,
        ] {
            if whole.clone().row(slot)["evaluation_trace"] == trace {
                continue;
            }
            let case = format!("the trace of the action {action} set to {trace}");
            verify(&whole.changing(slot, "evaluation_trace", trace)).finds_the_leaf(slot, &case);
        }
    }
}

/// **Promise:** what an erasure leaves of the parameters sent and of the trace
/// is sealed as well.
///
/// Where the row of an erased action does not carry the commitment to its
/// parameters, its tombstone's serves (spec §9): that one alone may go missing.
///
/// **Kill mutation:** leave either commitment out of the leaf.
#[test]
fn the_commitments_an_action_keeps_cannot_be_changed() {
    let whole = deployment(5);
    intact(&whole);
    for (column, slot) in [
        ("forwarded_params_hash", ALLOWED),
        ("forwarded_params_hash", BLOCKED_OVER_STDIO),
        ("forwarded_params_hash", WITHOUT_PARAMS),
        ("forwarded_params_hash", ERASED),
        ("evaluation_trace_hash", ERASED),
        ("request_params_raw_hash", ERASED),
        ("request_params_raw_hash", TRUNCATED),
    ] {
        for value in [json!("ab".repeat(32)), Value::Null] {
            if whole.clone().row(slot)[column] == value {
                continue;
            }
            let from_the_tombstone =
                (column, slot) == ("request_params_raw_hash", ERASED) && value.is_null();
            let case = format!("{column} at slot {slot} set to {value}");
            let ran = verify(&whole.changing(slot, column, value));
            if from_the_tombstone {
                ran.concludes(0, "OK", &case);
            } else {
                ran.finds_the_leaf(slot, &case);
            }
        }
    }
}

/// **Guarantee:** in format 4 no leaf seals those fields, and a bundle where
/// they change passes as it always has.
#[test]
fn a_bundle_of_format_4_does_not_seal_those_fields() {
    let whole = deployment(4);
    intact(&whole);
    for (column, value) in [
        ("internal_session_id", json!(OTHER_SESSION)),
        ("session_id", json!(OTHER_SESSION)),
        ("evaluation_trace", json!({ "final_decision": "block" })),
    ] {
        verify(&whole.changing(ALLOWED, column, value)).concludes(
            0,
            "OK",
            &format!("format 4, {column} changed"),
        );
    }
}

/// **Outside the promise, and held as such:** a column no leaf folds, such as
/// the model the client named, changes unseen in format 5 too.
#[test]
fn a_column_no_leaf_seals_changes_unseen() {
    verify(&deployment(5).changing(ALLOWED, "model_id", "another".into())).concludes(
        0,
        "OK",
        "model_id changed",
    );
}
