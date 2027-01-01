//! What an action leaves of its content is a commitment under a salt of its
//! row. While the content is there, the salt ties it to the leaf; an erasure
//! takes both away, and the chain still recomputes from what is left.

use serde_json::{json, Value};

use crate::build::{call, deployment, Call, Chain, ALLOWED, APPROVED, BLOCKED_OVER_STDIO, ERASED};
use crate::{intact, run, verify};

/// **Promise:** the parameters and the trace an action still holds are the ones
/// its leaf commits to, under the salt of its row: another content, another
/// salt or none is a leaf that does not recompute.
///
/// **Kill mutations:** take the commitment from the row; pass a row that has no
/// salt.
#[test]
fn a_content_recomputes_only_with_itself_and_the_salt_of_its_row() {
    let whole = deployment(5);
    intact(&whole);
    let another = hex::encode(Chain::salt(99));
    for slot in [ALLOWED, BLOCKED_OVER_STDIO, APPROVED] {
        for (column, value) in [
            ("request_params", json!({ "path": "/tmp/b", "n": 1 })),
            ("request_params", Value::Null),
            ("commitment_salt", another.clone().into()),
            ("commitment_salt", Value::Null),
        ] {
            let case = format!("{column} at slot {slot} set to {value}");
            verify(&whole.changing(slot, column, value)).finds_the_leaf(slot, &case);
        }
    }
}

/// **Promise:** a salt that is no salt does not pass, and does not stop the
/// verifier.
#[test]
fn a_salt_that_is_not_32_bytes_in_hex_does_not_pass() {
    let whole = deployment(5);
    intact(&whole);
    let short = hex::encode(&Chain::salt(ALLOWED)[..31]);
    for salt in ["", "not hex", &short] {
        let ran = verify(&whole.changing(ALLOWED, "commitment_salt", salt.into()));
        assert!(
            matches!(ran.code, Some(1 | 2)),
            "salt {salt:?}, exit {:?}:\n{}",
            ran.code,
            ran.all()
        );
    }
}

/// **Promise:** a bare hash of the content, which whoever holds a candidate
/// could confirm, is not what format 5 commits to: a chain built on bare hashes
/// does not pass.
///
/// **Kill mutation:** accept the hash of format 4 where the commitment does not
/// recompute.
#[test]
fn a_chain_built_on_bare_hashes_of_the_content_does_not_pass() {
    let build = |salted| {
        let mut c = Chain::new(5);
        c.salted = salted;
        c.action(&call());
        c
    };
    intact(&build(true));
    verify(&build(false)).finds_the_leaf(1, "a bare hash of the parameters and of the trace");
}

/// **Promise:** the hash the leaf of a response seals cannot be changed.
#[test]
fn the_commitment_to_a_response_cannot_be_changed() {
    let whole = deployment(5);
    intact(&whole);
    for slot in [ALLOWED, ERASED] {
        verify(&whole.changing(slot, "response_raw_hash", "ab".repeat(32).into())).concludes(
            1,
            "FAILED",
            &format!("the response of the action at slot {slot}"),
        );
    }
}

/// **Promise:** the chain still recomputes once an action is erased, whatever
/// it held, its salt gone with its content.
///
/// **Kill mutation:** ask an erased row for a salt.
#[test]
fn a_chain_recomputes_after_an_erasure_whatever_was_erased() {
    let mut truncated = call();
    truncated.truncated = true;
    let without_content = Call {
        params: None,
        trace: None,
        ..call()
    };
    for (case, erased) in [
        ("allowed", call()),
        ("blocked over stdio", call().over_stdio().blocked()),
        ("approved", call().approved()),
        ("truncated", truncated),
        ("without parameters or trace", without_content),
    ] {
        let mut c = Chain::new(5);
        let slot = c.action(&erased);
        c.response(slot);
        c.erase(slot);
        c.seal();
        assert_eq!(c.row(slot)["commitment_salt"], Value::Null);
        verify(&c).concludes(0, "OK", case);
    }
}

/// **Promise:** an erasure that left the salt behind, with which a candidate
/// could still be confirmed, is not a finished one. The report names the column
/// and does not repeat the salt.
///
/// **Kill mutation:** leave `commitment_salt` out of the columns an erasure
/// clears.
#[test]
fn an_erased_action_that_keeps_its_salt_is_a_partial_erasure() {
    let whole = deployment(5);
    intact(&whole);
    let salt = hex::encode(Chain::salt(ERASED));
    let ran = verify(&whole.changing(ERASED, "commitment_salt", salt.clone().into()));
    ran.concludes(1, "FAILED", "the salt left behind");
    assert!(ran.stdout.contains("commitment_salt"), "{}", ran.stdout);
    assert!(!ran.all().contains(&salt), "{}", ran.all());
}

/// **Promise:** what is written of an erased action serves its leaf only when
/// its tombstone holds: with a tombstone that does not, the erasure and the leaf
/// are both findings.
///
/// **Kill mutation:** take what is written of any row that says it was erased.
#[test]
fn what_is_written_of_an_erased_action_is_read_only_under_its_tombstone() {
    let whole = deployment(5);
    intact(&whole);
    let marker = "ab".repeat(32);
    verify(&whole.changing(ERASED, "redacted_marker_hash", marker.into()))
        .finds_the_leaf(ERASED, "a marker that is not the tombstone's");
}

/// **Promise:** an action erased between two exports is an erasure and not a
/// change, its salt included; a salt that only went missing is a change.
///
/// **Kill mutation:** compare the salt as any other column.
#[test]
fn an_action_erased_since_an_earlier_export_is_not_a_change() {
    let mut c = Chain::new(5);
    let slot = c.action(&call());
    c.response(slot);
    c.seal();
    let earlier = c.write();
    c.erase(slot);
    let compare =
        |later: &Chain| run(&["--earlier".as_ref(), earlier.path(), later.write().path()]);
    let ran = compare(&c);
    ran.concludes(0, "OK", "erased since");
    assert!(
        ran.stdout.contains("1 action(s) erased since"),
        "{}",
        ran.stdout
    );

    let mut tail = Chain::new(5);
    tail.action(&call());
    tail.response(slot);
    tail.seal();
    compare(&tail.changing(slot, "commitment_salt", Value::Null)).concludes(
        1,
        "FAILED",
        "the salt gone and nothing erased",
    );
}
