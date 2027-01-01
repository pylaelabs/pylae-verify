//! A new type of sealed record is an event in a slot. A verifier that does not
//! know the type gives the bundle the result it gives with a type it knows and
//! does not interpret, and the record changes no leaf that was there.

use serde_json::{json, Value};

use crate::build::{call, public_key, Chain};
use crate::{verify, verify_with_key, Ran};

const KNOWN_AND_NOT_INTERPRETED: &str = "contract.changed";
const UNKNOWN: &str = "effect.observed_by_something_not_yet_written";

/// A chain with a record of this type at slots 3 and 6, around the actions at
/// slots 1, 4 and 5, the last two slots in no block.
fn with_records_of(event_type: &str) -> Chain {
    let mut c = Chain::new(5);
    c.signer = Some(7);
    c.action(&call());
    c.response(1);
    c.event(event_type, observation(1));
    c.action(&call().over_stdio());
    c.seal();
    c.action(&call().blocked());
    c.event(event_type, observation(4));
    c
}

/// What an observation of a later release could hold: the action it speaks of,
/// by its place in the chain.
fn observation(action: i64) -> Value {
    json!({ "action_chain_version": action, "outcome": "observed", "seen": [1, null, true] })
}

/// **Promise:** the same result and the same exit code, whatever the state of
/// the bundle: whole, with the record edited, with a slot lost beside it, and
/// with the record itself lost; with a key and without one.
///
/// **Kill mutations:** fail on, note as unreadable, or skip an event of an
/// unknown type.
#[test]
fn a_record_of_an_unknown_type_gets_the_result_of_a_known_one() {
    type Change = fn(&mut Chain);
    let cases: [(&str, Change, i32, &str); 5] = [
        ("whole", |_| {}, 0, "OK"),
        (
            "the record edited",
            |c| c.events[0]["details"]["outcome"] = "confirmed".into(),
            1,
            "FAILED",
        ),
        (
            "the type of the record edited",
            |c| c.events[1]["event_type"] = "test.event".into(),
            1,
            "FAILED",
        ),
        ("the slot before lost", |c| c.lose(1), 3, "GAPS"),
        ("the record lost", |c| c.lose(3), 3, "GAPS"),
    ];
    let key = public_key(7);
    for (case, change, code, result) in cases {
        let of = |event_type| {
            let mut c = with_records_of(event_type);
            change(&mut c);
            [verify(&c), verify_with_key(&c, &key)]
        };
        let (known, unknown) = (of(KNOWN_AND_NOT_INTERPRETED), of(UNKNOWN));
        for (known, unknown) in known.iter().zip(&unknown) {
            known.concludes(code, result, &format!("{case}, a known type"));
            unknown.concludes(code, result, &format!("{case}, an unknown type"));
            assert_eq!(known.result(), unknown.result(), "{case}");
        }
    }
}

/// **Promise:** a later record can name an action by its slot: the chain takes
/// it, no leaf before it changes, and the report says nothing of the action that
/// it did not say. In particular it is not one of the records beside an allowed
/// action.
///
/// **Kill mutation:** join an event to the action it names whatever its type.
#[test]
fn a_record_that_names_an_action_by_its_slot_changes_nothing_said_of_it() {
    let naming = with_records_of(UNKNOWN);
    let mut silent = Chain::new(5);
    silent.signer = Some(7);
    silent.action(&call());
    silent.response(1);
    silent.event(UNKNOWN, json!({}));
    assert_eq!(naming.actions[0], silent.actions[0], "the action before it");

    let ran = verify(&naming);
    ran.concludes(0, "OK", "an action named by its slot");
    let report_of_known: Ran = verify(&with_records_of(KNOWN_AND_NOT_INTERPRETED));
    assert_eq!(ran.report(), report_of_known.report());
    assert!(
        ran.stdout
            .contains("a response leaf, the server's or Pylae's, and nothing else"),
        "the action keeps its one record, the response:\n{}",
        ran.stdout
    );
    assert!(!ran.stdout.contains(UNKNOWN), "{}", ran.stdout);
}
