//! A bundle says which evidence format it was made with, and the verifier says
//! which one it read. A format it does not know is one it cannot verify, and
//! not a bundle that was altered. Declaring another format than the one used
//! makes nothing pass.

use serde_json::{json, Value};

use crate::build::{call, deployment, write_files, Chain, BLOCKED_OVER_STDIO, OTHER_SESSION};
use crate::{intact, run, verify, Ran};

fn unknown(format: impl std::fmt::Display) -> String {
    format!(
        "error: this bundle declares evidence format {format}, and this version of pylae-verify \
         reads 4 and 5. It cannot be verified with this version; nothing here says it was altered."
    )
}

/// It was not verified, and nothing was concluded of it.
#[track_caller]
fn not_verified(ran: &Ran, case: &str) {
    assert_eq!(ran.code, Some(2), "{case}:\n{}", ran.all());
    assert!(
        !ran.stdout.contains("RESULT") && !ran.stdout.contains("[FAIL]"),
        "{case}: nothing is concluded:\n{}",
        ran.stdout
    );
}

/// **Guarantee:** a bundle that declares no format is read as format 4, and so
/// is one that declares the 4: same verdict, same report.
///
/// **Kill mutation:** read a bundle without the field as format 5.
#[test]
fn a_bundle_that_declares_no_format_is_read_as_format_4() {
    let c = deployment(4);
    let undeclared = verify(&c);
    undeclared.concludes(0, "OK", "format 4, not declared");
    let declared = verify(&c.declaring(Some(json!(4))));
    declared.concludes(0, "OK", "format 4, declared");
    assert_eq!(declared.report(), undeclared.report());
}

/// **Promise:** a bundle of format 5 holding one leaf of every kind, over HTTP
/// and stdio, allowed, blocked, approved, truncated, without parameters and
/// erased, is intact.
#[test]
fn a_whole_bundle_of_format_5_is_intact() {
    intact(&deployment(5));
}

/// **Promise:** the report says which format was read, whatever it concludes.
///
/// **Kill mutation:** print one of the two always.
#[test]
fn the_report_says_which_format_it_read() {
    for (read, other) in [(4, 5), (5, 4)] {
        let whole = deployment(read);
        let mut short = whole.clone();
        short.lose(BLOCKED_OVER_STDIO);
        let altered = whole.changing(BLOCKED_OVER_STDIO, "tool_name", json!("read_file"));
        for (case, c, code, result) in [
            ("whole", &whole, 0, "OK"),
            ("with a gap", &short, 3, "GAPS"),
            ("altered", &altered, 1, "FAILED"),
        ] {
            let case = format!("format {read}, {case}");
            let ran = verify(c);
            ran.concludes(code, result, &case);
            assert!(
                ran.stdout.contains(&format!("evidence format {read}"))
                    && !ran.stdout.contains(&format!("evidence format {other}")),
                "{case}: the report names the format it read:\n{}",
                ran.stdout
            );
        }
    }
}

/// **Promise:** of a format it does not know, the verifier says that it cannot
/// verify the bundle and not that it was altered: exit 2, this text, no
/// verdict.
///
/// **Kill mutations:** read an unknown format as the nearest known one; read
/// the number in 32 bits, where the last case is a 5.
#[test]
fn a_format_this_version_does_not_read_is_said_so_and_not_called_altered() {
    let c = deployment(5);
    for format in [-1, 0, 1, 3, 6, 7, 4_294_967_301_i64] {
        let ran = verify(&c.declaring(Some(json!(format))));
        not_verified(&ran, &format!("format {format}"));
        assert_eq!(ran.stderr.trim_end(), unknown(format));
    }
}

/// **Promise:** that holds whatever else the bundle carries: rows of a shape
/// this version does not know, or a manifest that does not match, are not read
/// first.
///
/// **Kill mutation:** look at the format after reading the rows or the
/// manifest's hashes.
#[test]
fn an_unknown_format_is_said_before_anything_else_is_judged() {
    let identity = r#"{"evidence_format":7,"what_comes_next":true}"#.to_string();
    let written = write_files(&[
        ("blocks.jsonl", "{\"span\":[1,2]}\n".to_string()),
        ("actions.jsonl", "{\"slot\":1}\n".to_string()),
        ("events.jsonl", "{\"slot\":2}\n".to_string()),
        ("snapshots.jsonl", String::new()),
        ("erasures.jsonl", String::new()),
        ("config_archive.jsonl", String::new()),
        ("identity.json", identity),
        ("REPORT.md", String::new()),
    ]);
    let ran = run(&[written.path()]);
    not_verified(&ran, "rows of another shape");
    assert_eq!(ran.stderr.trim_end(), unknown(7));

    std::fs::write(written.path().join("REPORT.md"), "edited\n").expect("edit a file");
    let ran = run(&[written.path()]);
    not_verified(&ran, "a manifest that does not match");
    assert_eq!(ran.stderr.trim_end(), unknown(7));
}

/// **Promise:** the format is an integer. Anything else in its place is no
/// format this version reads, and is not verified either.
///
/// **Kill mutation:** take what is not an integer for an absent field.
#[test]
fn a_format_that_is_not_an_integer_is_not_read_as_one() {
    let c = deployment(5);
    intact(&c);
    for format in [json!("5"), json!(5.0), json!(true), json!([5])] {
        let ran = verify(&c.declaring(Some(format.clone())));
        not_verified(&ran, &format!("{format}"));
    }
}

/// **Promise:** with `--earlier`, a format this version does not know is said
/// of either bundle, and nothing is concluded of the other.
#[test]
fn an_unknown_format_in_either_bundle_of_a_comparison_is_said() {
    let known = deployment(5);
    let (known, newer) = (known.write(), known.declaring(Some(json!(7))).write());
    for (case, earlier, later) in [
        ("the earlier", &newer, &known),
        ("the later", &known, &newer),
    ] {
        let ran = run(&["--earlier".as_ref(), earlier.path(), later.path()]);
        not_verified(&ran, case);
        assert!(
            ran.stderr.contains(
                "declares evidence format 7, and this version of pylae-verify reads 4 and 5"
            ),
            "{case}:\n{}",
            ran.stderr
        );
    }
}

/// A bundle holding one leaf of a kind the two formats build differently.
fn one_leaf_of_each_kind(built: i64) -> Vec<(&'static str, Chain)> {
    let mut action = Chain::new(built);
    action.action(&call());
    let mut bare = Chain::new(built);
    let mut without_content = call();
    without_content.params = None;
    without_content.trace = None;
    bare.action(&without_content);
    let mut response = Chain::new(built);
    response.response_alone();
    let mut erased = Chain::new(built);
    let slot = erased.action(&call());
    erased.erase(slot);
    vec![
        ("an action", action),
        ("an action without content", bare),
        ("a response alone", response),
        ("an erased action", erased),
        ("a deployment", deployment(built)),
    ]
}

/// **Promise:** a bundle with an action, a response or an erasure passes with
/// the format it was made with, and with no other: neither declared nor left
/// out.
///
/// **Kill mutations:** try the other construction when one does not recompute;
/// ignore the declared format.
#[test]
fn declaring_another_format_than_the_one_used_does_not_pass() {
    for (built, others) in [(4, vec![Some(json!(5))]), (5, vec![Some(json!(4)), None])] {
        for (kind, c) in one_leaf_of_each_kind(built) {
            verify(&c).concludes(0, "OK", &format!("{kind} of format {built}"));
            for other in &others {
                verify(&c.declaring(other.clone())).concludes(
                    1,
                    "FAILED",
                    &format!("{kind} of format {built} declaring {other:?}"),
                );
            }
        }
    }
}

/// **Promise:** a bundle that does not pass with its own format does not pass
/// with the other one either.
#[test]
fn declaring_another_format_does_not_make_an_altered_bundle_pass() {
    let whole = deployment(5);
    intact(&whole);
    let altered = whole.changing(
        BLOCKED_OVER_STDIO,
        "internal_session_id",
        OTHER_SESSION.into(),
    );
    for format in [Some(json!(5)), Some(json!(4)), None] {
        let case = format!("altered, declaring {format:?}");
        verify(&altered.declaring(format)).concludes(1, "FAILED", &case);
    }
}

/// **Guarantee:** the two formats build an event leaf alike, so a bundle that
/// holds only events is intact under either.
#[test]
fn a_bundle_of_events_alone_is_intact_under_either_format() {
    for built in [4, 5] {
        let mut c = Chain::new(built);
        c.filler();
        c.event("test.event", json!({ "n": 1 }));
        c.seal().filler();
        for format in [None::<Value>, Some(json!(4)), Some(json!(5))] {
            let case = format!("built as {built}, declaring {format:?}");
            verify(&c.declaring(format)).concludes(0, "OK", &case);
        }
    }
}
