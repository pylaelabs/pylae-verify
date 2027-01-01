//! Columns only evidence format 5 reads, and what it holds an action to when
//! its row says that it was erased. In a bundle of format 4 no check reads
//! those columns, and nothing written in one changes how the bundle is read;
//! nor does any name inside a value both formats seal.

#[allow(dead_code)]
#[path = "evidence_format_5/build.rs"]
mod build;

use std::path::Path;
use std::process::Command;

use build::{call, Chain};
use serde_json::{json, Value};

fn verify(folder: &Path) -> (Option<i32>, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_pylae-verify"))
        .arg(folder)
        .output()
        .expect("run pylae-verify");
    let said = [out.stdout, out.stderr].concat();
    (
        out.status.code(),
        String::from_utf8_lossy(&said).into_owned(),
    )
}

/// What `c` reads as once `column` of the first row of `file` is written as
/// the token `odd`, which a JSON value of this program may not hold.
fn with_token(c: &Chain, file: &str, column: &str, odd: &str) -> (Option<i32>, String) {
    let written = c.write();
    let path = written.path().join(file);
    let text = std::fs::read_to_string(&path).expect("read the file");
    let (first, rest) = text.split_once('\n').expect("a row");
    let mut row: Value = serde_json::from_str(first).expect("a row of JSON");
    row[column] = "@odd@".into();
    let text = format!("{}\n{rest}", row.to_string().replace(r#""@odd@""#, odd));
    std::fs::write(&path, &text).expect("write the file");

    let manifest = written.path().join("MANIFEST.json");
    let listed = std::fs::read_to_string(&manifest).expect("read the manifest");
    let mut listed: Value = serde_json::from_str(&listed).expect("a manifest");
    for entry in listed["files"].as_array_mut().expect("files") {
        if entry["name"] == file {
            entry["sha256"] = build::sha256_hex(text.as_bytes()).into();
            entry["bytes"] = text.len().into();
        }
    }
    std::fs::write(&manifest, listed.to_string()).expect("write the manifest");
    verify(written.path())
}

/// **Promise:** whatever a bundle of format 4 writes in a column only format 5
/// reads, a value this program cannot hold included, it reads as it did before
/// this program knew format 5.
///
/// **Kill mutation:** read those columns in a bundle of format 4.
#[test]
fn no_value_of_a_column_of_format_5_makes_a_bundle_of_format_4_unreadable() {
    let mut c = Chain::new(4);
    c.action(&call());
    c.seal();
    let nested = format!("{}{}", "[".repeat(300), "]".repeat(300));
    for odd in ["1e999", r#""\ud800""#, &nested] {
        for (file, column) in [
            ("actions.jsonl", "session_id"),
            ("actions.jsonl", "internal_session_id"),
            ("actions.jsonl", "mcp_protocol_version"),
            ("actions.jsonl", "forwarded_params_hash"),
            ("actions.jsonl", "approved_escalation_id"),
            ("actions.jsonl", "evaluation_trace_hash"),
            ("actions.jsonl", "commitment_salt"),
            ("blocks.jsonl", "signature"),
        ] {
            let (code, report) = with_token(&c, file, column, odd);
            assert_eq!(code, Some(0), "{file} {column} {odd:.9}: {report}");
        }
    }
}

/// **Promise:** the same value in a column format 5 reads leaves a bundle of
/// that format unreadable, and never passes.
#[test]
fn a_column_of_format_5_that_cannot_be_read_does_not_pass() {
    let mut c = Chain::new(5);
    c.action(&call());
    c.seal();
    for (file, column) in [
        ("actions.jsonl", "internal_session_id"),
        ("actions.jsonl", "commitment_salt"),
        ("blocks.jsonl", "signature"),
    ] {
        let (code, report) = with_token(&c, file, column, "1e999");
        assert_eq!(code, Some(2), "{file} {column}: {report}");
        assert!(report.contains(&format!("{file} line 1")), "{report}");
    }
}

/// **Promise:** no member name inside a sealed value has a meaning of its own.
/// The JSON library gives one to this name when it is built to keep the raw
/// text of a value, and then reads the object as another value: an agent that
/// sends it would leave an intact bundle reported as altered.
///
/// **Kill mutation:** turn on the `raw_value` feature of `serde_json`.
#[test]
fn a_member_name_the_json_library_uses_is_a_name_like_any_other() {
    for format in [4, 5] {
        let mut named = call();
        named.params = Some(json!({ "$serde_json::private::RawValue": "[1]" }));
        let mut c = Chain::new(format);
        c.action(&named);
        let (code, report) = verify(c.write().path());
        assert_eq!(code, Some(0), "format {format}: {report}");
    }
}

/// An action with no content at all: no parameters and no trace. Nothing its
/// leaf folds is recomputed from the salt.
fn an_action_without_content() -> (Chain, i64) {
    let mut empty = call();
    empty.params = None;
    empty.trace = None;
    let mut c = Chain::new(5);
    let slot = c.action(&empty);
    (c, slot)
}

/// **Promise:** a row marked as erased that no erasure of the chain targets is
/// not an erased action (spec §6): the marker does not excuse it from its salt
/// (spec §9), and beside the salt it is a partial erasure.
///
/// **Kill mutation:** take the marker alone as the word that it was erased.
#[test]
fn a_marker_with_no_erasure_does_not_excuse_an_action_from_its_salt() {
    let (mut c, slot) = an_action_without_content();
    assert_eq!(verify(c.write().path()).0, Some(0), "before any change");

    c.row(slot)["redacted_marker_hash"] = "ab".repeat(32).into();
    let (code, report) = verify(c.write().path());
    assert_eq!(code, Some(1), "beside the salt: {report}");
    assert!(report.contains("a partial erasure"), "{report}");

    c.row(slot)["commitment_salt"] = Value::Null;
    let (code, report) = verify(c.write().path());
    assert_eq!(code, Some(1), "without the salt: {report}");
    assert!(report.contains("carries no commitment_salt"), "{report}");
}
