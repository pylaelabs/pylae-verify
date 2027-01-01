//! A bundle made before evidence format 5 gets the result, the exit code and
//! the report it got from the last version that read only format 4.
//!
//! What that version said is kept in `tests/fixtures/format-4-reports`, one file
//! for each case, as its binary printed it: the exit code, then the report. The
//! first line of a report, which names the version, the folders, and a line that
//! says that the format read is the 4 are left out of the comparison: they are
//! what may differ.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const BUNDLES: [&str; 2] = ["demo-bundle", "conformance-bundle"];

/// A change to a bundle: its name, the file, what it does to the lines of it,
/// and whether the manifest is made again.
type Change = (&'static str, &'static str, fn(&mut Vec<Value>), bool);

const CHANGES: [Change; 12] = [
    ("whole", "REPORT.md", |_| {}, false),
    (
        "manifest-not-redone",
        "events.jsonl",
        |rows| rows[0]["details"] = json!({ "edited": true }),
        false,
    ),
    (
        "tool-renamed",
        "actions.jsonl",
        |rows| rows[1]["tool_name"] = "another_tool".into(),
        true,
    ),
    (
        "params-edited",
        "actions.jsonl",
        |rows| rows[0]["request_params"] = json!({ "edited": 1 }),
        true,
    ),
    (
        "sessions-and-trace-edited",
        "actions.jsonl",
        |rows| {
            for row in rows {
                row["session_id"] = "01a30000-0000-7000-9000-0000000000bb".into();
                row["internal_session_id"] = "01a30000-0000-7000-9000-0000000000cc".into();
                if !row["evaluation_trace"].is_null() {
                    row["evaluation_trace"] = json!({ "edited": true });
                }
            }
        },
        true,
    ),
    (
        "event-edited",
        "events.jsonl",
        |rows| rows[0]["details"] = json!({ "edited": true }),
        true,
    ),
    (
        "event-lost",
        "events.jsonl",
        |rows| {
            rows.remove(0);
        },
        true,
    ),
    (
        "action-lost",
        "actions.jsonl",
        |rows| {
            rows.remove(1);
        },
        true,
    ),
    (
        "root-edited",
        "blocks.jsonl",
        |rows| rows[0]["merkle_root"] = "ab".repeat(32).into(),
        true,
    ),
    (
        "block-signed",
        "blocks.jsonl",
        |rows| rows[0]["signature"] = "ab".repeat(64).into(),
        true,
    ),
    (
        "erasures-edited",
        "erasures.jsonl",
        |rows| {
            for row in rows {
                row["reason"] = "another reason".into();
            }
        },
        true,
    ),
    (
        "frontier-gone",
        "identity.json",
        |rows| {
            rows[0]
                .as_object_mut()
                .expect("an object")
                .remove("last_sealed_version");
        },
        true,
    ),
];

struct Ran {
    code: i32,
    stdout: String,
}

fn run(args: &[&Path]) -> Ran {
    let out = Command::new(env!("CARGO_BIN_EXE_pylae-verify"))
        .args(args)
        .output()
        .expect("run pylae-verify");
    Ran {
        code: out.status.code().expect("an exit code"),
        stdout: String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n"),
    }
}

/// A report without what may differ between two versions that give the same one.
fn compared(report: &str) -> String {
    report
        .lines()
        .skip(1)
        .filter(|l| {
            !l.starts_with("bundle: ")
                && !l.starts_with("  earlier bundle: ")
                && !l.contains("evidence format 4")
        })
        .map(|l| format!("{l}\n"))
        .collect()
}

struct Copy(PathBuf);

impl Drop for Copy {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fixture(bundle: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(bundle)
}

fn changed(bundle: &str, (name, file, change, redo): &Change, tag: &str) -> Copy {
    let dir = std::env::temp_dir().join(format!(
        "pylae-verify-same-{tag}-{bundle}-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create the copy");
    for entry in std::fs::read_dir(fixture(bundle)).expect("the fixture") {
        let from = entry.expect("a file").path();
        std::fs::copy(&from, dir.join(from.file_name().expect("a name"))).expect("copy a file");
    }
    if *name != "whole" {
        let path = dir.join(file);
        let text = std::fs::read_to_string(&path).expect("read a file of the bundle");
        let mut rows: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).expect("a row"))
            .collect();
        change(&mut rows);
        let text: String = rows.iter().map(|r| format!("{r}\n")).collect();
        std::fs::write(&path, &text).expect("write it back");
        if *redo {
            let path = dir.join("MANIFEST.json");
            let manifest = std::fs::read_to_string(&path).expect("read the manifest");
            let mut manifest: Value = serde_json::from_str(&manifest).expect("a manifest");
            let entry = manifest["files"]
                .as_array_mut()
                .expect("files")
                .iter_mut()
                .find(|e| e["name"] == *file)
                .expect("an entry for the file");
            entry["sha256"] = hex::encode(Sha256::digest(&text)).into();
            entry["bytes"] = text.len().into();
            std::fs::write(&path, manifest.to_string()).expect("write the manifest");
        }
    }
    Copy(dir)
}

/// What the version before said: the exit code and the report.
fn said_before(case: &str) -> (i32, String) {
    let path = fixture("format-4-reports").join(format!("{case}.txt"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{case}: {e}"));
    let (code, report) = text
        .split_once('\n')
        .expect("the exit code, then the report");
    (code.parse().expect("an exit code"), report.to_string())
}

#[track_caller]
fn says_the_same(case: &str, args: &[&Path]) {
    let ran = run(args);
    let (code, report) = said_before(case);
    assert_eq!(ran.code, code, "{case}:\n{}", ran.stdout);
    assert_eq!(compared(&ran.stdout), report, "{case}");
}

/// **Guarantee:** a bundle made by an earlier version, whole or altered in any of
/// these ways, gets the exit code and the report it got.
///
/// **Kill mutations:** hold a bundle of format 4 to a check of format 5, or build
/// one of its leaves with a construction of format 5.
#[test]
fn a_bundle_of_format_4_gets_what_the_version_before_said() {
    for bundle in BUNDLES {
        for change in &CHANGES {
            if fixture(bundle)
                .join(change.1)
                .metadata()
                .map_or(0, |m| m.len())
                == 0
            {
                continue; // The conformance bundle holds no erasure.
            }
            let copy = changed(bundle, change, "alone");
            says_the_same(&format!("{bundle}-{}", change.0), &[&copy.0]);
        }
    }
}

/// **Guarantee:** and so does one held to an earlier one, itself of format 4.
#[test]
fn two_bundles_of_format_4_compare_as_the_version_before_compared_them() {
    for bundle in BUNDLES {
        for change in &CHANGES[..7] {
            let copy = changed(bundle, change, "earlier");
            says_the_same(
                &format!("{bundle}-{}-with-earlier", change.0),
                &[Path::new("--earlier"), &fixture(bundle), &copy.0],
            );
        }
    }
}
