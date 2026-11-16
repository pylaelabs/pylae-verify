//! A bundle's own records agree with each other, or Level 1 says they do
//! not: `identity.json`'s sealed frontier is the frontier of the blocks the
//! bundle carries, and `identity.json` and `MANIFEST.json` name one producer
//! version, the one the report prints and judges by. And the anchors a
//! demoted tool pin names are checked like any other.
//!
//! Each test runs the binary with a deadline, stdin closed, and reads what it
//! prints.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use pylae_verify::canonical::sha256_hex;
use serde_json::{json, Value};

const DEMO: &str = "tests/fixtures/demo-bundle";
const CONFORMANCE: &str = "tests/fixtures/conformance-bundle";
const DEADLINE: Duration = Duration::from_secs(30);

struct Ran {
    code: i32,
    out: String,
}

/// The binary on `dir`, stdin closed, stdout and stderr to one file, killed
/// (and the test failed) past the deadline.
fn run(dir: &Path, tag: &str) -> Ran {
    let path = std::env::temp_dir().join(format!(
        "pylae-verify-agrees-out-{tag}-{}.txt",
        std::process::id()
    ));
    let file = std::fs::File::create(&path).expect("an output file");
    let mut child = Command::new(env!("CARGO_BIN_EXE_pylae-verify"))
        .arg(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::from(file.try_clone().expect("a handle")))
        .stderr(Stdio::from(file))
        .spawn()
        .expect("spawn pylae-verify");
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll") {
            break status;
        }
        if started.elapsed() > DEADLINE {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{tag}: pylae-verify did not finish within {DEADLINE:?}");
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    let out = std::fs::read_to_string(&path).unwrap_or_default();
    let _ = std::fs::remove_file(&path);
    Ran {
        code: status.code().expect("an exit code"),
        out,
    }
}

/// A copy of a fixture in a temp folder, removed on drop.
struct Copy(PathBuf);

impl Copy {
    fn of(src: &str, tag: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("pylae-verify-agrees-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create the copy");
        for e in std::fs::read_dir(src).expect("read the fixture") {
            let e = e.expect("an entry");
            std::fs::copy(e.path(), dir.join(e.file_name())).expect("copy");
        }
        Self(dir)
    }

    fn json(&self, name: &str) -> Value {
        serde_json::from_str(&std::fs::read_to_string(self.0.join(name)).expect("read"))
            .expect("parse")
    }

    /// Write `name` and hold the manifest to it.
    fn write(&self, name: &str, content: &str) {
        std::fs::write(self.0.join(name), content).expect("write");
        let mut m = self.json("MANIFEST.json");
        let entry = m["files"]
            .as_array_mut()
            .expect("files")
            .iter_mut()
            .find(|e| e["name"] == name)
            .expect("the file's entry");
        entry["sha256"] = sha256_hex(content.as_bytes()).into();
        entry["bytes"] = (content.len() as u64).into();
        std::fs::write(self.0.join("MANIFEST.json"), m.to_string()).expect("write MANIFEST");
    }

    /// The rows of a JSONL file, edited by `keep`, written back with the
    /// manifest held to them.
    fn edit_rows(&self, name: &str, keep: impl Fn(&Value) -> bool) {
        let text: String = std::fs::read_to_string(self.0.join(name))
            .expect("read")
            .lines()
            .filter(|l| !l.trim().is_empty())
            .filter(|l| keep(&serde_json::from_str(l).expect("a row")))
            .map(|l| format!("{l}\n"))
            .collect();
        self.write(name, &text);
    }

    fn set_identity(&self, edit: impl Fn(&mut Value)) {
        let mut identity = self.json("identity.json");
        edit(&mut identity);
        self.write("identity.json", &identity.to_string());
    }
}

impl Drop for Copy {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The highest `last_chain_version` of the demo's blocks: its frontier.
fn demo_frontier() -> i64 {
    std::fs::read_to_string(format!("{DEMO}/blocks.jsonl"))
        .expect("read blocks")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            serde_json::from_str::<Value>(l).expect("a block")["last_chain_version"]
                .as_i64()
                .expect("a slot")
        })
        .max()
        .expect("premise: the demo seals blocks")
}

// ── The sealed frontier ────────────────────────────────────────────────────

/// A way a copy of the demo is made to disagree with itself: what it is, and
/// the edit that does it.
type Case = (&'static str, Box<dyn Fn(&Copy)>);

/// **Guarantee:** `last_sealed_version` in `identity.json` is the highest
/// `last_chain_version` of a block whose header is in the domain, 0 with
/// none, and a bundle where they differ is a discrepancy: exit 1, with a line
/// that names `last_sealed_version`. Five ways they differ: the block that
/// reaches furthest removed, every block removed, the identity's value below
/// the frontier, the field absent, and the field absent from a bundle with no
/// block — absent is not 0.
#[test]
fn an_identity_frontier_the_blocks_do_not_reach_is_a_discrepancy() {
    let frontier = demo_frontier();
    let cases: [Case; 5] = [
        (
            "the block that reaches furthest removed",
            Box::new(move |c: &Copy| {
                c.edit_rows("blocks.jsonl", |b| b["last_chain_version"] != frontier)
            }),
        ),
        (
            "every block removed",
            Box::new(|c: &Copy| c.edit_rows("blocks.jsonl", |_| false)),
        ),
        (
            "the identity's frontier below the blocks'",
            Box::new(move |c: &Copy| {
                c.set_identity(|i| i["last_sealed_version"] = json!(frontier - 1))
            }),
        ),
        (
            "the identity's frontier absent",
            Box::new(|c: &Copy| {
                c.set_identity(|i| {
                    i.as_object_mut()
                        .expect("an object")
                        .remove("last_sealed_version");
                })
            }),
        ),
        (
            "no block, and the identity's frontier absent",
            Box::new(|c: &Copy| {
                c.edit_rows("blocks.jsonl", |_| false);
                c.set_identity(|i| {
                    i.as_object_mut()
                        .expect("an object")
                        .remove("last_sealed_version");
                })
            }),
        ),
    ];
    let mut wrong = Vec::new();
    for (i, (what, edit)) in cases.iter().enumerate() {
        let c = Copy::of(DEMO, &format!("frontier-{i}"));
        edit(&c);
        let ran = run(&c.0, &format!("frontier-{i}"));
        let named = ran.out.lines().any(|l| l.contains("last_sealed_version"));
        if ran.code != 1 || !named {
            wrong.push(format!(
                "{what}: exit {}, a line naming it: {named}",
                ran.code
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// **Guarantee, its edge:** a block whose header is out of the domain is no
/// block of the frontier, however far it reaches. A bundle carrying one
/// fails for that header, and says nothing about `last_sealed_version`,
/// which still agrees with the blocks in the domain.
#[test]
fn a_header_out_of_the_domain_is_no_part_of_the_frontier() {
    let c = Copy::of(DEMO, "frontier-out-of-domain");
    let mut text = std::fs::read_to_string(c.0.join("blocks.jsonl")).expect("read blocks");
    let mut far: Value =
        serde_json::from_str(text.lines().next().expect("a block")).expect("a block");
    far["block_number"] = json!(99);
    far["first_chain_version"] = json!(1);
    far["last_chain_version"] = json!(1_i64 << 53);
    text.push_str(&format!("{far}\n"));
    c.write("blocks.jsonl", &text);
    let ran = run(&c.0, "frontier-out-of-domain");
    assert_eq!(ran.code, 1, "premise: the header fails\n{}", ran.out);
    assert!(
        !ran.out.contains("last_sealed_version"),
        "a header out of the domain moves no frontier\n{}",
        ran.out
    );
}

/// **Guarantee, its edge:** the frontier is the furthest slot a block
/// reaches, not the slot of the block with the highest number. The demo with
/// its first block renumbered past the second fails for the broken block
/// linkage, and says nothing about `last_sealed_version`, which still names
/// the furthest slot.
#[test]
fn the_frontier_is_the_furthest_slot_not_the_highest_block_number() {
    let c = Copy::of(DEMO, "frontier-renumbered");
    let text: String = std::fs::read_to_string(c.0.join("blocks.jsonl"))
        .expect("read blocks")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let mut b: Value = serde_json::from_str(l).expect("a block");
            if b["block_number"] == 1 {
                b["block_number"] = json!(3);
            }
            format!("{b}\n")
        })
        .collect();
    assert!(
        text.contains("\"block_number\":3"),
        "premise: the first block renumbered"
    );
    c.write("blocks.jsonl", &text);
    let ran = run(&c.0, "frontier-renumbered");
    assert_eq!(ran.code, 1, "premise: the block linkage fails\n{}", ran.out);
    assert!(
        !ran.out.contains("last_sealed_version"),
        "the frontier is the furthest slot\n{}",
        ran.out
    );
}

/// **Control:** the fixtures, whose identity agrees with their blocks, verify.
#[test]
fn the_fixtures_agree_with_themselves() {
    for (fixture, tag) in [(DEMO, "agree-demo"), (CONFORMANCE, "agree-conformance")] {
        let ran = run(Path::new(fixture), tag);
        assert_eq!(ran.code, 0, "{fixture}\n{}", ran.out);
    }
}

// ── The producer's version ─────────────────────────────────────────────────

/// **Guarantee:** `tool_version` is the same in `identity.json` and
/// `MANIFEST.json`, and a bundle where they differ is a discrepancy: exit 1.
/// The report's "exported by" names the version it judges by, the
/// manifest's.
#[test]
fn two_producer_versions_are_a_discrepancy_and_the_report_names_the_judged_one() {
    let c = Copy::of(DEMO, "producer");
    let manifest_version = c.json("MANIFEST.json")["tool_version"]
        .as_str()
        .expect("a version")
        .to_string();
    c.set_identity(|i| i["tool_version"] = json!("9.9.9"));
    let ran = run(&c.0, "producer");
    assert_eq!(ran.code, 1, "two producer versions\n{}", ran.out);
    let line = ran
        .out
        .lines()
        .find(|l| l.starts_with("exported by"))
        .unwrap_or_else(|| panic!("no exported-by line\n{}", ran.out));
    assert!(
        line.contains(&manifest_version) && !line.contains("9.9.9"),
        "the report names the version it judges by, MANIFEST.json's {manifest_version}: {line}"
    );

    // Control half: one version, the same in both, verifies.
    let ran = run(Path::new(DEMO), "producer-control");
    assert_eq!(ran.code, 0, "control\n{}", ran.out);
}

/// **Guarantee:** a manifest that names no `tool_version` is named as such:
/// the discrepancy quotes the two versions, so an absent one reads `""`.
#[test]
fn an_absent_producer_version_is_named_as_empty() {
    let c = Copy::of(DEMO, "producer-absent");
    let mut m = c.json("MANIFEST.json");
    m.as_object_mut().expect("an object").remove("tool_version");
    std::fs::write(c.0.join("MANIFEST.json"), m.to_string()).expect("write MANIFEST");
    let ran = run(&c.0, "producer-absent");
    assert_eq!(ran.code, 1, "two producer versions\n{}", ran.out);
    assert!(
        ran.out
            .lines()
            .any(|l| l.contains("\"\"") && l.contains("\"0.2.1\"")),
        "the discrepancy quotes the absent version as \"\"\n{}",
        ran.out
    );
}

/// **Guarantee:** the erasure rule judges by the manifest's version, the one
/// the report prints. A manifest at 0.2.0, an `identity.json` at 0.2.1, and
/// an erased row that keeps `resource_uri` (cleared from 0.2.1): the two
/// versions are a discrepancy (exit 1), and the kept column is a note, as a
/// bundle 0.2.0 exported — not a failure of the tombstone rule.
#[test]
fn the_erasure_rule_judges_by_the_manifest_version() {
    let c = Copy::of(DEMO, "erasure-version");
    let text = std::fs::read_to_string(c.0.join("actions.jsonl")).expect("read");
    let mut kept = false;
    let rows: String = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let mut v: Value = serde_json::from_str(l).expect("a row");
            if !kept && !v["redacted_marker_hash"].is_null() {
                v["resource_uri"] = json!("res://kept");
                kept = true;
            }
            format!("{v}\n")
        })
        .collect();
    assert!(kept, "premise: the demo erased an action");
    c.write("actions.jsonl", &rows);
    c.set_identity(|i| i["tool_version"] = json!("0.2.1"));
    let mut m = c.json("MANIFEST.json");
    m["tool_version"] = json!("0.2.0");
    std::fs::write(c.0.join("MANIFEST.json"), m.to_string()).expect("write MANIFEST");
    let ran = run(&c.0, "erasure-version");
    assert_eq!(
        ran.code, 1,
        "the two versions are a discrepancy\n{}",
        ran.out
    );
    assert!(
        ran.out
            .lines()
            .any(|l| l.starts_with("  [note]") && l.contains("resource_uri")),
        "the kept column is a note, judged by the manifest's 0.2.0\n{}",
        ran.out
    );
    let tombstone = ran
        .out
        .lines()
        .find(|l| l.contains("tombstone consistency"))
        .unwrap_or_else(|| panic!("no tombstone line\n{}", ran.out));
    assert!(
        tombstone.contains("[ok]"),
        "the kept column is not a failure of the tombstone rule: {tombstone}"
    );
}

// ── The anchors of a demoted pin ───────────────────────────────────────────

/// **Guarantee:** the rule-set fingerprints a demoted tool pin names are
/// anchors, checked like any other — also in a bundle that carries no
/// `compliance.config_active` leaf. One such fingerprint with no archived
/// row is counted, and counted without its row.
#[test]
fn a_demoted_pin_anchor_is_checked_without_a_config_leaf() {
    let c = Copy::of(DEMO, "pin-anchor");
    c.edit_rows("events.jsonl", |e| {
        e["event_type"] != "compliance.config_active"
    });
    let events = std::fs::read_to_string(c.0.join("events.jsonl")).expect("read events");
    let mut pin: Value =
        serde_json::from_str(events.lines().next().expect("an event")).expect("an event");
    let top = events
        .lines()
        .chain(
            std::fs::read_to_string(c.0.join("actions.jsonl"))
                .expect("read")
                .lines(),
        )
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter_map(|v| v["chain_version"].as_i64())
        .max()
        .expect("a slot");
    pin["id"] = json!("pin-demoted-row");
    pin["event_type"] = json!("pin.demoted_pending_revalidation");
    pin["chain_version"] = json!(top + 1);
    pin["details"] = json!({ "prev_rules_version": "c".repeat(64) });
    c.write("events.jsonl", &format!("{events}{pin}\n"));
    let ran = run(&c.0, "pin-anchor");
    assert!(
        ran.out
            .contains("config anchors named by the chain: 1, 1 without a row"),
        "the demoted pin's anchor is counted, without its row\n{}",
        ran.out
    );
}
