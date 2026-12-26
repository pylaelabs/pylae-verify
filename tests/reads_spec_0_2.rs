//! pylae-verify 0.2.0 reads Level 1 of spec 0.3, and says so; and it reads it
//! by the rules spec 0.2 wrote, which 0.3 keeps: a sealed block with a slot no
//! leaf holds is a gap and not a discrepancy, claims are read by the rule 0.2
//! writes, `response_hash` on an erased row is judged by the version that
//! exported the bundle, the conformance bundle carries a leaf of every type
//! 0.2 adds to the signed list, and the frozen demo still verifies. The records
//! 0.3 adds of what became of an allowed action's request are leaves as any
//! other.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use pylae_verify::bundle::Bundle;
use pylae_verify::canonical::{canonical_value_hash, sha256_hex};
use pylae_verify::chain::{block_root, genesis_hash, normalize_timestamp, EventLeaf};
use pylae_verify::verify::{self, Outcome, Report};
use serde_json::{json, Value};

const DEMO: &str = "tests/fixtures/demo-bundle";
const CONFORMANCE: &str = "tests/fixtures/conformance-bundle";
const FINGERPRINT: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const TIMESTAMP: &str = "2026-01-01T00:00:00Z";

fn run(dir: &Path) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_pylae-verify"))
        .arg(dir)
        .output()
        .expect("run pylae-verify");
    (
        out.status.code().expect("exit code"),
        String::from_utf8(out.stdout).expect("utf-8 report"),
    )
}

/// Whether every spec version `text` names, and it names one, is 0.3.
fn says_spec_0_3(text: &str) -> bool {
    let named: Vec<&str> = text
        .split("spec ")
        .skip(1)
        .map(|after| {
            let end = after.find(|c: char| !c.is_ascii_digit() && c != '.');
            after[..end.unwrap_or(after.len())].trim_end_matches('.')
        })
        .filter(|version| !version.is_empty())
        .collect();
    !named.is_empty() && named.iter().all(|version| *version == "0.3")
}

/// **Control:** another version beside 0.3, or one that only starts like it,
/// is not taken for it.
#[test]
fn another_spec_version_is_not_read_as_0_3() {
    for said in ["(evidence format spec 0.3)", "spec 0.3.", "of spec 0.3"] {
        assert!(says_spec_0_3(said), "{said}");
    }
    for other in [
        "spec 0.3 and spec 0.4",
        "spec 0.30",
        "spec 0.3.1",
        "spec 1.0",
        "the spec",
    ] {
        assert!(!says_spec_0_3(other), "{other}");
    }
}

// ── The version it reads ─────────────────────────────────────────────────

/// **Guarantee:** `--version` and the first line of the report say
/// «spec 0.3».
#[test]
fn the_version_and_the_reports_first_line_say_spec_0_3() {
    let out = Command::new(env!("CARGO_BIN_EXE_pylae-verify"))
        .arg("--version")
        .output()
        .expect("run pylae-verify --version");
    let version = String::from_utf8(out.stdout).expect("utf-8");
    assert!(says_spec_0_3(&version), "--version: {version}");

    let (_, report) = run(Path::new(DEMO));
    let first = report.lines().next().expect("a first line");
    assert!(says_spec_0_3(first), "the report's first line: {first}");
}

/// **Guarantee:** the README's «Try it» shows «spec 0.3», and VERSIONING
/// names spec 0.3.
#[test]
fn the_readme_try_it_and_versioning_name_spec_0_3() {
    let readme = std::fs::read_to_string("README.md").expect("README.md");
    let try_it = &readme[readme.find("## Try it").expect("the Try it section")..];
    let shown = try_it
        .lines()
        .find(|l| l.starts_with("pylae-verify ") && l.contains("structural verification"))
        .expect("the first line of the report Try it shows");
    assert!(says_spec_0_3(shown), "README's Try it shows: {shown}");
    let versioning = std::fs::read_to_string("VERSIONING.md").expect("VERSIONING.md");
    let row = versioning
        .lines()
        .find(|l| l.starts_with("| The evidence format specification"))
        .expect("VERSIONING's row for the spec");
    let cell = row
        .trim_end_matches('|')
        .rsplit('|')
        .next()
        .unwrap_or("")
        .trim();
    assert_eq!(cell, "0.3 (draft)", "VERSIONING's spec version: {row}");
}

// ── Synthetic chains, leaf by leaf ───────────────────────────────────────

/// A chain of event leaves, each stamped onto the one before it.
struct Chain {
    stamps: BTreeMap<i64, String>,
    rows: Vec<Value>,
}

impl Chain {
    fn new() -> Self {
        Self {
            stamps: BTreeMap::new(),
            rows: Vec::new(),
        }
    }

    fn stamp(&self, slot: i64) -> String {
        self.stamps[&slot].clone()
    }

    fn hash(slot: i64, prev: &str, event_type: &str, details: &Value) -> String {
        EventLeaf {
            prev_hash: prev,
            chain_version: slot,
            event_uid: &format!("uid-{slot}"),
            event_type,
            timestamp: &normalize_timestamp(TIMESTAMP),
            details_canonical_hash: &canonical_value_hash(details),
        }
        .hash()
    }

    fn event(&mut self, event_type: &str, details: Value) -> i64 {
        let slot = self.stamp_next(event_type, &details);
        self.rows.push(json!({
            "id": format!("row-{slot}"),
            "event_type": event_type,
            "timestamp": TIMESTAMP,
            "details": details,
            "chain_version": slot,
            "chain_hash": self.stamp(slot),
            "event_uid": format!("uid-{slot}"),
            "signature": null,
        }));
        slot
    }

    /// A slot stamped whose leaf the bundle does not carry.
    fn lost(&mut self) -> i64 {
        let slot = self.stamps.len() as i64 + 1;
        self.stamp_next("proxy.dropped", &json!({ "slot": slot }))
    }

    fn stamp_next(&mut self, event_type: &str, details: &Value) -> i64 {
        let slot = self.stamps.len() as i64 + 1;
        let prev = match slot {
            1 => genesis_hash(FINGERPRINT).expect("the zero fingerprint has a genesis"),
            _ => self.stamp(slot - 1),
        };
        self.stamps
            .insert(slot, Self::hash(slot, &prev, event_type, details));
        slot
    }

    fn events_jsonl(&self) -> String {
        self.rows.iter().map(|r| format!("{r}\n")).collect()
    }

    /// The block sealed over slots `first..=last` as the producer sealed it,
    /// over every stamp, carried or lost.
    fn sealed(&self, number: i64, first: i64, last: i64, prev: Option<&str>) -> Value {
        let leaves: Vec<String> = (first..=last).map(|s| self.stamp(s)).collect();
        let refs: Vec<&str> = leaves.iter().map(String::as_str).collect();
        json!({
            "block_number": number,
            "merkle_root": block_root(&refs, refs.len() as u64).expect("a root"),
            "prev_block_merkle": prev,
            "actions_count": refs.len(),
            "first_chain_version": first,
            "last_chain_version": last,
            "last_chain_hash": self.stamp(last),
        })
    }
}

/// A bundle directory written from `events.jsonl` and block rows, with its
/// manifest; removed on drop.
struct Written(PathBuf);

impl Written {
    fn new(tag: &str, events: &str, blocks: &[Value]) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "pylae-verify-spec-0-2-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create the bundle directory");
        // The sealed frontier as the producer records it: the highest last
        // slot of a block whose header is in the domain, 0 with none.
        let domain = 1..=(1_i64 << 53) - 1;
        let frontier = blocks
            .iter()
            .filter(|b| {
                let (n, first, last) = (
                    b["block_number"].as_i64(),
                    b["first_chain_version"].as_i64(),
                    b["last_chain_version"].as_i64(),
                );
                matches!((n, first, last), (Some(n), Some(f), Some(l))
                    if domain.contains(&n) && domain.contains(&f) && domain.contains(&l) && f <= l)
            })
            .filter_map(|b| b["last_chain_version"].as_i64())
            .max()
            .unwrap_or(0);
        let blocks: String = blocks.iter().map(|b| format!("{b}\n")).collect();
        let identity = json!({
            "stored_seed_fingerprint": FINGERPRINT,
            "instance_id": null,
            "last_sealed_version": frontier,
            "tool_version": "0.2.5",
        })
        .to_string();
        let files: [(&str, &str); 7] = [
            ("blocks.jsonl", &blocks),
            ("actions.jsonl", ""),
            ("events.jsonl", events),
            ("erasures.jsonl", ""),
            ("config_archive.jsonl", ""),
            ("identity.json", &identity),
            ("REPORT.md", "synthetic\n"),
        ];
        let mut entries = Vec::new();
        for (name, content) in files {
            std::fs::write(dir.join(name), content).expect("write a bundle file");
            entries.push(json!({
                "name": name,
                "sha256": sha256_hex(content.as_bytes()),
                "bytes": content.len(),
            }));
        }
        let manifest = json!({ "files": entries, "tool_version": "0.2.5" });
        std::fs::write(dir.join("MANIFEST.json"), manifest.to_string()).expect("write MANIFEST");
        Self(dir)
    }

    fn report(&self) -> Report {
        verify::verify(&Bundle::load(&self.0).expect("the bundle loads"))
    }
}

impl Drop for Written {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn result_line(report: &str) -> &str {
    report
        .lines()
        .find(|l| l.starts_with("RESULT: "))
        .unwrap_or_else(|| panic!("no RESULT line in:\n{report}"))
}

/// Events 1 to 6 sealed in one block, the leaf at 3 lost after the seal.
fn a_sealed_block_short_of_slot_three() -> Chain {
    let mut chain = Chain::new();
    chain.event("test.event", json!({ "n": 1 }));
    chain.event("test.event", json!({ "n": 2 }));
    chain.lost();
    chain.event("test.event", json!({ "n": 4 }));
    chain.event("test.event", json!({ "n": 5 }));
    chain.event("test.event", json!({ "n": 6 }));
    chain
}

// ── A sealed block with a slot no leaf holds ─────────────────────────────

/// **Guarantee:** with no other discrepancy, a sealed block with a slot no
/// leaf holds gives GAPS and exits with 3, with the block named and its root
/// not judged.
#[test]
fn a_sealed_block_short_of_a_leaf_and_nothing_else_is_gaps_with_the_block_named() {
    let chain = a_sealed_block_short_of_slot_three();
    let block = chain.sealed(1, 1, 6, None);
    let bundle = Written::new("sealed-gap", &chain.events_jsonl(), &[block]);

    let r = bundle.report();
    assert_eq!(
        r.outcome(),
        Outcome::Gaps,
        "blocks: {:?}; leaves: {:?}",
        r.block_problems,
        r.leaf_mismatches
    );
    assert_eq!(r.discrepancies(), 0, "{:?}", r.block_problems);

    let (code, report) = {
        let out = Command::new(env!("CARGO_BIN_EXE_pylae-verify"))
            .arg(&bundle.0)
            .output()
            .expect("run pylae-verify");
        (
            out.status.code().expect("exit code"),
            String::from_utf8(out.stdout).expect("utf-8"),
        )
    };
    assert_eq!(code, 3, "{report}");
    assert!(result_line(&report).starts_with("RESULT: GAPS"), "{report}");
    let named = report.lines().any(|l| {
        let l = l.to_lowercase();
        (l.contains("block 1") || l.contains("#1"))
            && l.contains("root")
            && l.contains("not judged")
    });
    assert!(
        named,
        "a line must name block 1 and say its root is not judged:\n{report}"
    );
    assert!(
        !report.contains("[FAIL]"),
        "nothing here is a discrepancy:\n{report}"
    );
}

/// **Control half of the guarantee above:** the
/// same block beside an altered leaf fails, exit 1.
#[test]
fn a_sealed_block_short_of_a_leaf_beside_a_discrepancy_is_failed() {
    let mut chain = a_sealed_block_short_of_slot_three();
    let block = chain.sealed(1, 1, 6, None);
    chain.rows[0]["details"]["n"] = json!(10);
    let bundle = Written::new("sealed-gap-and-edit", &chain.events_jsonl(), &[block]);

    assert_eq!(bundle.report().outcome(), Outcome::Failed);
    let (code, report) = run(&bundle.0);
    assert_eq!(code, 1, "{report}");
}

/// **Guarantee (spec §10, Sealing):** a sealed block with a slot no
/// leaf holds has "its root not judged" — so the report's Merkle line never
/// presents it under `[ok]`, which would say the root was checked and held:
/// it is a gap, `[gap]`.
///
/// Control half: the conformance bundle, whose blocks hold every slot of
/// their range, keeps its Merkle line under `[ok]`.
#[test]
fn the_merkle_line_of_a_sealed_block_short_of_a_leaf_is_a_gap_not_ok() {
    let merkle = |report: &str| {
        report
            .lines()
            .find(|l| l.contains("Merkle blocks"))
            .unwrap_or_else(|| panic!("no Merkle line in:\n{report}"))
            .to_string()
    };
    let chain = a_sealed_block_short_of_slot_three();
    let block = chain.sealed(1, 1, 6, None);
    let bundle = Written::new("merkle-line-gap", &chain.events_jsonl(), &[block]);
    let (code, report) = run(&bundle.0);
    assert_eq!(code, 3, "{report}");
    let line = merkle(&report);
    assert!(
        line.trim_start().starts_with("[gap]") && !line.contains("[ok]"),
        "a root not judged is not under [ok]: {line}"
    );

    let (code, report) = run(Path::new(CONFORMANCE));
    assert_eq!(code, 0, "{report}");
    let line = merkle(&report);
    assert!(
        line.trim_start().starts_with("[ok]"),
        "control: blocks that hold every slot keep [ok]: {line}"
    );
}

/// **Guarantee:** the README is up to date with spec 0.3 —
/// it gives no other version as the current one, and its table of exit codes
/// counts the sealed block with a slot no leaf holds under exit 3, which that
/// block gives.
#[test]
fn the_readme_gives_spec_0_3_as_current_and_its_exit_3_row_counts_the_sealed_block() {
    let readme = std::fs::read_to_string("README.md").expect("README.md");
    assert!(
        readme.contains("**version 0.3, draft**") && !readme.contains("spec 0.1"),
        "the README gives another spec version as the current one"
    );
    let row = readme
        .lines()
        .find(|l| l.starts_with("| `3` |"))
        .expect("the README's row for exit 3");
    assert!(
        row.contains("sealed block"),
        "the exit 3 row does not count a sealed block with a slot no leaf holds: {row}"
    );
}

/// **Control:** a sealed block whose every slot holds a leaf is judged: a
/// root that does not recompute is a discrepancy, exit 1; an honest one
/// passes, exit 0.
#[test]
fn a_full_sealed_block_has_its_root_judged() {
    let mut chain = Chain::new();
    for n in 1..=4 {
        chain.event("test.event", json!({ "n": n }));
    }
    let honest = Written::new(
        "full-block",
        &chain.events_jsonl(),
        &[chain.sealed(1, 1, 4, None)],
    );
    let (code, report) = run(&honest.0);
    assert_eq!(code, 0, "{report}");

    let mut wrong = chain.sealed(1, 1, 4, None);
    wrong["merkle_root"] = json!("a".repeat(64));
    let altered = Written::new("full-block-root", &chain.events_jsonl(), &[wrong]);
    let (code, report) = run(&altered.0);
    assert_eq!(code, 1, "{report}");
}

/// **Guarantee:** the two records of what became of an allowed action's
/// request are leaves as any other: a bundle that carries them verifies, and
/// one where what a record says was changed does not.
#[test]
fn the_records_of_what_became_of_a_request_are_leaves_as_any_other() {
    let mut chain = Chain::new();
    chain.event("test.event", json!({ "n": 1 }));
    chain.event(
        "proxy.action_not_sent",
        json!({ "action_chain_version": 1, "reason": "not_delivered" }),
    );
    chain.event(
        "proxy.upstream_delivery_indeterminate",
        json!({
            "action_chain_version": 1,
            "action_id": null,
            "server": "a",
            "method": "tools/list",
            "tool": null,
            "delivery": "indeterminate",
            "reason": "message_too_large",
        }),
    );
    let events = chain.events_jsonl();
    let honest = Written::new("request-records", &events, &[]);
    let (code, report) = run(&honest.0);
    assert_eq!(code, 0, "{report}");

    for (said, instead) in [
        ("not_delivered", "held_back"),
        ("message_too_large", "message_too_small"),
    ] {
        let changed = events.replace(said, instead);
        assert_ne!(changed, events, "premise: a record says {said}");
        let altered = Written::new(&format!("request-records-{said}"), &changed, &[]);
        let (code, report) = run(&altered.0);
        assert_eq!(code, 1, "{said} read as {instead}: {report}");
    }
}

// ── Claims, by the rule 0.2 writes ───────────────────────────────────────

/// A claim of `slot` with `stamp`, as a `proxy.chain_gap` payload names a
/// dropped leaf.
fn claim(slot: i64, stamp: &str, extra: Value) -> Value {
    let mut drop = json!({ "chain_version": slot, "stamp_hash": stamp });
    if let (Some(drop), Some(extra)) = (drop.as_object_mut(), extra.as_object()) {
        for (k, v) in extra {
            drop.insert(k.clone(), v.clone());
        }
    }
    json!({ "insert_failed_non_buffered": { "drops": [drop] } })
}

/// **Guarantee:** claims are read by the rule spec 0.2 writes: a claim's
/// carrier is above the slot it explains. A claim carried by a
/// leaf below the slot it names is read as nothing: it locates no leaf.
///
/// Control half: the same claim carried above the slot locates the leaf
/// after it, which is not chained onto the stamp the claim states.
#[test]
fn a_claim_whose_carrier_is_below_the_slot_it_names_is_not_read() {
    let wrong = "f".repeat(64);

    // The carrier at 2, the slot it names at 3.
    let mut below = Chain::new();
    below.event("test.event", json!({ "n": 1 }));
    below.event("proxy.chain_gap", claim(3, &wrong, json!({})));
    below.lost();
    below.event("test.event", json!({ "n": 4 }));
    below.event("test.event", json!({ "n": 5 }));
    let bundle = Written::new("claim-below", &below.events_jsonl(), &[]);
    let r = bundle.report();
    assert_eq!(
        r.outcome(),
        Outcome::Gaps,
        "premise: one gap and nothing else"
    );
    assert!(
        r.located.is_empty(),
        "a claim carried below the slot it names must not be read: located {:?}",
        r.located
    );

    // The carrier at 5, above the slot it names.
    let mut above = Chain::new();
    above.event("test.event", json!({ "n": 1 }));
    above.event("test.event", json!({ "n": 2 }));
    above.lost();
    above.event("test.event", json!({ "n": 4 }));
    above.event("proxy.chain_gap", claim(3, &wrong, json!({})));
    let bundle = Written::new("claim-above", &above.events_jsonl(), &[]);
    assert_eq!(
        bundle.report().located,
        [4],
        "control: a claim carried above its slot is read"
    );
}

/// **Guarantee:** spec 0.2 holds a claim to no rule on its dates. A claim
/// whose dates fall in any order relative to its carrier and its neighbours
/// is read the same: here it states an `attempted_at` after its carrier's
/// timestamp, and still locates the leaf after its slot.
#[test]
fn a_claim_is_read_whatever_its_dates() {
    let wrong = "f".repeat(64);
    let mut chain = Chain::new();
    chain.event("test.event", json!({ "n": 1 }));
    chain.event("test.event", json!({ "n": 2 }));
    chain.lost();
    chain.event("test.event", json!({ "n": 4 }));
    chain.event(
        "proxy.chain_gap",
        claim(3, &wrong, json!({ "attempted_at": "2030-01-01T00:00:00Z" })),
    );
    let bundle = Written::new("claim-dates", &chain.events_jsonl(), &[]);
    assert_eq!(bundle.report().located, [4]);
}

/// **Guarantee (spec §9.3):** a `prev_hash` that is null reads as absent —
/// a claim with `prev_hash: null` in a `proxy.chain_gap` leaf
/// that recomputes is still its slot's witness, as the same claim without
/// the field: it locates the leaf after its slot, which is not chained onto
/// its stamp.
///
/// Control half: with `prev_hash: 42`, a value that is neither null nor a
/// string, the claim claims nothing, and locates nothing.
#[test]
fn a_claim_whose_prev_hash_is_null_is_read_as_one_without_it() {
    let located = |tag: &str, extra: Value| {
        let mut chain = Chain::new();
        chain.event("test.event", json!({ "n": 1 }));
        chain.event("test.event", json!({ "n": 2 }));
        chain.lost();
        chain.event("test.event", json!({ "n": 4 }));
        chain.event("proxy.chain_gap", claim(3, &"f".repeat(64), extra));
        let bundle = Written::new(tag, &chain.events_jsonl(), &[]);
        bundle.report().located
    };
    let absent = located("prev-absent", json!({}));
    assert_eq!(absent, [4], "premise: the claim without prev_hash is read");
    assert_eq!(
        located("prev-null", json!({ "prev_hash": null })),
        absent,
        "a null prev_hash reads as absent"
    );
    assert!(
        located("prev-number", json!({ "prev_hash": 42 })).is_empty(),
        "control: a prev_hash that is no string claims nothing"
    );
}

/// **Guarantee, the edge of the rule:** a claim's carrier is above the slot
/// it explains, so a claim naming its carrier's own slot is no claim. It is not
/// read, so it is not counted among the claims that state no `prev_hash`.
///
/// Control half: the same claim, without `prev_hash`, naming a slot below
/// its carrier is read and counted.
#[test]
fn a_claim_of_its_own_carriers_slot_is_not_read() {
    let mut own = Chain::new();
    own.event("test.event", json!({ "n": 1 }));
    own.event("proxy.chain_gap", claim(2, &"f".repeat(64), json!({})));
    own.event("test.event", json!({ "n": 3 }));
    let bundle = Written::new("claim-own-slot", &own.events_jsonl(), &[]);
    let r = bundle.report();
    assert!(
        r.claim_notes.is_empty(),
        "a claim of its carrier's own slot must not be read: {:?}",
        r.claim_notes
    );

    let mut below = Chain::new();
    below.event("test.event", json!({ "n": 1 }));
    below.event("proxy.chain_gap", claim(1, &"f".repeat(64), json!({})));
    below.event("test.event", json!({ "n": 3 }));
    let bundle = Written::new("claim-slot-below", &below.events_jsonl(), &[]);
    let r = bundle.report();
    assert!(
        r.claim_notes
            .iter()
            .any(|n| n.starts_with("1 claim(s) of a slot state no prev_hash")),
        "control: a claim of a slot below its carrier is read: {:?}",
        r.claim_notes
    );
}

// ── An action row that holds no leaf ─────────────────────────────────────

/// **Decision added while implementing (P6: a missing datum closes rather
/// than passes):** "pylae-verify takes as a discrepancy (FAILED, exit 1) a
/// row of `actions.jsonl` that holds no leaf, and names it." The producer
/// never writes one: outside the chain, §9 admits only the rows whose only
/// leaf is their response.
///
/// A valid bundle, the conformance one, with an action row added that has
/// neither `chain_version` nor `response_chain_version`, its manifest
/// recomputed. Control half: the conformance bundle's own row whose only leaf
/// is its response is no discrepancy.
#[test]
fn an_action_row_that_holds_no_leaf_is_a_named_discrepancy() {
    let rows: Vec<Value> = std::fs::read_to_string(format!("{CONFORMANCE}/actions.jsonl"))
        .expect("read actions.jsonl")
        .lines()
        .map(|l| serde_json::from_str(l).expect("a row"))
        .collect();
    assert!(
        rows.iter()
            .any(|r| r["chain_version"].is_null() && !r["response_chain_version"].is_null()),
        "premise: the conformance bundle holds a row whose only leaf is its response"
    );
    let (code, report) = run(Path::new(CONFORMANCE));
    assert_eq!(
        code, 0,
        "control: a row whose only leaf is its response is no discrepancy\n{report}"
    );

    let dir = Copy::of(CONFORMANCE, "action-without-a-leaf");
    let mut orphan = rows
        .iter()
        .find(|r| !r["chain_version"].is_null() && r["response_chain_version"].is_null())
        .expect("premise: a plain action row to copy")
        .clone();
    let id = "01a1d94a-0000-7000-8000-00000000beef";
    orphan["id"] = json!(id);
    for field in [
        "chain_version",
        "chain_hash",
        "response_chain_version",
        "response_chain_hash",
        "response_raw_hash",
        "response_truncated",
        "response_original_size",
        "response_chain_timestamp",
        "redacted_marker_hash",
    ] {
        orphan[field] = Value::Null;
    }
    orphan["snapshot_hash"] = json!("");
    let path = dir.0.join("actions.jsonl");
    let mut text = std::fs::read_to_string(&path).expect("read actions.jsonl");
    text.push_str(&format!("{orphan}\n"));
    std::fs::write(&path, &text).expect("write actions.jsonl");
    dir.refix_manifest("actions.jsonl");

    let (code, report) = run(&dir.0);
    assert_eq!(
        code, 1,
        "an action row that holds no leaf is a discrepancy\n{report}"
    );
    assert!(
        report.contains(id),
        "the report names the row by its id\n{report}"
    );
}

// ── An erased row that keeps response_hash ───────────────────────────────

/// **Guarantee:** an erased row that keeps `response_hash` is a note if
/// the bundle was exported by a version before 0.2.5, and a failure in every
/// other case.
#[test]
fn an_erased_row_keeping_response_hash_is_a_note_before_0_2_5_and_fails_otherwise() {
    let cases: [(&str, bool); 9] = [
        ("0.2.1", false),
        ("0.2.2", false),
        ("0.2.3", false),
        ("0.2.4", false),
        ("0.2.4-rc.1", false),
        ("0.2.5", true),
        ("0.2.5-dev", true),
        ("0.3.0", true),
        ("not a version", true),
    ];
    let mut wrong = Vec::new();
    for (n, (exporter, fails)) in cases.into_iter().enumerate() {
        let dir = Copy::of(DEMO, &format!("response-hash-{n}"));
        let path = dir.0.join("actions.jsonl");
        let mut id = None;
        let text: String = std::fs::read_to_string(&path)
            .expect("read actions.jsonl")
            .lines()
            .map(|l| {
                let mut v: Value = serde_json::from_str(l).expect("a row");
                if id.is_none() && !v["redacted_marker_hash"].is_null() {
                    id = v["id"].as_str().map(str::to_string);
                    v["response_hash"] = json!("ab".repeat(32));
                }
                format!("{v}\n")
            })
            .collect();
        assert!(id.is_some(), "premise: the demo bundle erased an action");
        std::fs::write(&path, &text).expect("write actions.jsonl");
        dir.refix_manifest("actions.jsonl");
        dir.set_exporter(exporter);

        let (code, report) = run(&dir.0);
        let failed = code == 1 && report.contains("response_hash") && report.contains("[FAIL]");
        let noted = code == 0 && report.contains("[note]") && report.contains("response_hash");
        let as_wanted = if fails { failed } else { noted };
        if !as_wanted {
            wrong.push(format!(
                "exported by {exporter}: want {}, got exit {code}",
                if fails { "FAIL" } else { "a note" }
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

// ── The fixtures ─────────────────────────────────────────────────────────

/// The nine types 0.2 adds to the list of signed types.
const NEWLY_SIGNED: [&str; 9] = [
    "actions.retention_backlog",
    "chain.audit_completed",
    "chain.finding_observed",
    "escalation.approval_attempts_limited",
    "policy.changed",
    "policy.engine_behind",
    "policy.engine_caught_up",
    "proxy.response_leaf_withheld",
    "storage.log_truncation_receipt",
];

/// **Guarantee:** a bundle that carries a leaf of each type spec 0.2 adds to
/// the signed list, `chain.finding_observed` included, verifies: the
/// conformance bundle.
#[test]
fn the_conformance_bundle_carries_a_leaf_of_every_newly_signed_type_and_verifies() {
    let b = Bundle::load(Path::new(CONFORMANCE)).expect("the conformance bundle loads");
    let missing: Vec<&str> = NEWLY_SIGNED
        .iter()
        .copied()
        .filter(|ty| {
            !b.events
                .iter()
                .any(|e| e.event_type == *ty && e.chain_hash.is_some())
        })
        .collect();
    assert!(
        missing.is_empty(),
        "the conformance bundle carries no leaf of: {missing:?}"
    );
    let (code, report) = run(Path::new(CONFORMANCE));
    assert_eq!(code, 0, "{report}");
}

/// **Guarantee:** the frozen demo (`tests/fixtures/demo-bundle`, exported
/// by 0.2.1) still verifies, and stays the 0.2.1 export, not one regenerated
/// over it.
#[test]
fn the_frozen_demo_is_still_the_0_2_1_export_and_still_verifies() {
    let b = Bundle::load(Path::new(DEMO)).expect("the demo loads");
    assert_eq!(b.identity.tool_version, "0.2.1");
    assert_eq!(b.manifest.tool_version, "0.2.1");
    let (code, report) = run(Path::new(DEMO));
    assert_eq!(code, 0, "{report}");
}

/// A fixture copy in a temp directory, removed on drop.
struct Copy(PathBuf);

impl Copy {
    fn of(src: &str, tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "pylae-verify-spec-0-2-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        for e in std::fs::read_dir(src).expect("read fixture") {
            let e = e.expect("entry");
            std::fs::copy(e.path(), dir.join(e.file_name())).expect("copy");
        }
        Self(dir)
    }

    fn manifest(&self) -> Value {
        serde_json::from_str(
            &std::fs::read_to_string(self.0.join("MANIFEST.json")).expect("read MANIFEST"),
        )
        .expect("parse MANIFEST")
    }

    fn refix_manifest(&self, name: &str) {
        let bytes = std::fs::read(self.0.join(name)).expect("read edited file");
        let mut m = self.manifest();
        let entry = m["files"]
            .as_array_mut()
            .expect("files")
            .iter_mut()
            .find(|e| e["name"] == name)
            .expect("entry");
        entry["sha256"] = sha256_hex(&bytes).into();
        entry["bytes"] = (bytes.len() as u64).into();
        std::fs::write(self.0.join("MANIFEST.json"), m.to_string()).expect("write MANIFEST");
    }

    /// The version that exported the bundle, as both of its records say it.
    fn set_exporter(&self, version: &str) {
        let path = self.0.join("identity.json");
        let mut identity: Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read identity"))
                .expect("parse identity");
        identity["tool_version"] = version.into();
        std::fs::write(&path, identity.to_string()).expect("write identity");
        self.refix_manifest("identity.json");
        let mut m = self.manifest();
        m["tool_version"] = version.into();
        std::fs::write(self.0.join("MANIFEST.json"), m.to_string()).expect("write MANIFEST");
    }
}

impl Drop for Copy {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
