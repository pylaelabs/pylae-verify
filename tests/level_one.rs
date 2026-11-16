//! Level 1 over bundles built here, leaf by leaf: the shapes the producer's
//! fixtures do not carry — a gap, a claim for it, a value outside the domain,
//! an event row without its uid, a number token a careless parser misreads —
//! each with the outcome it must give.
//!
//! Every leaf is an event leaf, chained onto the stamp of the slot before it:
//! the leaf the bundle carries, or the one it lost. That is what a producer
//! does, and it is what lets a claim state the stamp of a lost slot.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;

use pylae_verify::bundle::Bundle;
use pylae_verify::canonical::{canonical_value_hash, sha256_hex};
use pylae_verify::chain::{block_root, genesis_hash, normalize_timestamp, EventLeaf};
use pylae_verify::verify::{self, Outcome, Report, DOMAIN_MAX};
use serde_json::{json, Value};

const FINGERPRINT: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const TIMESTAMP: &str = "2026-01-01T00:00:00Z";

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

    /// The stamp of `slot`, carried or lost.
    fn stamp(&self, slot: i64) -> String {
        self.stamps[&slot].clone()
    }

    /// The hash an event leaf at `slot` gets, chained onto `prev`.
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

    /// Stamp the next slot with an event, and carry it in the bundle.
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

    /// Stamp the next slot with an event the bundle will not carry: a leaf
    /// stamped and lost.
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

    /// A `proxy.chain_gap` payload claiming `slot` with `stamp`, chained onto
    /// `prev` when one is given.
    fn claim(slot: i64, stamp: &str, prev: Option<&str>) -> Value {
        let mut drop = json!({ "chain_version": slot, "stamp_hash": stamp });
        if let Some(prev) = prev {
            drop["prev_hash"] = prev.into();
        }
        json!({ "insert_failed_non_buffered": { "drops": [drop] } })
    }

    fn events_jsonl(&self) -> String {
        self.rows.iter().map(|r| format!("{r}\n")).collect()
    }
}

/// A bundle directory written from `events.jsonl` text and block rows, with
/// its manifest; removed on drop.
struct Written(PathBuf);

impl Written {
    fn new(tag: &str, events: &str, blocks: &[Value]) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "pylae-verify-level-one-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create the bundle directory");
        // The sealed frontier as the producer records it: the highest last
        // slot of a block whose header is in the domain, 0 with none.
        let frontier = blocks
            .iter()
            .filter(|b| {
                let (n, first, last) = (
                    b["block_number"].as_i64(),
                    b["first_chain_version"].as_i64(),
                    b["last_chain_version"].as_i64(),
                );
                matches!((n, first, last), (Some(n), Some(f), Some(l))
                    if (1..=DOMAIN_MAX).contains(&n) && f >= 1 && l <= DOMAIN_MAX && f <= l)
            })
            .filter_map(|b| b["last_chain_version"].as_i64())
            .max()
            .unwrap_or(0);
        let blocks: String = blocks.iter().map(|b| format!("{b}\n")).collect();
        let identity = json!({
            "stored_seed_fingerprint": FINGERPRINT,
            "instance_id": null,
            "last_sealed_version": frontier,
            "tool_version": "0.2.2",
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
        let manifest = json!({ "files": entries, "tool_version": "0.2.2" });
        std::fs::write(dir.join("MANIFEST.json"), manifest.to_string()).expect("write MANIFEST");
        Self(dir)
    }

    fn report(&self) -> Report {
        verify::verify(&Bundle::load(&self.0).expect("the bundle loads"))
    }

    /// The binary's exit code and report.
    fn run(&self) -> (i32, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_pylae-verify"))
            .arg(&self.0)
            .output()
            .expect("run pylae-verify");
        (
            out.status.code().expect("exit code"),
            String::from_utf8(out.stdout).expect("utf-8 report"),
        )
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

/// Events at 1 and 2, the leaf at 3 lost, events at 4 and 5.
fn with_a_gap_at_three() -> Chain {
    let mut chain = Chain::new();
    chain.event("test.event", json!({ "n": 1 }));
    chain.event("test.event", json!({ "n": 2 }));
    chain.lost();
    chain.event("test.event", json!({ "n": 4 }));
    chain.event("test.event", json!({ "n": 5 }));
    chain
}

// ── a gap is neither passed nor failed ─────────────────────────────────────

/// **Promise:** a bundle whose only problem is a slot no leaf holds reads
/// as GAPS — exit 3 — never as OK and never as FAILED or not intact: at
/// Level 1 the slot is a gap (spec §10), and only Level 2 can say whether
/// something explains it.
///
/// **Kill mutations:** count a gap as a discrepancy; let a gap pass.
#[test]
fn a_bundle_whose_only_problem_is_a_gap_reads_as_gaps() {
    let chain = with_a_gap_at_three();
    let bundle = Written::new("gap", &chain.events_jsonl(), &[]);

    let r = bundle.report();
    assert_eq!(r.outcome(), Outcome::Gaps, "{:?}", r.linkage_gaps);
    assert!(!r.structural_passed());
    assert_eq!(r.discrepancies(), 0);
    assert_eq!(r.linkage_gaps, ["chain_version 4: no predecessor at 3"]);

    let (code, report) = bundle.run();
    assert_eq!(code, 3, "{report}");
    assert!(result_line(&report).starts_with("RESULT: GAPS"), "{report}");
    assert!(
        !report.contains("[FAIL]") && !report.contains("not intact"),
        "a gap is not a discrepancy:\n{report}"
    );
    assert!(
        report.contains("  [gap]  chain linkage") && report.contains("  [gap]  leaf recomputation"),
        "{report}"
    );
}

/// **Promise:** a gap beside a discrepancy is FAILED, and counts only the
/// discrepancy.
///
/// **Kill mutation:** count the gap and the leaf after it as discrepancies.
#[test]
fn a_gap_beside_a_discrepancy_is_failed_and_counts_only_the_discrepancy() {
    let mut chain = with_a_gap_at_three();
    chain.rows[1]["details"]["n"] = json!(20);
    let bundle = Written::new("gap-and-edit", &chain.events_jsonl(), &[]);

    let r = bundle.report();
    assert_eq!(r.outcome(), Outcome::Failed);
    let (code, report) = bundle.run();
    assert_eq!(code, 1, "{report}");
    assert_eq!(
        result_line(&report),
        "RESULT: FAILED — 1 discrepancy(ies) found. This bundle is not intact."
    );
}

// ── Level 1's MAY: a claim locates, and passes nothing ─────────────────────

/// A gap at 3, and a `proxy.chain_gap` leaf at 5 claiming slot 3 with the
/// payload `claim` builds from the real stamps.
fn claimed(tag: &str, claim: impl Fn(&Chain) -> Value) -> (Written, Chain) {
    let mut chain = Chain::new();
    chain.event("test.event", json!({ "n": 1 }));
    chain.event("test.event", json!({ "n": 2 }));
    chain.lost();
    chain.event("test.event", json!({ "n": 4 }));
    let details = claim(&chain);
    chain.event("proxy.chain_gap", details);
    let bundle = Written::new(tag, &chain.events_jsonl(), &[]);
    (bundle, chain)
}

/// **Promise:** the values a claim states for a slot the bundle lacks hold
/// the leaves beside it — the leaf before to the claim's `prev_hash`, the
/// leaf after recomputed against its stamp — and a leaf that is not what
/// the claim says is located. The slot stays a gap either way: the claim is
/// not verified at Level 1, so it never passes the bundle (spec §10).
///
/// **Kill mutations:** drop the MAY; hold the leaf after to the wrong stamp;
/// let a claim that holds pass the gap.
#[test]
fn a_claim_locates_the_leaves_beside_its_slot_and_passes_nothing() {
    let (honest, _) = claimed("claim-honest", |c| {
        Chain::claim(3, &c.stamp(3), Some(&c.stamp(2)))
    });
    let r = honest.report();
    assert!(r.located.is_empty(), "{:?}", r.located);
    assert_eq!(r.outcome(), Outcome::Gaps, "a claim never passes a gap");

    let (wrong_stamp, _) = claimed("claim-stamp", |c| {
        Chain::claim(3, &"f".repeat(64), Some(&c.stamp(2)))
    });
    let r = wrong_stamp.report();
    assert_eq!(
        r.located,
        [4],
        "the leaf after is not chained onto that stamp"
    );
    assert_eq!(r.outcome(), Outcome::Gaps, "and a claim never fails one");
    let (code, report) = wrong_stamp.run();
    assert_eq!(code, 3, "{report}");
    assert!(
        report.contains("  [note] leaves next to a slot no leaf holds that the values a claim states for the slot locate: 4"),
        "{report}"
    );

    let (wrong_prev, _) = claimed("claim-prev", |c| {
        Chain::claim(3, &c.stamp(3), Some(&"e".repeat(64)))
    });
    assert_eq!(
        wrong_prev.report().located,
        [2],
        "the leaf before is not that hash"
    );
}

/// **Promise:** only a claim read from a leaf that recomputes counts: a
/// claim in a leaf the walk found altered locates nothing.
///
/// **Kill mutation:** read claims from every `proxy.chain_gap` row.
#[test]
fn a_claim_in_a_leaf_that_does_not_recompute_locates_nothing() {
    let (bundle, chain) = claimed("claim-altered", |c| {
        Chain::claim(3, &"f".repeat(64), Some(&c.stamp(2)))
    });
    let mut rows = chain.rows.clone();
    rows[3]["details"]["edited_after_export"] = json!(true);
    let edited: String = rows.iter().map(|r| format!("{r}\n")).collect();
    drop(bundle);
    let bundle = Written::new("claim-altered-2", &edited, &[]);

    let r = bundle.report();
    assert!(
        r.leaf_mismatches
            .iter()
            .any(|m| m.starts_with("chain_version 5 ")),
        "premise: the claim's own leaf does not recompute: {:?}",
        r.leaf_mismatches
    );
    assert!(r.located.is_empty(), "{:?}", r.located);
}

/// **Promise:** two claims that state one slot two ways locate nothing,
/// whichever is read first (spec §9.3 forbids choosing one by the order).
///
/// **Kill mutation:** keep the first claim read.
#[test]
fn two_claims_stating_a_slot_two_ways_locate_nothing() {
    let mut chain = Chain::new();
    chain.event("test.event", json!({ "n": 1 }));
    chain.event("test.event", json!({ "n": 2 }));
    chain.lost();
    chain.event("test.event", json!({ "n": 4 }));
    // The wrong one first: a reader that kept the first would locate 4.
    let wrong = Chain::claim(3, &"f".repeat(64), Some(&chain.stamp(2)));
    let right = Chain::claim(3, &chain.stamp(3), Some(&chain.stamp(2)));
    chain.event("proxy.chain_gap", wrong);
    chain.event("proxy.chain_gap", right);
    let bundle = Written::new("claims-disputed", &chain.events_jsonl(), &[]);

    assert!(bundle.report().located.is_empty());
}

/// **Promise:** a claim that states no `prev_hash`, as producers wrote them
/// before product version 0.2.2, is annotated and not rejected: the leaf after its slot
/// is still held to its stamp, and the leaf before is held to nothing.
///
/// **Kill mutations:** reject such a claim; leave it unannotated.
#[test]
fn a_claim_without_a_prev_hash_is_annotated_and_still_holds_the_leaf_after() {
    let (bundle, _) = claimed("claim-old", |_| Chain::claim(3, &"f".repeat(64), None));

    let r = bundle.report();
    assert_eq!(r.located, [4]);
    assert!(
        r.claim_notes
            .iter()
            .any(|n| n.starts_with("1 claim(s) of a slot state no prev_hash")),
        "{:?}",
        r.claim_notes
    );
}

/// **Promise:** a claim whose stamp the next slot's claim chains onto
/// another way names nothing: two records disagree over that stamp, and
/// nothing tells which is right (spec §9.3).
///
/// **Kill mutation:** keep a claim the next one contradicts.
#[test]
fn a_claim_the_next_slot_s_claim_contradicts_locates_nothing() {
    let mut chain = Chain::new();
    chain.event("test.event", json!({ "n": 1 }));
    chain.event("test.event", json!({ "n": 2 }));
    chain.lost();
    chain.lost();
    chain.event("test.event", json!({ "n": 5 }));
    // Slot 3's claim states a prev_hash the leaf at 2 is not: kept, it
    // would locate 2. Slot 4's claim chains onto another stamp than 3's.
    let drops = json!([
        { "chain_version": 3, "stamp_hash": chain.stamp(3), "prev_hash": "e".repeat(64) },
        { "chain_version": 4, "stamp_hash": chain.stamp(4), "prev_hash": "c".repeat(64) },
    ]);
    chain.event(
        "proxy.chain_gap",
        json!({ "insert_failed_non_buffered": { "drops": drops } }),
    );
    let bundle = Written::new("claims-chained", &chain.events_jsonl(), &[]);

    let r = bundle.report();
    assert!(r.located.is_empty(), "{:?}", r.located);
    assert_eq!(r.outcome(), Outcome::Gaps);
}

// ── The domain ──────────────────────────────────────────────────────────────

/// **Promise:** a slot, a block number or a range outside 1 to 2^53 − 1 is
/// reported and is never used as a bound or in arithmetic: no panic, no
/// unreadable bundle, and a header's negative count is a block the report
/// names.
///
/// **Kill mutations:** index a slot outside the domain; read a header
/// outside it; take a claim outside it.
#[test]
fn values_outside_the_domain_are_reported_and_read_as_nothing() {
    let mut chain = Chain::new();
    chain.event("test.event", json!({ "n": 1 }));
    let claim = Chain::claim(i64::MIN, &"f".repeat(64), Some(&"e".repeat(64)));
    chain.event("proxy.chain_gap", claim);
    let mut text = chain.events_jsonl();
    for slot in [0, -1, i64::MIN, DOMAIN_MAX + 1, i64::MAX] {
        text.push_str(&format!(
            "{}\n",
            json!({
                "id": format!("planted-{slot}"),
                "event_type": "test.event",
                "timestamp": TIMESTAMP,
                "details": {},
                "chain_version": slot,
                "chain_hash": "a".repeat(64),
                "event_uid": "planted",
            })
        ));
    }
    let header = |number: i64, first: i64, last: i64, count: i64| {
        json!({
            "block_number": number,
            "merkle_root": "b".repeat(64),
            "prev_block_merkle": null,
            "actions_count": count,
            "first_chain_version": first,
            "last_chain_version": last,
            "last_chain_hash": "c".repeat(64),
        })
    };
    let blocks = [
        header(0, 1, 1, 1),
        header(i64::MIN, 1, 1, 1),
        header(2, 0, 1, 1),
        header(3, 1, DOMAIN_MAX + 1, 1),
        header(4, 2, 1, 1),
        header(5, 1, 2, -5),
    ];
    let bundle = Written::new("domain", &text, &blocks);

    let r = bundle.report();
    for slot in [0, -1, i64::MIN, DOMAIN_MAX + 1, i64::MAX] {
        assert!(
            r.leaf_mismatches.iter().any(
                |m| m.starts_with(&format!("chain_version {slot} (event): outside the domain"))
            ),
            "{slot}: {:?}",
            r.leaf_mismatches
        );
    }
    for number in [0, i64::MIN, 2, 3, 4] {
        assert!(
            r.block_problems.iter().any(|p| p.starts_with(&format!(
                "block {number}: its header holds a block number or a slot outside"
            ))),
            "{number}: {:?}",
            r.block_problems
        );
    }
    assert!(
        r.block_problems
            .iter()
            .any(|p| p == "block 5: its header claims -5 leaves over a range of 2 slot(s)"),
        "{:?}",
        r.block_problems
    );
    assert_eq!(r.outcome(), Outcome::Failed);
    let (code, _) = bundle.run();
    assert_eq!(code, 1, "a report, never an unreadable bundle");
}

/// **Promise:** a block's leaves are the rows its range holds, read by row:
/// a header claiming a range as wide as the domain costs what the bundle's
/// rows do, and its empty slots are named as one run.
///
/// **Kill mutation:** walk the range slot by slot.
#[test]
fn a_range_as_wide_as_the_domain_costs_what_its_rows_do() {
    let mut chain = Chain::new();
    chain.event("test.event", json!({ "n": 1 }));
    chain.event("test.event", json!({ "n": 2 }));
    let leaves = [chain.stamp(1), chain.stamp(2)];
    let refs: Vec<&str> = leaves.iter().map(String::as_str).collect();
    let block = json!({
        "block_number": 1,
        "merkle_root": block_root(&refs, 2).expect("a root"),
        "prev_block_merkle": null,
        "actions_count": 2,
        "first_chain_version": 1,
        "last_chain_version": DOMAIN_MAX,
        "last_chain_hash": chain.stamp(2),
    });
    let bundle = Written::new("wide", &chain.events_jsonl(), &[block]);
    let dir = bundle.0.clone();

    let (done, wait) = mpsc::channel();
    std::thread::spawn(move || {
        let r = verify::verify(&Bundle::load(&dir).expect("the bundle loads"));
        let _ = done.send(r.block_notes);
    });
    let notes = wait
        .recv_timeout(Duration::from_secs(30))
        .expect("a header's range is read by its rows, not slot by slot");
    // Spec §10: the block is a gap, named with its empty run, and its root
    // not judged.
    assert_eq!(
        notes,
        [format!(
            "block 1: slot(s) 3–{DOMAIN_MAX} in its range hold no leaf: the block is not \
             intact, and its root is not judged (spec §10)"
        )]
    );
}

// ── What a row carries ──────────────────────────────────────────────────────

/// **Promise:** an event row with a slot and no uid, or no hash, is a leaf
/// that does not recompute — the export writes them as `null` — never a
/// bundle that cannot be read; and the leaf after a row with no hash is not
/// a gap's: a row holds that slot.
///
/// **Kill mutations:** require both fields to parse; read the slot after a
/// hashless row as a gap.
#[test]
fn an_event_row_without_its_uid_or_hash_is_a_leaf_that_does_not_recompute() {
    let mut chain = Chain::new();
    for n in 1..=4 {
        chain.event("test.event", json!({ "n": n }));
    }
    chain.rows[1]["event_uid"] = Value::Null;
    chain.rows[2]["chain_hash"] = Value::Null;
    let bundle = Written::new("nulls", &chain.events_jsonl(), &[]);

    let r = bundle.report();
    assert!(
        r.leaf_mismatches
            .contains(&"chain_version 2 (event): missing event_uid".to_string())
            && r.leaf_mismatches
                .contains(&"chain_version 3 (event): missing chain_hash".to_string()),
        "{:?}",
        r.leaf_mismatches
    );
    assert!(r.linkage_gaps.is_empty(), "{:?}", r.linkage_gaps);
    assert!(
        r.leaves_not_recomputed
            .contains(&"chain_version 4 (event): the leaf at 3 has no chain_hash".to_string()),
        "{:?}",
        r.leaves_not_recomputed
    );
    let (code, _) = bundle.run();
    assert_eq!(code, 1);
}

/// **Promise:** a number token reads to the double it denotes. The token is
/// one of the third row of spec §2.1 — an integer past `u64`, encoded as
/// the nearest double — that a parser trading precision for speed reads one
/// unit off, and the leaf that commits it then would not recompute.
///
/// **Kill mutation:** read the bundle without `float_roundtrip`.
#[test]
fn a_number_token_reads_to_the_double_it_denotes() {
    const TOKEN: &str = "1246007794809315607680268";
    let exact: f64 = TOKEN.parse().expect("the nearest double");
    let details = json!({ "n": exact });
    let mut chain = Chain::new();
    chain.event("test.event", details);
    // The row as the producer writes it: the token, digit for digit.
    let text = chain
        .events_jsonl()
        .replace(&serde_json::to_string(&exact).expect("a double"), TOKEN);
    assert!(text.contains(TOKEN), "premise: the token is in the bundle");
    let bundle = Written::new("token", &text, &[]);

    let r = bundle.report();
    assert!(r.leaf_mismatches.is_empty(), "{:?}", r.leaf_mismatches);
    assert_eq!(r.outcome(), Outcome::Ok);
}

/// **Promise:** a block whose last slot two leaves hold is reported for the
/// collision, once: its `last_chain_hash` has no one leaf to be held to
/// (spec §7), so no second line says it does not match.
///
/// **Kill mutation:** hold the header to whichever leaf the index kept.
#[test]
fn a_last_slot_two_leaves_hold_is_reported_once() {
    let mut chain = Chain::new();
    chain.event("test.event", json!({ "n": 1 }));
    chain.event("test.event", json!({ "n": 2 }));
    let mut second = chain.rows[1].clone();
    second["id"] = json!("row-2-again");
    second["chain_hash"] = json!("d".repeat(64));
    let mut text = chain.events_jsonl();
    text.push_str(&format!("{second}\n"));
    let leaves = [chain.stamp(1), chain.stamp(2)];
    let refs: Vec<&str> = leaves.iter().map(String::as_str).collect();
    let block = json!({
        "block_number": 1,
        "merkle_root": block_root(&refs, 2).expect("a root"),
        "prev_block_merkle": null,
        "actions_count": 2,
        "first_chain_version": 1,
        "last_chain_version": 2,
        "last_chain_hash": chain.stamp(2),
    });
    let bundle = Written::new("doubled-last", &text, &[block]);

    let r = bundle.report();
    assert!(
        r.leaf_mismatches
            .contains(&"chain_version 2: duplicate leaf".to_string()),
        "{:?}",
        r.leaf_mismatches
    );
    assert!(
        !r.block_problems
            .iter()
            .any(|p| p.contains("last_chain_hash")),
        "{:?}",
        r.block_problems
    );
}
