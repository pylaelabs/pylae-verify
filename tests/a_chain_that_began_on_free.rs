//! Where a chain begins. The bundle of a deployment that began on Free and
//! moved to Pro declares its Pro fingerprint, and its first leaf links to the
//! genesis of the Free one: it verifies, and the report says so. No bundle
//! chooses its beginning: it is the fingerprint `identity.json` declares or,
//! when a `chain.identity_upgraded` of the chain records the move from Free to
//! that fingerprint, the Free fingerprint of the bundle's own `instance_id`.
//!
//! The bundles are built here leaf by leaf and read by the binary. The Free
//! fingerprint is derived here from the specification (§8), not by the
//! verifier's code, and held to the vector it publishes (§11.1).

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use pylae_verify::canonical::{canonical_params_hash, canonical_value_hash, sha256_hex};
use pylae_verify::chain::{block_root, genesis_hash, normalize_timestamp, ActionLeaf, EventLeaf};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const SPEC: &str = include_str!("../docs/EVIDENCE-FORMAT.md");
const TIMESTAMP: &str = "2026-01-01T00:00:00Z";
const UPGRADED: &str = "chain.identity_upgraded";

/// The deployment of most bundles here, and another one.
const INSTANCE: &str = "01a2b3c4-d5e6-7f80-9a1b-2c3d4e5f6071";
const OTHER_INSTANCE: &str = "01a2b3c4-d5e6-7f80-9a1b-2c3d4e5f6072";

/// What the genesis line says of a chain that began on Free, and of a record
/// of the move whose leaf was not recomputed.
const BEGAN_ON_FREE: &str = "began on Free";
const RECORD_NOT_RECOMPUTED: &str = "does not recompute";

// ── The Free fingerprint, from the specification ───────────────────────────

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for part in parts {
        h.update(part);
    }
    h.finalize().into()
}

/// HMAC-SHA256 with a key no longer than a block.
fn hmac(key: &[u8], message: &[u8]) -> [u8; 32] {
    let pad = |with: u8| {
        let mut block = [with; 64];
        for (b, k) in block.iter_mut().zip(key) {
            *b ^= k;
        }
        block
    };
    let inner = sha256(&[&pad(0x36), message]);
    sha256(&[&pad(0x5c), &inner])
}

/// §8: SHA-256 of HKDF-SHA256(salt "pylae:seed:v1", the id's 16 bytes, info "").
fn free_fingerprint(instance_id: &str) -> String {
    let id = hex::decode(instance_id.replace('-', "")).expect("a UUID");
    assert_eq!(id.len(), 16);
    let prk = hmac(b"pylae:seed:v1", &id);
    let seed = hmac(&prk, &[1]);
    hex::encode(sha256(&[&seed]))
}

/// A fingerprint no `instance_id` alone gives.
fn pro_fingerprint() -> String {
    "c5".repeat(32)
}

/// The value the vector of §11.1 publishes under `name`.
fn vector(name: &str) -> &'static str {
    let (_, section) = SPEC.split_once("\n### 11.1 ").expect("§11.1");
    section
        .lines()
        .find_map(|l| l.strip_prefix(name)?.split_whitespace().next())
        .unwrap_or_else(|| panic!("§11.1 publishes {name}"))
}

// ── A bundle, leaf by leaf ─────────────────────────────────────────────────

#[derive(Clone)]
struct Chain {
    genesis: String,
    /// The stamp of each slot, from slot 1, carried or lost.
    stamps: Vec<String>,
    actions: Vec<Value>,
    events: Vec<Value>,
    blocks: Vec<Value>,
    identity: Value,
}

impl Chain {
    /// A chain whose first leaf links to the genesis of `began`, in a bundle
    /// that declares `declared` and `instance_id`.
    fn new(began: &str, declared: &str, instance_id: &str) -> Self {
        Self {
            genesis: genesis_hash(began).expect("a genesis"),
            stamps: Vec::new(),
            actions: Vec::new(),
            events: Vec::new(),
            blocks: Vec::new(),
            identity: json!({
                "stored_seed_fingerprint": declared,
                "instance_id": instance_id,
                "last_sealed_version": 0,
                "tool_version": "synthetic",
            }),
        }
    }

    /// Begun under `began`, declared Pro.
    fn declared_pro(began: &str) -> Self {
        Self::new(began, &pro_fingerprint(), INSTANCE)
    }

    fn next(&self) -> i64 {
        self.stamps.len() as i64 + 1
    }

    fn prev(&self) -> String {
        self.stamps.last().unwrap_or(&self.genesis).clone()
    }

    fn event(&mut self, event_type: &str, details: Value) -> i64 {
        let slot = self.next();
        let stamp = EventLeaf {
            prev_hash: &self.prev(),
            chain_version: slot,
            event_uid: &format!("uid-{slot}"),
            event_type,
            timestamp: &normalize_timestamp(TIMESTAMP),
            details_canonical_hash: &canonical_value_hash(&details),
        }
        .hash();
        self.events.push(json!({
            "id": format!("row-{slot}"),
            "event_type": event_type,
            "timestamp": TIMESTAMP,
            "details": details,
            "chain_version": slot,
            "chain_hash": stamp,
            "event_uid": format!("uid-{slot}"),
            "signature": null,
        }));
        self.stamps.push(stamp);
        slot
    }

    fn action(&mut self) -> i64 {
        let slot = self.next();
        let params = json!({ "n": slot });
        let stamp = ActionLeaf {
            prev_hash: &self.prev(),
            chain_version: slot,
            agent_id: "agent",
            method: "tools/call",
            tool_name: Some("write_file"),
            params_hash: &canonical_params_hash(Some(&params)),
            decision: "block",
            decision_source: Some("policy"),
            policy_id: None,
            server_id: "server",
            timestamp: &normalize_timestamp(TIMESTAMP),
            snapshot_hash: "",
            request_params_truncated: false,
            request_params_original_size: 0,
        }
        .hash();
        self.actions.push(json!({
            "id": format!("00000000-0000-7000-8000-{slot:012}"),
            "chain_version": slot,
            "agent_id": "agent",
            "method": "tools/call",
            "tool_name": "write_file",
            "request_params": params,
            "decision": "block",
            "decision_source": "policy",
            "policy_id": null,
            "server_id": "server",
            "timestamp": TIMESTAMP,
            "snapshot_hash": "",
            "chain_hash": stamp,
        }));
        self.stamps.push(stamp);
        slot
    }

    /// Two leaves of traffic: an event and an action.
    fn traffic(&mut self) -> &mut Self {
        self.event("test.event", json!({}));
        self.action();
        self
    }

    fn upgrade(&mut self, old: &str, new: &str) -> &mut Self {
        self.event(UPGRADED, moved(old, new));
        self
    }

    /// Seal every slot no block holds in the next block.
    fn seal(&mut self) -> &mut Self {
        let first = self
            .blocks
            .last()
            .map_or(1, |b| b["last_chain_version"].as_i64().expect("a slot") + 1);
        let last = self.next() - 1;
        let stamps: Vec<&str> = self.stamps[first as usize - 1..]
            .iter()
            .map(String::as_str)
            .collect();
        let prev = self
            .blocks
            .last()
            .map_or(Value::Null, |b| b["merkle_root"].clone());
        self.blocks.push(json!({
            "block_number": self.blocks.len() + 1,
            "merkle_root": block_root(&stamps, stamps.len() as u64).expect("a root"),
            "prev_block_merkle": prev,
            "actions_count": stamps.len(),
            "first_chain_version": first,
            "last_chain_version": last,
            "last_chain_hash": self.stamps[last as usize - 1],
        }));
        self.identity["last_sealed_version"] = last.into();
        self
    }

    /// The leaf at `slot` is lost: the bundle does not carry it.
    fn lose(&mut self, slot: i64) -> &mut Self {
        self.events.retain(|e| e["chain_version"] != slot);
        self.actions.retain(|a| a["chain_version"] != slot);
        self
    }

    /// The row of the first record of the move.
    fn record(&mut self) -> &mut Value {
        self.events
            .iter_mut()
            .find(|e| e["event_type"] == UPGRADED)
            .expect("a record of the move")
    }

    fn write(&self) -> Written {
        static WRITTEN: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "pylae-verify-began-{}-{}",
            std::process::id(),
            WRITTEN.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create the bundle directory");
        let lines = |rows: &[Value]| -> String { rows.iter().map(|r| format!("{r}\n")).collect() };
        let files = [
            ("blocks.jsonl", lines(&self.blocks)),
            ("actions.jsonl", lines(&self.actions)),
            ("events.jsonl", lines(&self.events)),
            ("snapshots.jsonl", String::new()),
            ("erasures.jsonl", String::new()),
            ("config_archive.jsonl", String::new()),
            ("identity.json", self.identity.to_string()),
            ("REPORT.md", "synthetic\n".to_string()),
        ];
        let mut entries = Vec::new();
        for (name, content) in files {
            std::fs::write(dir.join(name), &content).expect("write a bundle file");
            entries.push(json!({
                "name": name,
                "sha256": sha256_hex(content.as_bytes()),
                "bytes": content.len(),
            }));
        }
        let manifest = json!({ "files": entries, "tool_version": "synthetic" });
        std::fs::write(dir.join("MANIFEST.json"), manifest.to_string()).expect("write MANIFEST");
        Written(dir)
    }

    fn run(&self) -> Ran {
        run(&[&self.write().0])
    }
}

/// An event a bundle carries: its type and its payload.
type Record<'a> = (&'a str, Value);

/// The payload of a record of the move, as the producer writes it.
fn moved(old: &str, new: &str) -> Value {
    json!({
        "old_fingerprint": old,
        "new_fingerprint": new,
        "tier_from": "free",
        "tier_to": "pro",
        "organization": null,
    })
}

/// A deployment that began on Free, moved to Pro at slot 3 and went on.
fn upgraded() -> Chain {
    let free = free_fingerprint(INSTANCE);
    let mut c = Chain::declared_pro(&free);
    c.traffic().upgrade(&free, &pro_fingerprint()).seal();
    c.traffic().seal();
    c
}

struct Written(PathBuf);

impl Drop for Written {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ── What the binary says ───────────────────────────────────────────────────

struct Ran {
    code: Option<i32>,
    out: String,
}

fn run(args: &[&Path]) -> Ran {
    let out = Command::new(env!("CARGO_BIN_EXE_pylae-verify"))
        .args(args)
        .output()
        .expect("run pylae-verify");
    Ran {
        code: out.status.code(),
        out: String::from_utf8_lossy(&out.stdout).into_owned()
            + &String::from_utf8_lossy(&out.stderr),
    }
}

impl Ran {
    /// The verdict and the exit code.
    #[track_caller]
    fn concludes(&self, code: i32, result: &str, case: &str) -> &Self {
        assert_eq!(self.code, Some(code), "{case}:\n{}", self.out);
        assert!(
            self.out.contains(&format!("\nRESULT: {result}")),
            "{case}:\n{}",
            self.out
        );
        self
    }

    /// Not intact, and because the first leaf does not link to the genesis.
    #[track_caller]
    fn begins_elsewhere(&self, case: &str) -> &Self {
        self.concludes(1, "FAILED", case);
        assert!(
            self.out
                .contains("- chain_version 1 (event): recomputed hash != stored"),
            "{case}: the first leaf is the finding:\n{}",
            self.out
        );
        self
    }

    fn genesis(&self) -> &str {
        self.out
            .lines()
            .find(|l| {
                ["  [ok]   genesis", "  [FAIL] genesis", "  [gap]  genesis"]
                    .iter()
                    .any(|head| l.starts_with(head))
            })
            .unwrap_or_else(|| panic!("no genesis line in:\n{}", self.out))
    }

    /// The genesis line says that the chain began on Free, and names the slot
    /// of the record that says so.
    #[track_caller]
    fn began_on_free(&self, slot: i64, case: &str) -> &Self {
        let line = self.genesis();
        let words: Vec<&str> = line
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|w| !w.is_empty())
            .collect();
        assert!(
            line.starts_with("  [ok]   genesis")
                && line.contains(BEGAN_ON_FREE)
                && words
                    .windows(2)
                    .any(|w| w[0] == "slot" && w[1] == slot.to_string()),
            "{case}: the genesis line says the chain began on Free, by the record at slot \
             {slot}:\n{}",
            self.out
        );
        self
    }

    /// The genesis line names the record at `slot` and the Free fingerprint
    /// the chain is read from, and does not say that the chain began there.
    #[track_caller]
    fn read_from_free_and_no_more(&self, slot: i64, case: &str) -> &Self {
        let line = self.genesis();
        assert!(
            line.contains("read from the Free fingerprint")
                && line.contains(&format!("at slot {slot} "))
                && line.contains("no first leaf here is established"),
            "{case}:\n{}",
            self.out
        );
        assert!(!self.out.contains(BEGAN_ON_FREE), "{case}:\n{}", self.out);
        self
    }

    /// The report says nothing of Free: the chain is read from the
    /// fingerprint the bundle declares.
    #[track_caller]
    fn began_where_declared(&self, case: &str) -> &Self {
        assert_eq!(self.genesis(), "  [ok]   genesis", "{case}");
        assert!(!self.out.contains(BEGAN_ON_FREE), "{case}:\n{}", self.out);
        self
    }
}

// ── A deployment that began on Free and moved to Pro ───────────────────────

/// **Promise:** the derivation these tests build with is the published one.
#[test]
fn the_free_fingerprint_built_here_is_the_one_the_specification_publishes() {
    assert_eq!(
        free_fingerprint(vector("instance_id")),
        vector("fingerprint")
    );
}

/// **Promise:** the whole bundle of a deployment that began on Free and moved
/// to Pro verifies, with exit code 0, and the report says that its chain
/// began on Free and where the record of the move is.
///
/// **Kill mutations:** always start from the declared fingerprint; keep the
/// beginning out of the report.
#[test]
fn a_bundle_of_a_deployment_that_moved_from_free_to_pro_is_intact_and_says_it_began_on_free() {
    let ran = upgraded().run();
    ran.concludes(0, "OK", "moved at slot 3")
        .began_on_free(3, "moved at slot 3");
    assert!(
        !ran.genesis().contains(RECORD_NOT_RECOMPUTED),
        "{}",
        ran.out
    );
}

/// **Promise:** the Free fingerprint is the one the specification publishes
/// for an `instance_id`, taken here from the document and not derived.
///
/// **Kill mutation:** derive it any other way.
#[test]
fn the_beginning_is_the_free_fingerprint_the_specification_publishes() {
    let (id, free) = (vector("instance_id"), vector("fingerprint"));
    let mut c = Chain::new(free, &pro_fingerprint(), id);
    c.traffic().upgrade(free, &pro_fingerprint()).seal();
    c.run()
        .concludes(0, "OK", "the published vector")
        .began_on_free(3, "the published vector");
}

/// **Promise:** the record of the move counts in whatever slot of the chain
/// it is: the first, the last, and one no block holds yet.
///
/// **Kill mutation:** look for the record only between other leaves, or only
/// in a block.
#[test]
fn the_move_may_be_in_any_slot_sealed_or_not() {
    let (free, pro) = (free_fingerprint(INSTANCE), pro_fingerprint());

    let mut first = Chain::declared_pro(&free);
    first.upgrade(&free, &pro).traffic().seal();
    first
        .run()
        .concludes(0, "OK", "in slot 1")
        .began_on_free(1, "in slot 1");

    let mut last = Chain::declared_pro(&free);
    last.traffic().seal().upgrade(&free, &pro);
    last.run()
        .concludes(0, "OK", "last, in no block")
        .began_on_free(3, "last, in no block");
}

/// **Promise:** a move that was cut short leaves its record in the chain, and
/// the one that completed adds another. The bundle is intact whatever
/// fingerprint the first one was moving to, and the report names the last
/// record of the move to the declared one.
///
/// **Kill mutations:** judge by the first record only; refuse two records.
#[test]
fn a_move_cut_short_and_made_again_is_one_beginning() {
    let (free, pro) = (free_fingerprint(INSTANCE), pro_fingerprint());
    for (case, cut_short) in [
        ("to the same fingerprint", pro.clone()),
        ("to another", "7e".repeat(32)),
    ] {
        let mut c = Chain::declared_pro(&free);
        c.traffic().upgrade(&free, &cut_short).upgrade(&free, &pro);
        c.seal().traffic().seal();
        c.run().concludes(0, "OK", case).began_on_free(4, case);
    }
}

/// **Promise:** `instance_id` names the same deployment however its UUID is
/// written.
///
/// **Kill mutation:** read only the lower-case form with hyphens.
#[test]
fn the_instance_id_is_read_in_every_form_of_a_uuid() {
    let simple = INSTANCE.replace('-', "");
    for form in [
        INSTANCE.to_uppercase(),
        simple.clone(),
        simple.to_uppercase(),
        format!("{{{INSTANCE}}}"),
        format!("urn:uuid:{INSTANCE}"),
    ] {
        let mut c = upgraded();
        c.identity["instance_id"] = form.clone().into();
        c.run().concludes(0, "OK", &form).began_on_free(3, &form);
    }
}

/// **Promise:** braces and `urn:uuid:` go only with the form with hyphens, and
/// the prefix is lower-case: any other text is no UUID, and the specification
/// says so.
///
/// **Kill mutation:** strip the braces or the prefix from any form.
#[test]
fn a_form_the_specification_does_not_give_is_no_uuid() {
    let simple = INSTANCE.replace('-', "");
    for form in [
        format!("{{{simple}}}"),
        format!("urn:uuid:{simple}"),
        format!("URN:UUID:{INSTANCE}"),
    ] {
        let mut c = upgraded();
        c.identity["instance_id"] = form.clone().into();
        c.run().begins_elsewhere(&form).began_where_declared(&form);
    }
    let spec = SPEC.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(spec.contains(
        "only the form with hyphens may also be in braces or after a lower-case `urn:uuid:`"
    ));
}

/// **Promise:** a slot no leaf holds reads as a gap in this bundle as in any
/// other, never as an alteration, and never passes. When it is the slot
/// before the record, that leaf was not recomputed and the report says so
/// beside the beginning it gives.
///
/// **Kill mutations:** require that the record's leaf recomputes; call it
/// recomputed.
#[test]
fn a_gap_in_a_chain_that_began_on_free_is_a_gap() {
    let mut elsewhere = upgraded();
    elsewhere.lose(4);
    let ran = elsewhere.run();
    ran.concludes(3, "GAPS", "after the record")
        .began_on_free(3, "after the record");
    assert!(
        !ran.genesis().contains(RECORD_NOT_RECOMPUTED),
        "{}",
        ran.out
    );

    let mut before = upgraded();
    before.lose(2);
    let ran = before.run();
    ran.concludes(3, "GAPS", "before the record")
        .began_on_free(3, "before the record");
    assert!(ran.genesis().contains(RECORD_NOT_RECOMPUTED), "{}", ran.out);
}

/// **Promise:** a bundle exported while the deployment was on Free is held to
/// the one exported after it moved: nothing is missing or changed.
///
/// **Kill mutation:** start only one of the two from the Free fingerprint.
#[test]
fn a_bundle_exported_on_free_is_held_to_the_one_exported_after_the_move() {
    let free = free_fingerprint(INSTANCE);
    let mut before = Chain::new(&free, &free, INSTANCE);
    before.traffic().seal();
    let mut after = before.clone();
    after.identity["stored_seed_fingerprint"] = pro_fingerprint().into();
    after.upgrade(&free, &pro_fingerprint()).traffic().seal();

    let (before, after) = (before.write(), after.write());
    let ran = run(&[Path::new("--earlier"), &before.0, &after.0]);
    assert_eq!(ran.code, Some(0), "{}", ran.out);
    ran.began_on_free(3, "the later bundle");
}

// ── No bundle chooses where its chain begins ───────────────────────────────

/// **Promise:** a chain that begins anywhere but at the declared fingerprint
/// is not intact unless a record says that the deployment moved to that
/// fingerprint from the Free one of the bundle's own `instance_id`. Every
/// leaf of these bundles recomputes from its predecessor, and only the
/// beginning is wrong.
///
/// **Kill mutations:** start from Free without a record; take
/// `old_fingerprint` as it is written; leave `new_fingerprint` uncompared;
/// read the pair across two records; read it from another event type.
#[test]
fn a_chain_that_begins_elsewhere_is_not_intact_whatever_its_records_say() {
    let (free, pro) = (free_fingerprint(INSTANCE), pro_fingerprint());
    let others = free_fingerprint(OTHER_INSTANCE);
    let x = "7e".repeat(32);
    let shouted = free.to_uppercase();
    let record = |old: &str, new: &str| (UPGRADED, moved(old, new));
    let without = |field: &str| {
        let mut details = moved(&free, &pro);
        details.as_object_mut().expect("an object").remove(field);
        (UPGRADED, details)
    };
    let cases: Vec<(&str, &str, Vec<Record>)> = vec![
        ("no record", &free, vec![]),
        ("a chosen beginning", &x, vec![record(&x, &pro)]),
        (
            "a chosen one beside the Free pair",
            &x,
            vec![record(&x, &pro), record(&free, &pro)],
        ),
        (
            "the Free one, recorded as another",
            &free,
            vec![record(&x, &pro)],
        ),
        (
            "a move to another fingerprint",
            &free,
            vec![record(&free, &x)],
        ),
        (
            "another deployment's chain",
            &others,
            vec![record(&others, &pro)],
        ),
        (
            "another deployment's, recorded as this one's",
            &others,
            vec![record(&free, &pro)],
        ),
        (
            "the pair the other way round",
            &free,
            vec![record(&pro, &free)],
        ),
        (
            "the pair across two records",
            &free,
            vec![record(&free, &x), record(&x, &pro)],
        ),
        (
            "another event type",
            &free,
            vec![("chain.writer_changed", moved(&free, &pro))],
        ),
        (
            "no old_fingerprint",
            &free,
            vec![without("old_fingerprint")],
        ),
        (
            "no new_fingerprint",
            &free,
            vec![without("new_fingerprint")],
        ),
        (
            "a null pair",
            &free,
            vec![(
                UPGRADED,
                json!({ "old_fingerprint": null, "new_fingerprint": null }),
            )],
        ),
        (
            "a pair that is not text",
            &free,
            vec![(
                UPGRADED,
                json!({ "old_fingerprint": [free], "new_fingerprint": { "is": pro } }),
            )],
        ),
        (
            "details that are not an object",
            &free,
            vec![(UPGRADED, json!([free, pro]))],
        ),
        (
            "a pair no producer writes",
            &free,
            vec![record(&shouted, &pro)],
        ),
    ];
    for (case, began, records) in cases {
        let mut c = Chain::declared_pro(began);
        c.traffic();
        for (event_type, details) in records {
            c.event(event_type, details);
        }
        c.traffic().seal();
        c.run().begins_elsewhere(case);
    }
}

/// **Promise:** without the `instance_id` the chain began under, or with one
/// that is not a UUID, nothing but the declared fingerprint can be its
/// beginning: the bundle is not intact, and is read without a crash.
///
/// **Kill mutations:** fall back to the row's `old_fingerprint`; cut the text
/// at a byte that is not a character's.
#[test]
fn an_instance_id_that_is_not_the_chain_s_leaves_the_declared_beginning() {
    let digits = INSTANCE.replace('-', "");
    let mut ids: Vec<Value> = vec![
        Value::Null,
        OTHER_INSTANCE.into(),
        "".into(),
        "not a uuid".into(),
        digits[..31].into(),
        format!("{digits}0").into(),
        format!("g{}", &digits[1..]).into(),
        // 32 and 36 bytes of characters of two and three.
        "é".repeat(16).into(),
        "é".repeat(18).into(),
        "€".repeat(12).into(),
        format!("{{{}", "é".repeat(18)).into(),
    ];
    ids.push("0".repeat(1 << 20).into());
    for id in ids {
        let mut c = upgraded();
        c.identity["instance_id"] = id.clone();
        let case = id.to_string().chars().take(50).collect::<String>();
        c.run().begins_elsewhere(&case).began_where_declared(&case);
    }

    let mut absent = upgraded();
    let identity = absent.identity.as_object_mut().expect("an object");
    identity.remove("instance_id");
    absent
        .run()
        .begins_elsewhere("absent")
        .began_where_declared("absent");
}

/// **Promise:** the declared fingerprint is still needed: a bundle without
/// one, or with one that is not a fingerprint, has no beginning, whatever a
/// record says it moved to.
///
/// **Kill mutation:** start from Free when a record matches a declared text
/// that is no fingerprint.
#[test]
fn a_record_does_not_stand_in_for_the_declared_fingerprint() {
    let free = free_fingerprint(INSTANCE);
    for declared in [
        json!(null),
        json!(""),
        json!("beef"),
        json!("zz".repeat(32)),
    ] {
        let mut c = Chain::declared_pro(&free);
        c.traffic();
        let mut details = moved(&free, "");
        details["new_fingerprint"] = declared.clone();
        c.event(UPGRADED, details);
        c.seal();
        c.identity["stored_seed_fingerprint"] = declared.clone();
        let ran = c.run();
        let case = declared.to_string();
        ran.concludes(1, "FAILED", &case);
        assert!(ran.genesis().starts_with("  [FAIL] genesis"), "{}", ran.out);
    }
}

/// **Promise:** a record that is not a leaf of the chain as it stands never
/// makes a bundle pass: edited into another event, moved to another slot,
/// repeated in its own, or without its hash, its uid or a slot a chain
/// stamps.
///
/// **Kill mutation:** pass over a record's row in the walk.
#[test]
fn a_record_the_chain_does_not_hold_passes_nothing() {
    let (free, pro) = (free_fingerprint(INSTANCE), pro_fingerprint());

    let mut edited = Chain::declared_pro(&free);
    edited.traffic().upgrade(&free, &"7e".repeat(32)).traffic();
    edited.seal();
    edited.record()["details"]["new_fingerprint"] = pro.clone().into();

    let mut retyped = Chain::declared_pro(&free);
    retyped.event("test.event", moved(&free, &pro));
    retyped.traffic().seal();
    retyped.events[0]["event_type"] = UPGRADED.into();

    let mut swapped = upgraded();
    swapped.record()["chain_version"] = 1.into();
    swapped.events[0]["chain_version"] = 3.into();

    let mut repeated = upgraded();
    let row = repeated.record().clone();
    repeated.events.push(row);

    let mut cases = vec![
        ("edited into the pair", edited),
        ("retyped", retyped),
        ("moved to another slot", swapped),
        ("repeated in its slot", repeated),
    ];
    for (case, field, value) in [
        ("without its hash", "chain_hash", Value::Null),
        ("without its uid", "event_uid", Value::Null),
        ("with another hash", "chain_hash", "0".repeat(64).into()),
        ("at slot 0", "chain_version", 0.into()),
        ("at a negative slot", "chain_version", (-3).into()),
        ("past the domain", "chain_version", i64::MAX.into()),
    ] {
        let mut c = upgraded();
        c.record()[field] = value;
        cases.push((case, c));
    }
    for (case, c) in cases {
        c.run().concludes(1, "FAILED", case);
    }

    let mut slotless = upgraded();
    slotless.record()["chain_version"] = Value::Null;
    let ran = slotless.run();
    assert!(
        matches!(ran.code, Some(code) if code != 0) && !ran.out.contains("RESULT: OK"),
        "a record with no slot:\n{}",
        ran.out
    );
}

/// **Promise:** a record outside the slots a chain stamps is no leaf, and
/// decides nothing: the chain is read from the declared fingerprint, or by the
/// record that is a leaf when there is one.
///
/// **Kill mutation:** read the pair from a row whatever its slot.
#[test]
fn a_record_outside_the_slots_of_a_chain_decides_nothing() {
    for slot in [0, -3, 1 << 53, i64::MAX] {
        let case = format!("at {slot}");
        let mut alone = upgraded();
        alone.record()["chain_version"] = slot.into();
        alone
            .run()
            .begins_elsewhere(&case)
            .began_where_declared(&case);

        let mut beside = upgraded();
        let mut row = beside.record().clone();
        row["chain_version"] = slot.into();
        beside.events.push(row);
        beside
            .run()
            .concludes(1, "FAILED", &case)
            .began_on_free(3, &case);
    }
}

/// **Promise:** the genesis line gives no leaf as sound when two rows claim
/// its slot: neither the record of the move, nor the first leaf the beginning
/// rests on.
///
/// **Kill mutation:** judge the two leaves by their hash alone.
#[test]
fn a_slot_two_rows_claim_does_not_vouch_for_the_beginning() {
    let whole = upgraded().run();

    let mut record = upgraded();
    let row = record.record().clone();
    record.events.push(row);
    let ran = record.run();
    ran.concludes(1, "FAILED", "the record, twice");
    assert_ne!(ran.genesis(), whole.genesis(), "{}", ran.out);
    assert!(
        ran.genesis().contains("another row claims that slot"),
        "the leaf recomputes, and the line gives the other reason too:\n{}",
        ran.out
    );

    let mut first = upgraded();
    let row = first.events[0].clone();
    assert_eq!(row["chain_version"], 1);
    first.events.push(row);
    let ran = first.run();
    ran.concludes(1, "FAILED", "the first leaf, twice")
        .read_from_free_and_no_more(3, "the first leaf, twice");
}

/// **Promise:** the report says that a chain began on Free only when its first
/// leaf links there. With that leaf lost or edited it still names the record
/// the reading rests on, and says that no first leaf is established.
///
/// **Kill mutation:** say it of every chain read from the Free fingerprint.
#[test]
fn a_chain_without_a_sound_first_leaf_is_not_said_to_have_begun_on_free() {
    let mut lost = upgraded();
    lost.lose(1);
    lost.run()
        .concludes(3, "GAPS", "the first leaf, lost")
        .read_from_free_and_no_more(3, "the first leaf, lost");

    let mut edited = upgraded();
    edited.events[0]["details"] = json!({ "edited": true });
    edited
        .run()
        .concludes(1, "FAILED", "the first leaf, edited")
        .read_from_free_and_no_more(3, "the first leaf, edited");
}

/// **Promise:** one beginning, not either of two: a chain that began on Pro
/// and carries a record that it moved there from Free contradicts itself and
/// is not intact, wherever the record is.
///
/// **Kill mutation:** accept the first leaf from whichever genesis fits.
#[test]
fn a_chain_that_began_on_pro_with_a_record_of_a_move_from_free_is_not_intact() {
    let (free, pro) = (free_fingerprint(INSTANCE), pro_fingerprint());
    for (case, leaves_before) in [("after other leaves", 3), ("in slot 2", 1)] {
        let mut c = Chain::declared_pro(&pro);
        for _ in 0..leaves_before {
            c.event("test.event", json!({}));
        }
        c.upgrade(&free, &pro).traffic().seal();
        c.run().begins_elsewhere(case);
    }
}

/// **Promise:** a change in any leaf of a chain that began on Free is found.
///
/// **Kill mutation:** pass the leaves before the record unchecked.
#[test]
fn a_change_in_a_chain_that_began_on_free_is_found() {
    for (case, slot) in [("the first leaf", 1), ("a leaf after the move", 4)] {
        let mut c = upgraded();
        let row = c.events.iter_mut().find(|e| e["chain_version"] == slot);
        row.expect("an event")["details"] = json!({ "edited": true });
        let ran = c.run();
        ran.concludes(1, "FAILED", case);
        assert!(
            ran.out.contains(&format!(
                "- chain_version {slot} (event): recomputed hash != stored"
            )) && ran.out.contains("RESULT: FAILED — 1 discrepancy(ies)"),
            "{case}, and nothing else:\n{}",
            ran.out
        );
    }
}

/// What Level 1 does not establish, held so that no text claims it: whoever
/// writes every leaf, keyless as they are, can add a record of a move to any
/// fingerprint to a chain that began on Free and declare that one. The chain
/// still begins at the Free fingerprint of the bundle's own `instance_id`,
/// and the declared fingerprint is not proved by the bundle.
#[test]
fn a_record_added_to_a_chain_that_began_on_free_is_not_told_from_the_deployment_s_own() {
    let (free, x) = (free_fingerprint(INSTANCE), "7e".repeat(32));
    let mut c = upgraded();
    c.upgrade(&free, &x).seal();
    c.identity["stored_seed_fingerprint"] = x.into();
    c.run()
        .concludes(0, "OK", "a second move, added")
        .began_on_free(6, "a second move, added");
}

/// The same limit against a copy kept from before: the added record leaves
/// every leaf of the copy as it was, so `--earlier` passes it too. A chain
/// written again from the declared fingerprint does not pass it.
#[test]
fn an_earlier_copy_does_not_tell_an_added_record_and_tells_a_chain_written_again() {
    let (free, x) = (free_fingerprint(INSTANCE), "7e".repeat(32));
    let mut kept = Chain::new(&free, &free, INSTANCE);
    kept.traffic().seal();

    let mut added = kept.clone();
    added.identity["stored_seed_fingerprint"] = x.clone().into();
    added.upgrade(&free, &x);

    let mut again = Chain::new(&x, &x, INSTANCE);
    again.traffic().seal();
    again
        .run()
        .concludes(0, "OK", "written again, alone")
        .began_where_declared("written again, alone");

    let kept = kept.write();
    let held = |c: &Chain| run(&[Path::new("--earlier"), &kept.0, &c.write().0]);
    let ran = held(&added);
    assert_eq!(ran.code, Some(0), "{}", ran.out);
    ran.began_on_free(3, "the record, added");
    let ran = held(&again);
    assert_eq!(ran.code, Some(1), "{}", ran.out);
}

// ── Every other bundle reads the same ──────────────────────────────────────

/// **Promise:** a deployment that never moved, on Free or on Pro, reads as
/// intact from the fingerprint it declares and is not said to have moved. A
/// record that names another pair changes neither.
///
/// **Kill mutations:** say of every Free bundle that it moved; start from
/// Free on any record.
#[test]
fn a_deployment_that_never_moved_begins_where_it_declares() {
    let (free, pro) = (free_fingerprint(INSTANCE), pro_fingerprint());
    let x = "7e".repeat(32);
    for (case, declared, records) in [
        ("Free", &free, vec![]),
        ("Pro", &pro, vec![]),
        ("Free, a move cut short", &free, vec![(&free, &pro)]),
        ("Pro, a move to another", &pro, vec![(&free, &x)]),
        ("Pro, a move from another", &pro, vec![(&x, &pro)]),
    ] {
        let mut c = Chain::new(declared, declared, INSTANCE);
        c.traffic();
        for (old, new) in records {
            c.upgrade(old, new);
        }
        c.traffic().seal();
        c.run().concludes(0, "OK", case).began_where_declared(case);
    }
}

/// **Promise:** the bundles of deployments that never moved, exported by the
/// producer, keep their verdict, their exit code and their genesis line.
#[test]
fn the_exported_fixtures_begin_where_they_declare() {
    for bundle in ["demo-bundle", "conformance-bundle"] {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(bundle);
        run(&[&dir])
            .concludes(0, "OK", bundle)
            .began_where_declared(bundle);
    }
}
