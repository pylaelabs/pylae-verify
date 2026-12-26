//! The report says which records accompany each allowed action of a sealed
//! block: its response leaf, and the events that say its delivery is
//! uncertain, its response was not sealed, or its request was not sent. It
//! names records and never concludes what became of a call. It is a note: no
//! verdict and no exit code depends on it, and it says that it is worth no
//! more than Level 1.
//!
//! The bundles are built here leaf by leaf, each stamped onto the one before
//! it, and read by the binary with a deadline.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use pylae_verify::canonical::{canonical_params_hash, canonical_value_hash, sha256_hex};
use pylae_verify::chain::{
    block_root, genesis_hash, normalize_timestamp, ActionLeaf, EventLeaf, ResponseLeaf,
};
use pylae_verify::verify::DOMAIN_MAX;
use serde_json::{json, Value};

const DEMO: &str = "tests/fixtures/demo-bundle";
const CONFORMANCE: &str = "tests/fixtures/conformance-bundle";
const FINGERPRINT: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const TIMESTAMP: &str = "2026-01-01T00:00:00Z";
const DEADLINE: Duration = Duration::from_secs(60);

const NOT_SENT: &str = "proxy.action_not_sent";
const INDETERMINATE: &str = "proxy.upstream_delivery_indeterminate";
const WITHHELD: &str = "proxy.response_leaf_withheld";

// ── A bundle, leaf by leaf ─────────────────────────────────────────────────

struct Chain {
    /// The stamp of each slot, from slot 1, carried or lost.
    stamps: Vec<String>,
    actions: Vec<Value>,
    events: Vec<Value>,
    blocks: Vec<Value>,
    tool_version: &'static str,
}

impl Chain {
    fn new() -> Self {
        Self {
            stamps: Vec::new(),
            actions: Vec::new(),
            events: Vec::new(),
            blocks: Vec::new(),
            tool_version: "synthetic",
        }
    }

    fn next(&self) -> i64 {
        self.stamps.len() as i64 + 1
    }

    fn prev(&self) -> String {
        self.stamps.last().map_or_else(
            || genesis_hash(FINGERPRINT).expect("the zero fingerprint has a genesis"),
            Clone::clone,
        )
    }

    /// The id of the row of the action stamped at `slot`.
    fn id(slot: i64) -> String {
        format!("00000000-0000-7000-8000-{slot:012}")
    }

    fn action(&mut self, decision: &str) -> i64 {
        self.action_of(decision, "tools/call", Some("write_file"))
    }

    fn allow(&mut self) -> i64 {
        self.action("allow")
    }

    fn action_of(&mut self, decision: &str, method: &str, tool: Option<&str>) -> i64 {
        let slot = self.next();
        let params = json!({ "n": slot });
        let stamp = ActionLeaf {
            prev_hash: &self.prev(),
            chain_version: slot,
            agent_id: "agent",
            method,
            tool_name: tool,
            params_hash: &canonical_params_hash(Some(&params)),
            decision,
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
            "id": Self::id(slot),
            "chain_version": slot,
            "agent_id": "agent",
            "method": method,
            "tool_name": tool,
            "request_params": params,
            "decision": decision,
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

    /// The response leaf of the action stamped at `action`, in the next slot.
    fn response(&mut self, action: i64) -> i64 {
        let slot = self.next();
        let raw = "ab".repeat(32);
        let stamp = ResponseLeaf {
            prev_hash: &self.prev(),
            chain_version: slot,
            action_id: &Self::id(action),
            response_raw_hash: &raw,
            response_truncated: false,
            response_original_size: 2,
            timestamp: &normalize_timestamp(TIMESTAMP),
        }
        .hash();
        let row = self.row(action);
        row["response_chain_version"] = slot.into();
        row["response_raw_hash"] = raw.into();
        row["response_truncated"] = false.into();
        row["response_original_size"] = 2.into();
        row["response_chain_timestamp"] = TIMESTAMP.into();
        row["response_chain_hash"] = stamp.clone().into();
        self.stamps.push(stamp);
        slot
    }

    fn row(&mut self, action: i64) -> &mut Value {
        self.actions
            .iter_mut()
            .rfind(|a| a["chain_version"] == action)
            .expect("the action's row")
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

    fn filler(&mut self) -> i64 {
        self.event("test.event", json!({}))
    }

    fn not_sent(&mut self, action: i64) -> i64 {
        self.event(NOT_SENT, not_sent(action))
    }

    fn indeterminate(&mut self, action: i64) -> i64 {
        self.event(INDETERMINATE, indeterminate(action))
    }

    fn withheld(&mut self, action: i64) -> i64 {
        self.event(WITHHELD, withheld(action))
    }

    /// Seal the slots `first` to `last` in the next block.
    fn seal(&mut self, first: i64, last: i64) {
        let stamps: Vec<&str> = self.stamps[first as usize - 1..last as usize]
            .iter()
            .map(String::as_str)
            .collect();
        let root = block_root(&stamps, stamps.len() as u64).expect("a root");
        let prev = self
            .blocks
            .last()
            .map_or(Value::Null, |b| b["merkle_root"].clone());
        self.blocks.push(json!({
            "block_number": self.blocks.len() + 1,
            "merkle_root": root,
            "prev_block_merkle": prev,
            "actions_count": last - first + 1,
            "first_chain_version": first,
            "last_chain_version": last,
            "last_chain_hash": self.stamps[last as usize - 1],
        }));
    }

    /// Seal everything stamped so far.
    fn seal_all(&mut self) {
        self.seal(1, self.next() - 1);
    }

    /// The leaf at `slot` is lost: the bundle does not carry it.
    fn lose(&mut self, slot: i64) {
        self.events.retain(|e| e["chain_version"] != slot);
        self.actions.retain(|a| a["chain_version"] != slot);
        for a in &mut self.actions {
            if a["response_chain_version"] == slot {
                let row = a.as_object_mut().expect("a row");
                row.retain(|name, _| !name.starts_with("response_"));
            }
        }
    }

    fn write(&self) -> Written {
        static WRITTEN: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "pylae-verify-records-{}-{}",
            std::process::id(),
            WRITTEN.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create the bundle directory");
        let lines = |rows: &[Value]| -> String { rows.iter().map(|r| format!("{r}\n")).collect() };
        let frontier = self
            .blocks
            .iter()
            .filter_map(|b| b["last_chain_version"].as_i64())
            .filter(|last| *last <= DOMAIN_MAX)
            .max()
            .unwrap_or(0);
        let identity = json!({
            "stored_seed_fingerprint": FINGERPRINT,
            "instance_id": null,
            "last_sealed_version": frontier,
            "tool_version": self.tool_version,
        })
        .to_string();
        let files = [
            ("blocks.jsonl", lines(&self.blocks)),
            ("actions.jsonl", lines(&self.actions)),
            ("events.jsonl", lines(&self.events)),
            ("snapshots.jsonl", String::new()),
            ("erasures.jsonl", String::new()),
            ("config_archive.jsonl", String::new()),
            ("identity.json", identity),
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
        let manifest = json!({ "files": entries, "tool_version": self.tool_version });
        std::fs::write(dir.join("MANIFEST.json"), manifest.to_string()).expect("write MANIFEST");
        Written(dir)
    }

    fn run(&self) -> Ran {
        run(&[&self.write().0])
    }
}

fn not_sent(action: i64) -> Value {
    json!({
        "action_chain_version": action,
        "action_id": Chain::id(action),
        "reason": "not_delivered",
    })
}

fn indeterminate(action: i64) -> Value {
    json!({
        "action_chain_version": action,
        "action_id": Chain::id(action),
        "server": "server",
        "method": "tools/call",
        "tool": "write_file",
        "delivery": "indeterminate",
    })
}

fn withheld(action: i64) -> Value {
    json!({
        "action_chain_version": action,
        "transport": "http",
        "row_written": false,
    })
}

struct Written(PathBuf);

impl Drop for Written {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ── What the binary says ───────────────────────────────────────────────────

struct Ran {
    code: i32,
    out: String,
}

/// Runs the binary with a deadline, stdin closed.
fn run(args: &[&Path]) -> Ran {
    static RUNS: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "pylae-verify-records-out-{}-{}.txt",
        std::process::id(),
        RUNS.fetch_add(1, Ordering::Relaxed)
    ));
    let file = std::fs::File::create(&path).expect("an output file");
    let mut child = Command::new(env!("CARGO_BIN_EXE_pylae-verify"))
        .args(args)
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
            let _ = std::fs::remove_file(&path);
            panic!("pylae-verify did not finish within {DEADLINE:?}");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let out = std::fs::read_to_string(&path).expect("utf-8 output");
    let _ = std::fs::remove_file(&path);
    Ran {
        code: status.code().expect("an exit code, not a crash"),
        out,
    }
}

const NOTE: &str = "  [note] allowed actions in this bundle's sealed blocks: ";

const OK_BACKING: &str =
    "as the rows state it; Level 1 shows the bundle consistent, not who wrote it (spec §10)";
const GAPS_BACKING: &str =
    "as the rows state it; Level 1 concludes GAPS: it has not shown the bundle consistent \
     throughout, and never shows who wrote it (spec §10); what it could not check is listed above";
const FAILED_BACKING: &str =
    "as the rows state it; Level 1 concludes FAILED: it has not shown the bundle consistent, and \
     never shows who wrote it (spec §10)";

impl Ran {
    fn result(&self) -> &str {
        self.out
            .lines()
            .find(|l| l.starts_with("RESULT: "))
            .unwrap_or_else(|| panic!("no RESULT line in:\n{}", self.out))
    }

    /// The verdict, held before anything is read of the note.
    #[track_caller]
    fn concludes(self, code: i32, result: &str) -> Self {
        assert_eq!(self.code, code, "{}", self.out);
        assert!(
            self.result().starts_with(&format!("RESULT: {result}")),
            "{}",
            self.out
        );
        self
    }

    /// The note: its first line, and the lines under it without the margin.
    #[track_caller]
    fn note(&self) -> (String, Vec<String>) {
        let lines: Vec<&str> = self.out.lines().collect();
        let at: Vec<usize> = (0..lines.len())
            .filter(|i| lines[*i].starts_with(NOTE))
            .collect();
        assert_eq!(
            at.len(),
            1,
            "the report carries one note of the records beside the allowed actions:\n{}",
            self.out
        );
        let head = lines[at[0]][NOTE.len()..].to_string();
        let under = lines[at[0] + 1..]
            .iter()
            .take_while(|l| l.starts_with("           "))
            .map(|l| l["           ".len()..].to_string())
            .collect();
        (head, under)
    }

    /// Holds the note to `counted` actions, `backing` and `lines`. What a
    /// line adds between parentheses is held where a test names it.
    #[track_caller]
    fn says(&self, counted: usize, backing: &str, lines: &[&str]) {
        let (head, under) = self.note();
        assert_eq!(
            head,
            format!("{counted}, by the records the rows hold for each — {backing}"),
            "{}",
            self.out
        );
        let under: Vec<String> = under.iter().map(|l| without_parentheses(l)).collect();
        assert_eq!(under, lines, "{}", self.out);
    }
}

fn without_parentheses(line: &str) -> String {
    let (mut out, mut depth) = (String::new(), 0);
    for c in line.chars() {
        match c {
            '(' => {
                if depth == 0 && out.ends_with(' ') {
                    out.pop();
                }
                depth += 1;
            }
            ')' => depth -= 1,
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

const NONE_OF_THEM: &str = "- none of these records: 0";
const NO_MORE_THAN_ONE: &str = "- more than one record: 0";
const NONE_OUTSIDE: &str = "- outside every sealed block of this bundle, so not counted above: 0";

fn responses(n: usize) -> String {
    format!("- a response leaf, the server's or Pylae's, and nothing else: {n}")
}

/// `N, at slot(s) …`, consecutive slots as runs.
fn at(slots: &[i64]) -> String {
    let mut runs: Vec<(i64, i64)> = Vec::new();
    for slot in slots {
        match runs.last_mut() {
            Some((_, last)) if *last + 1 == *slot => *last = *slot,
            _ => runs.push((*slot, *slot)),
        }
    }
    let runs: Vec<String> = runs
        .iter()
        .map(|(a, b)| {
            if a == b {
                a.to_string()
            } else {
                format!("{a}–{b}")
            }
        })
        .collect();
    let word = if slots.len() == 1 { "slot" } else { "slots" };
    format!("{}, at {word} {}", slots.len(), runs.join(", "))
}

fn none_at(slots: &[i64]) -> String {
    match slots.len() {
        0 => NONE_OF_THEM.to_string(),
        n => format!(
            "- none of these records: {}; this note does not say what became of {}",
            at(slots),
            if n == 1 { "it" } else { "each" }
        ),
    }
}

// ── Each record, by its name ───────────────────────────────────────────────

/// **Guarantee:** every combination of records a producer leaves beside an
/// allowed action is counted under the names of its records, with the slot of
/// each action; an action with none is counted as such; a listing is counted
/// as a call is; and an indeterminate delivery reads the same whatever its
/// `reason`, known or not.
#[test]
fn each_allowed_action_is_said_with_the_records_that_accompany_it() {
    let mut c = Chain::new();
    let mut slots = BTreeMap::new();
    for case in [
        "response",
        "response again",
        "indeterminate",
        "withheld",
        "not sent",
        "response, not sent",
        "listing: response, not sent",
        "response, indeterminate",
        "withheld, indeterminate",
        "withheld, not sent",
        "indeterminate, too large",
        "indeterminate, a reason of tomorrow",
        "none",
    ] {
        let listing = case.starts_with("listing");
        let slot = if listing {
            c.action_of("allow", "tools/list", None)
        } else {
            c.allow()
        };
        slots.insert(case, slot);
        if case.contains("not sent") {
            let mut details = not_sent(slot);
            if listing {
                details["reason"] = "listing_abandoned".into();
            }
            c.event(NOT_SENT, details);
        }
        if case.contains("indeterminate") {
            let mut details = indeterminate(slot);
            if case.contains("too large") {
                details["reason"] = "message_too_large".into();
            }
            if case.contains("tomorrow") {
                details["reason"] = "sent_twice".into();
            }
            c.event(INDETERMINATE, details);
        }
        if case.contains("withheld") {
            c.withheld(slot);
        }
        if case.contains("response") {
            c.response(slot);
        }
        // So that no two actions listed are in consecutive slots.
        c.filler();
    }
    c.seal_all();
    let of = |case: &str| slots[case];
    let ran = c.run().concludes(0, "OK");
    ran.says(
        13,
        OK_BACKING,
        &[
            &responses(2),
            &format!(
                "- an indeterminate-delivery event, and nothing else: {}",
                at(&[
                    of("indeterminate"),
                    of("indeterminate, too large"),
                    of("indeterminate, a reason of tomorrow"),
                ])
            ),
            &format!(
                "- a response-not-sealed event, and nothing else: {}",
                at(&[of("withheld")])
            ),
            &format!(
                "- a not-sent event, and nothing else: {}",
                at(&[of("not sent")])
            ),
            "- more than one record: 5",
            &format!(
                "    response leaf + indeterminate-delivery event: {}",
                at(&[of("response, indeterminate")])
            ),
            &format!(
                "    response leaf + not-sent event: {}",
                at(&[of("response, not sent"), of("listing: response, not sent")])
            ),
            &format!(
                "    indeterminate-delivery event + response-not-sealed event: {}",
                at(&[of("withheld, indeterminate")])
            ),
            &format!(
                "    response-not-sealed event + not-sent event: {}",
                at(&[of("withheld, not sent")])
            ),
            &none_at(&[of("none")]),
            NONE_OUTSIDE,
        ],
    );
    assert!(
        !ran.out.contains("contradicts"),
        "none of these pairs contradict each other:\n{}",
        ran.out
    );
}

/// **Guarantee:** the line of the response leaf says that no leaf seals which
/// row a response belongs to, and an indeterminate delivery, that its details
/// may say more: `message_too_large` is a call the server answered.
#[test]
fn the_lines_say_what_the_record_alone_does_not_establish() {
    let mut c = Chain::new();
    let a = c.allow();
    c.response(a);
    let b = c.allow();
    c.indeterminate(b);
    c.seal_all();
    let (_, under) = c.run().concludes(0, "OK").note();
    assert!(
        under[0].contains("(matched by row, which no leaf seals)"),
        "{under:?}"
    );
    assert!(under[1].contains("(its details may say more)"), "{under:?}");
}

/// **Guarantee:** a response-not-sealed event carries no row id, so every line
/// that counts one says that it is matched by slot alone, whether it is the
/// action's only record or one of several; and no other line says it.
#[test]
fn a_response_not_sealed_is_said_to_be_matched_by_slot_alone() {
    let mut c = Chain::new();
    let alone = c.allow();
    c.withheld(alone);
    let with_another = c.allow();
    c.withheld(with_another);
    c.not_sent(with_another);
    let other = c.allow();
    c.not_sent(other);
    c.seal_all();
    let ran = c.run().concludes(0, "OK");
    let (_, under) = ran.note();
    let marked: Vec<&String> = under
        .iter()
        .filter(|l| l.contains("matched by slot alone"))
        .collect();
    let counting: Vec<&String> = under
        .iter()
        .filter(|l| l.contains("response-not-sealed event"))
        .collect();
    assert_eq!(counting.len(), 2, "{}", ran.out);
    assert_eq!(marked, counting, "{}", ran.out);
}

/// **Guarantee:** an uncertain delivery and a request not sent, both of one
/// action, are a pair no producer writes: the note marks it, with or without
/// a third record, and the bundle concludes as it would without it.
#[test]
fn a_pair_that_contradicts_itself_is_marked_and_fails_nothing() {
    let mut c = Chain::new();
    let two = c.allow();
    c.indeterminate(two);
    c.not_sent(two);
    let three = c.allow();
    c.not_sent(three);
    c.indeterminate(three);
    c.response(three);
    c.seal_all();
    let ran = c.run().concludes(0, "OK");
    ran.says(
        2,
        OK_BACKING,
        &[
            "- more than one record: 2",
            &format!(
                "    response leaf + indeterminate-delivery event + not-sent event: {}",
                at(&[three])
            ),
            &format!(
                "    indeterminate-delivery event + not-sent event: {}",
                at(&[two])
            ),
            NONE_OF_THEM,
            NONE_OUTSIDE,
        ],
    );
    let marked = ran
        .out
        .lines()
        .filter(|l| l.ends_with("(one contradicts the other)"))
        .count();
    assert_eq!(marked, 2, "{}", ran.out);
}

/// **Guarantee:** two records of one type beside one action are more than
/// one record.
#[test]
fn a_record_twice_is_more_than_one_record() {
    let mut c = Chain::new();
    let a = c.allow();
    c.indeterminate(a);
    c.indeterminate(a);
    c.seal_all();
    c.run().concludes(0, "OK").says(
        1,
        OK_BACKING,
        &[
            "- more than one record: 1",
            &format!(
                "    indeterminate-delivery event + indeterminate-delivery event: {}",
                at(&[a])
            ),
            NONE_OF_THEM,
            NONE_OUTSIDE,
        ],
    );
}

// ── A record accompanies the action it names, and no other ─────────────────

/// **Guarantee:** a record whose slot holds the leaf of another row, told by
/// the `action_id` it carries, says nothing of that row (spec §9.3). The slot
/// of an action never written may hold one. Nor does it accompany, by its id,
/// an action at another slot.
#[test]
fn a_record_whose_slot_holds_another_row_does_not_accompany_that_row() {
    let mut c = Chain::new();
    let a = c.allow();
    let b = c.allow();
    for (event_type, mut details) in [
        (NOT_SENT, not_sent(a)),
        (INDETERMINATE, indeterminate(a)),
        (NOT_SENT, not_sent(a)),
        (INDETERMINATE, indeterminate(a)),
    ] {
        // The first two name a row no bundle carries; the others, b's.
        details["action_id"] = if c.next() < 5 {
            Chain::id(999).into()
        } else {
            Chain::id(b).into()
        };
        c.event(event_type, details);
    }
    c.seal_all();
    c.run().concludes(0, "OK").says(
        2,
        OK_BACKING,
        &[NO_MORE_THAN_ONE, &none_at(&[a, b]), NONE_OUTSIDE],
    );
}

/// **Guarantee:** a record that names no action accompanies none: one with
/// both fields null, as for an action the producer failed to record, one whose
/// slot holds no action leaf or none at all, one of an action that was not
/// allowed, and one whose position is no integer, though it carries the id of
/// an allowed action. The bundle concludes the same.
#[test]
fn a_record_that_names_no_action_accompanies_none() {
    let mut c = Chain::new();
    let a = c.allow();
    let blocked = c.action("block");
    let filler = c.filler();
    let mut nulls = indeterminate(a);
    nulls["action_chain_version"] = Value::Null;
    nulls["action_id"] = Value::Null;
    c.event(INDETERMINATE, nulls);
    for slot in [filler, blocked, 999, 0, -1, i64::MAX] {
        c.withheld(slot);
        c.not_sent(slot);
        c.indeterminate(slot);
    }
    for position in [
        json!(1.0),
        json!(1e300),
        json!(u64::MAX),
        json!("1"),
        json!(true),
        json!([1]),
        json!({ "1": 1 }),
    ] {
        for (event_type, mut details) in [
            (NOT_SENT, not_sent(a)),
            (INDETERMINATE, indeterminate(a)),
            (WITHHELD, withheld(a)),
        ] {
            details["action_chain_version"] = position.clone();
            c.event(event_type, details);
        }
    }
    // By its id alone, only an indeterminate delivery names its action.
    for event_type in [NOT_SENT, WITHHELD] {
        c.event(event_type, json!({ "action_id": Chain::id(a) }));
    }
    for details in [json!(null), json!([]), json!("1"), json!(1), json!({})] {
        for event_type in [NOT_SENT, INDETERMINATE, WITHHELD] {
            c.event(event_type, details.clone());
        }
    }
    c.seal_all();
    c.run().concludes(0, "OK").says(
        1,
        OK_BACKING,
        &[NO_MORE_THAN_ONE, &none_at(&[a]), NONE_OUTSIDE],
    );
}

/// **Guarantee:** a response leaf accompanies the action of its own row, and
/// not the one before it in the chain.
#[test]
fn a_response_accompanies_the_action_of_its_row() {
    let mut c = Chain::new();
    let a = c.allow();
    let b = c.allow();
    c.response(a);
    c.seal_all();
    c.run().concludes(0, "OK").says(
        2,
        OK_BACKING,
        &[
            &responses(1),
            NO_MORE_THAN_ONE,
            &none_at(&[b]),
            NONE_OUTSIDE,
        ],
    );
}

// ── Which actions ──────────────────────────────────────────────────────────

/// **Guarantee:** only the leaves of allowed actions are counted, inside or
/// outside a block: not an action blocked, escalated or rate limited, and not
/// an allowed row whose only leaf is its response.
#[test]
fn only_allowed_actions_with_their_leaf_are_counted() {
    let mut c = Chain::new();
    let mut bare = Vec::new();
    for _ in 0..2 {
        for decision in ["block", "escalate", "rate_limited"] {
            let slot = c.action(decision);
            c.response(slot);
        }
        let slot = c.allow();
        c.response(slot);
        bare.push(slot);
        if bare.len() == 1 {
            c.filler();
            c.seal_all();
        }
    }
    // The response of an action the chain did not stamp: the leaf commits to
    // the row's id, so the row keeps it, and holds no action leaf.
    let lost = c.next();
    c.stamps.push("cd".repeat(32));
    let mut row = c.actions[0].clone();
    row["id"] = Chain::id(lost).into();
    row["decision"] = "allow".into();
    row["chain_version"] = lost.into();
    c.actions.push(row);
    c.stamps.pop();
    c.response(lost);
    let row = c.row(lost);
    row["chain_version"] = Value::Null;
    row["chain_hash"] = Value::Null;
    c.run().concludes(0, "OK").says(
        1,
        OK_BACKING,
        &[
            &responses(1),
            NO_MORE_THAN_ONE,
            NONE_OF_THEM,
            &format!(
                "- outside every sealed block of this bundle, so not counted above: 1, at slot {}",
                bare[1]
            ),
        ],
    );
}

/// **Guarantee:** the allowed actions in no block are counted apart, with the
/// first and the last slot that holds one, before the first block, between
/// two and after the last; and a record in no block accompanies its action all
/// the same.
#[test]
fn an_action_in_no_block_is_counted_apart_and_a_record_in_none_counts() {
    let mut c = Chain::new();
    c.filler();
    let before = c.allow();
    let first = c.allow();
    let second = c.allow();
    c.allow(); // Between the two blocks.
    let third = c.allow();
    let fourth = c.allow();
    c.response(first);
    c.not_sent(second);
    c.indeterminate(third);
    c.withheld(fourth);
    let after = c.allow();
    c.response(after);
    c.filler();
    c.seal(first, second);
    c.seal(third, fourth);
    c.run().concludes(0, "OK").says(
        4,
        OK_BACKING,
        &[
            &responses(1),
            &format!(
                "- an indeterminate-delivery event, and nothing else: {}",
                at(&[third])
            ),
            &format!(
                "- a response-not-sealed event, and nothing else: {}",
                at(&[fourth])
            ),
            &format!("- a not-sent event, and nothing else: {}", at(&[second])),
            NO_MORE_THAN_ONE,
            NONE_OF_THEM,
            &format!(
                "- outside every sealed block of this bundle, so not counted above: 3, in slots \
                 {before} to {after}; other leaves may sit in between"
            ),
        ],
    );
}

/// **Guarantee:** without a block, no allowed action is counted and all are
/// outside; without an allowed action, every count is zero and is said.
#[test]
fn the_counts_that_are_always_said_are_said_as_zero() {
    let mut c = Chain::new();
    let a = c.allow();
    c.response(a);
    let b = c.allow();
    c.run().concludes(0, "OK").says(
        0,
        OK_BACKING,
        &[
            NO_MORE_THAN_ONE,
            NONE_OF_THEM,
            &format!(
                "- outside every sealed block of this bundle, so not counted above: 2, in slots \
                 {a} to {b}; other leaves may sit in between"
            ),
        ],
    );

    let mut c = Chain::new();
    c.filler();
    c.seal_all();
    c.run().concludes(0, "OK").says(
        0,
        OK_BACKING,
        &[NO_MORE_THAN_ONE, NONE_OF_THEM, NONE_OUTSIDE],
    );
}

/// **Guarantee:** a block header outside the domain covers no action, a range
/// as wide as the domain costs nothing, and an action at a slot outside the
/// domain is in no count: the report names it already.
#[test]
fn a_value_outside_the_domain_neither_covers_nor_counts() {
    let mut c = Chain::new();
    let a = c.allow();
    c.filler();
    c.seal_all();
    c.blocks[0]["last_chain_version"] = (DOMAIN_MAX + 1).into();
    let mut stray = c.actions[0].clone();
    stray["id"] = Chain::id(77).into();
    stray["chain_version"] = 0.into();
    c.actions.push(stray);
    c.run().concludes(1, "FAILED").says(
        0,
        FAILED_BACKING,
        &[
            NO_MORE_THAN_ONE,
            NONE_OF_THEM,
            &format!(
                "- outside every sealed block of this bundle, so not counted above: 1, at slot {a}"
            ),
        ],
    );

    c.actions.pop();
    c.blocks[0]["last_chain_version"] = DOMAIN_MAX.into();
    let ran = c.run();
    let (head, _) = ran.note();
    assert!(head.starts_with("1, by "), "{}", ran.out);
}

/// **Guarantee:** a block within the range of another takes no action out of
/// a block: each action a range covers is counted, once.
#[test]
fn a_block_inside_another_leaves_its_actions_counted() {
    let mut c = Chain::new();
    let slots: Vec<i64> = (0..6).map(|_| c.allow()).collect();
    c.seal(1, 5);
    c.seal(2, 3);
    let ran = c.run();
    let (head, under) = ran.note();
    assert!(head.starts_with("5, by "), "{}", ran.out);
    assert_eq!(
        under,
        [
            NO_MORE_THAN_ONE,
            &none_at(&slots[..5]),
            "- outside every sealed block of this bundle, so not counted above: 1, at slot 6",
        ],
        "{}",
        ran.out
    );
}

/// **Guarantee:** a record is a leaf in a slot of the domain: a response or an
/// event at slot 0 accompanies no action, and the report names it already.
#[test]
fn a_record_outside_the_domain_accompanies_no_action() {
    let mut c = Chain::new();
    let a = c.allow();
    c.response(a);
    let b = c.allow();
    c.not_sent(b);
    c.seal_all();
    c.row(a)["response_chain_version"] = 0.into();
    c.events[0]["chain_version"] = 0.into();
    c.run().concludes(1, "FAILED").says(
        2,
        FAILED_BACKING,
        &[NO_MORE_THAN_ONE, &none_at(&[a, b]), NONE_OUTSIDE],
    );
}

// ── A note, and what it is worth ───────────────────────────────────────────

/// Two allowed actions, a filler and two more leaves: records of the first
/// action, or events of no meaning in the same slots.
fn with_or_without_records(records: bool) -> Chain {
    let mut c = Chain::new();
    let a = c.allow();
    c.allow();
    c.filler();
    if records {
        c.not_sent(a);
        c.indeterminate(a);
    } else {
        c.filler();
        c.filler();
    }
    c
}

/// **Guarantee:** neither a record nor the lack of one moves the verdict or
/// the exit code, whether Level 1 concludes OK, GAPS or FAILED; and the note
/// says which it was, so it never lends the rows more than Level 1 gives.
#[test]
fn the_note_moves_no_verdict_and_says_what_level_1_concluded() {
    for (outcome, code, backing) in [
        ("OK", 0, OK_BACKING),
        ("GAPS", 3, GAPS_BACKING),
        ("FAILED", 1, FAILED_BACKING),
    ] {
        let ran: Vec<Ran> = [true, false]
            .into_iter()
            .map(|records| {
                let mut c = with_or_without_records(records);
                c.seal_all();
                match outcome {
                    "GAPS" => c.lose(3),
                    "FAILED" => c.events[0]["details"] = json!({ "edited": true }),
                    _ => {}
                }
                c.run().concludes(code, outcome)
            })
            .collect();
        assert_eq!(ran[0].result(), ran[1].result());
        ran[0].says(
            2,
            backing,
            &[
                "- more than one record: 1",
                "    indeterminate-delivery event + not-sent event: 1, at slot 1",
                &none_at(&[2]),
                NONE_OUTSIDE,
            ],
        );
        ran[1].says(
            2,
            backing,
            &[NO_MORE_THAN_ONE, &none_at(&[1, 2]), NONE_OUTSIDE],
        );
    }
}

/// **Guarantee:** a response lost and declared in a `proxy.chain_gap` is no
/// record beside its action: the note counts the leaves the bundle holds, and
/// says that Level 1 concludes GAPS.
#[test]
fn a_response_declared_lost_is_not_counted_as_a_record() {
    let mut c = Chain::new();
    let a = c.allow();
    let lost = c.response(a);
    let b = c.allow();
    let lost_too = c.response(b);
    c.not_sent(b);
    let drops: Vec<Value> = [(lost, a), (lost_too, b)]
        .iter()
        .map(|(slot, action)| {
            json!({
                "chain_version": slot,
                "stamp_hash": c.stamps[*slot as usize - 1],
                "prev_hash": c.stamps[*slot as usize - 2],
                "attempted_at": TIMESTAMP,
                "identifying": { "leaf_kind": "response", "action_id": Chain::id(*action) },
            })
        })
        .collect();
    c.event(
        "proxy.chain_gap",
        json!({ "insert_failed_non_buffered": { "count": 2, "drops": drops } }),
    );
    c.seal_all();
    c.lose(lost);
    c.lose(lost_too);
    c.run().concludes(3, "GAPS").says(
        2,
        GAPS_BACKING,
        &[
            &format!("- a not-sent event, and nothing else: {}", at(&[b])),
            NO_MORE_THAN_ONE,
            &none_at(&[a]),
            NONE_OUTSIDE,
        ],
    );
}

/// **Guarantee:** beside a gap, a leaf no one could recompute is read as its
/// row states it, and the note says that Level 1 did not show the bundle
/// consistent.
#[test]
fn a_row_no_check_reached_is_read_as_it_stands() {
    let mut c = Chain::new();
    let a = c.allow();
    let b = c.allow();
    let lost = c.filler();
    c.not_sent(a);
    let lost_too = c.filler();
    let edited = c.allow();
    c.seal_all();
    c.lose(lost);
    c.lose(lost_too);
    c.events[0]["details"] = not_sent(b);
    c.row(edited)["decision"] = "block".into();
    c.run().concludes(3, "GAPS").says(
        2,
        GAPS_BACKING,
        &[
            &format!("- a not-sent event, and nothing else: {}", at(&[b])),
            NO_MORE_THAN_ONE,
            &none_at(&[a]),
            NONE_OUTSIDE,
        ],
    );
}

/// **Guarantee:** two leaves in one slot both count. An event in the slot of
/// an allowed action hides neither, two actions in one slot are two, and an
/// event that names the slot and no row accompanies both.
#[test]
fn two_leaves_in_one_slot_both_count() {
    let mut c = Chain::new();
    let a = c.allow();
    let answered = c.response(a);
    let b = c.allow();
    c.withheld(b);
    let d = c.allow();
    c.withheld(d);
    c.seal_all();
    let mut twin = c.row(b).clone();
    twin["id"] = Chain::id(88).into();
    c.actions.push(twin);
    for slot in [answered, d] {
        let mut stray = c.events[0].clone();
        stray["id"] = format!("stray-{slot}").into();
        stray["event_type"] = "test.event".into();
        stray["chain_version"] = slot.into();
        c.events.push(stray);
    }
    let ran = c.run().concludes(1, "FAILED");
    let (head, under) = ran.note();
    assert_eq!(
        head,
        format!("4, by the records the rows hold for each — {FAILED_BACKING}"),
        "{}",
        ran.out
    );
    assert_eq!(without_parentheses(&under[0]), responses(1), "{}", ran.out);
    assert!(
        under[1].starts_with("- a response-not-sealed event, and nothing else: 3, at slots "),
        "{}",
        ran.out
    );
    assert_eq!(
        under[2..],
        [NO_MORE_THAN_ONE, NONE_OF_THEM, NONE_OUTSIDE],
        "{}",
        ran.out
    );
}

/// **Guarantee:** with an earlier bundle beside it, the bundle verified gets
/// its note, once, and the verdict is the one of both.
#[test]
fn held_to_an_earlier_bundle_the_note_is_said_once() {
    let ran = run(&[Path::new("--earlier"), Path::new(DEMO), Path::new(DEMO)]).concludes(0, "OK");
    let (head, _) = ran.note();
    assert!(head.starts_with("39, by "), "{}", ran.out);
}

// ── Bundles producers wrote ────────────────────────────────────────────────

/// The slots of the allowed action leaves of a fixture.
fn allowed(fixture: &str) -> Vec<i64> {
    let text = std::fs::read_to_string(Path::new(fixture).join("actions.jsonl")).expect("read");
    text.lines()
        .map(|l| serde_json::from_str::<Value>(l).expect("a row"))
        .filter(|a| a["decision"] == "allow")
        .filter_map(|a| a["chain_version"].as_i64())
        .collect()
}

/// **Guarantee:** the bundles earlier producers wrote conclude as they did
/// before the note, and the note says of their actions only which records the
/// rows hold.
#[test]
fn the_bundles_of_earlier_producers_conclude_the_same() {
    let demo = run(&[Path::new(DEMO)]).concludes(
        0,
        "OK — structural integrity verified (65 leaves, 2 blocks).",
    );
    let slots = allowed(DEMO);
    assert_eq!(slots.len(), 39, "premise");
    demo.says(
        39,
        OK_BACKING,
        &[NO_MORE_THAN_ONE, &none_at(&slots), NONE_OUTSIDE],
    );

    // Its response-not-sealed event names no action.
    run(&[Path::new(CONFORMANCE)])
        .concludes(
            0,
            "OK — structural integrity verified (17 leaves, 1 blocks).",
        )
        .says(
            3,
            OK_BACKING,
            &[
                &responses(2),
                NO_MORE_THAN_ONE,
                &none_at(&[5]),
                NONE_OUTSIDE,
            ],
        );
}

/// **Guarantee:** producers up to 0.2.6 named the action of an indeterminate
/// delivery by its id alone, and it is matched by that id. When the position
/// is there, the id does not carry the record to another action.
#[test]
fn an_indeterminate_delivery_without_a_position_is_matched_by_its_id() {
    let mut c = Chain::new();
    c.tool_version = "0.2.6";
    let a = c.allow();
    let b = c.allow();
    let old = |action: i64| {
        json!({
            "action_id": Chain::id(action),
            "server": "server",
            "method": "tools/call",
            "tool": "write_file",
            "delivery": "indeterminate",
            "error": "connection reset",
        })
    };
    c.event(INDETERMINATE, old(b));
    c.event(INDETERMINATE, old(999));
    let mut nameless = old(a);
    nameless["action_id"] = Value::Null;
    c.event(INDETERMINATE, nameless);
    c.seal_all();
    c.run().concludes(0, "OK").says(
        2,
        OK_BACKING,
        &[
            &format!(
                "- an indeterminate-delivery event, and nothing else: {}",
                at(&[b])
            ),
            NO_MORE_THAN_ONE,
            &none_at(&[a]),
            NONE_OUTSIDE,
        ],
    );
}

// ── Any chain, against what was planted ────────────────────────────────────

/// A generator with a fixed seed (xorshift64*).
struct Dice(u64);

impl Dice {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) % n
    }
}

const NAMES: [&str; 4] = [
    "response leaf",
    "indeterminate-delivery event",
    "response-not-sealed event",
    "not-sent event",
];

/// **Guarantee:** in chains drawn at random, with records planted far from
/// their actions, leaves lost, rows edited and slots in no block, every
/// allowed action the bundle holds is said once, with the records planted for
/// it that the bundle still holds. The model is what was planted, not a second
/// reading of the rows.
#[test]
fn any_chain_is_said_as_it_was_planted() {
    let mut dice = Dice(0x5EED_CAFE);
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    for _ in 0..60 {
        let mut c = Chain::new();
        // Of each allowed action: the slot of each record planted, by kind.
        let mut planted: BTreeMap<i64, Vec<(usize, i64)>> = BTreeMap::new();
        let mut pending: Vec<(i64, usize)> = Vec::new();
        for _ in 0..40 {
            match dice.below(4) {
                0 => {
                    let decision = ["block", "escalate", "rate_limited"][dice.below(3) as usize];
                    c.action(decision);
                }
                1 => {
                    let slot = c.allow();
                    planted.insert(slot, Vec::new());
                    let kinds = dice.below(16);
                    pending.extend((0..4).filter(|k| kinds >> k & 1 == 1).map(|k| (slot, k)));
                    if dice.below(8) == 0 {
                        pending.push((slot, 1 + dice.below(3) as usize));
                    }
                }
                2 => {
                    c.filler();
                }
                _ => {}
            }
            if !pending.is_empty() && dice.below(3) > 0 {
                let (action, kind) = pending.swap_remove(dice.below(pending.len() as u64) as usize);
                let slot = match kind {
                    0 => c.response(action),
                    1 => c.indeterminate(action),
                    2 => c.withheld(action),
                    _ => c.not_sent(action),
                };
                planted
                    .get_mut(&action)
                    .expect("planted")
                    .push((kind, slot));
            }
        }
        let top = c.next() - 1;
        let mut covered: Vec<(i64, i64)> = Vec::new();
        let mut from = 1 + dice.below(4) as i64;
        while from < top && dice.below(5) > 0 {
            let to = (from + dice.below(20) as i64).min(top);
            c.seal(from, to);
            covered.push((from, to));
            from = to + 1 + dice.below(4) as i64;
        }
        let (outcome, code, backing) = match dice.below(3) {
            0 => ("OK", 0, OK_BACKING),
            1 => ("GAPS", 3, GAPS_BACKING),
            _ => ("FAILED", 1, FAILED_BACKING),
        };
        if outcome == "GAPS" {
            // Never the highest slot: no leaf after it would show the gap.
            let lost = 1 + dice.below(top as u64 - 1) as i64;
            c.lose(lost);
            if planted.remove(&lost).is_some() {
                *seen.entry("an action lost".into()).or_default() += 1;
            }
            for records in planted.values_mut() {
                let before = records.len();
                records.retain(|(_, slot)| *slot != lost);
                if records.len() < before {
                    *seen.entry("a record lost".into()).or_default() += 1;
                }
            }
        }
        if outcome == "FAILED" {
            c.actions[0]["agent_id"] = "another".into();
        }

        let mut by_records: BTreeMap<Vec<usize>, Vec<i64>> = BTreeMap::new();
        let mut outside = Vec::new();
        for (slot, records) in &planted {
            if covered.iter().any(|(a, b)| (a..=b).contains(&slot)) {
                let mut kinds: Vec<usize> = records.iter().map(|(kind, _)| *kind).collect();
                kinds.sort_unstable();
                by_records.entry(kinds).or_default().push(*slot);
            } else {
                outside.push(*slot);
            }
        }
        let mut lines = Vec::new();
        for (kind, name) in NAMES.iter().enumerate() {
            if let Some(slots) = by_records.get(&vec![kind]) {
                lines.push(match kind {
                    0 => responses(slots.len()),
                    1 => format!("- an {name}, and nothing else: {}", at(slots)),
                    _ => format!("- a {name}, and nothing else: {}", at(slots)),
                });
            }
        }
        let several = || by_records.iter().filter(|(kinds, _)| kinds.len() > 1);
        lines.push(format!(
            "- more than one record: {}",
            several().map(|(_, slots)| slots.len()).sum::<usize>()
        ));
        for (kinds, slots) in several() {
            let names: Vec<&str> = kinds.iter().map(|k| NAMES[*k]).collect();
            lines.push(format!("    {}: {}", names.join(" + "), at(slots)));
        }
        lines.push(none_at(by_records.get(&vec![]).map_or(&[], Vec::as_slice)));
        lines.push(match outside.as_slice() {
            [] => NONE_OUTSIDE.to_string(),
            [one] => format!(
                "- outside every sealed block of this bundle, so not counted above: 1, at slot \
                 {one}"
            ),
            [first, .., last] => format!(
                "- outside every sealed block of this bundle, so not counted above: {}, in slots \
                 {first} to {last}; other leaves may sit in between",
                outside.len()
            ),
        });
        let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
        c.run().concludes(code, outcome).says(
            by_records.values().map(Vec::len).sum(),
            backing,
            &lines,
        );

        *seen.entry(outcome.into()).or_default() += 1;
        for kinds in by_records.keys() {
            *seen.entry(format!("records {kinds:?}")).or_default() += 1;
        }
        *seen
            .entry(format!("outside {}", outside.len().min(2)))
            .or_default() += 1;
    }
    let combinations = seen.keys().filter(|k| k.starts_with("records")).count();
    assert!(combinations >= 16, "the draws cover the cases: {seen:?}");
    for case in [
        "OK",
        "GAPS",
        "FAILED",
        "an action lost",
        "a record lost",
        "outside 0",
        "outside 1",
        "outside 2",
    ] {
        assert!(seen.contains_key(case), "no draw had {case:?}: {seen:?}");
    }
}

// ── A hostile bundle ───────────────────────────────────────────────────────

/// Rows and events that all sit in the slots of one sealed pair, an allowed
/// action and an event, and the report they give.
fn crowd(rows: i64, events: impl Iterator<Item = (&'static str, Value)>) -> (Ran, usize, Duration) {
    let mut c = Chain::new();
    let a = c.allow();
    c.filler();
    c.seal_all();
    let written = c.write();
    let (mut row, mut event) = (c.row(a).clone(), c.events[0].clone());
    let mut size = 0;
    let mut lines = String::new();
    for n in 1..=rows {
        row["id"] = Chain::id(n).into();
        lines.push_str(&format!("{row}\n"));
    }
    size += lines.len();
    std::fs::write(written.0.join("actions.jsonl"), &lines).expect("write");
    lines.clear();
    for (event_type, details) in events {
        event["event_type"] = event_type.into();
        event["details"] = details;
        lines.push_str(&format!("{event}\n"));
    }
    size += lines.len();
    std::fs::write(written.0.join("events.jsonl"), &lines).expect("write");
    let started = Instant::now();
    let ran = run(&[&written.0]);
    let took = started.elapsed();
    (ran.concludes(1, "FAILED"), size, took)
}

/// **Guarantee:** as many rows in one slot as events that name it cost the
/// rows and the events, not their product: the note takes about what the same
/// bundle takes when its events name another slot.
#[test]
fn many_rows_and_many_events_of_one_slot_cost_their_sum() {
    const MANY: i64 = 30_000;
    let timed = |slot: i64| {
        let (ran, _, took) = crowd(MANY, (0..MANY).map(|_| (WITHHELD, withheld(slot))));
        (ran, took)
    };
    let (apart, base) = timed(999);
    let (together, took) = timed(1);
    let (head, under) = apart.note();
    assert!(head.starts_with(&format!("{MANY}, by ")), "{head}");
    assert!(under.contains(&NO_MORE_THAN_ONE.to_string()), "{under:?}");
    let (head, under) = together.note();
    assert!(head.starts_with(&format!("{MANY}, by ")), "{head}");
    assert!(
        under.contains(&format!("- more than one record: {MANY}")),
        "every row of the slot has every event that names it"
    );
    assert!(
        took < base * 2 + Duration::from_secs(3),
        "{took:?} with the events naming the slot, {base:?} without"
    );
}

/// **Guarantee:** the note does not grow past the bundle: rows of one slot
/// that share thousands of records, and differ in how many more each has, do
/// not have those thousands written out once per combination.
#[test]
fn the_note_does_not_grow_past_the_bundle() {
    let shared = (0..4_000).map(|_| (WITHHELD, withheld(1)));
    let own = (1..=120).flat_map(|n| {
        (0..n).map(move |_| {
            let mut details = indeterminate(1);
            details["action_id"] = Chain::id(n).into();
            (INDETERMINATE, details)
        })
    });
    let (ran, size, _) = crowd(4_000, shared.chain(own));
    let (head, under) = ran.note();
    assert!(head.starts_with("4000, by "), "{head}");
    assert!(under.contains(&"- more than one record: 4000".to_string()));
    let note: usize = under.iter().map(String::len).sum();
    assert!(
        note < size,
        "the note is {note} bytes, of a bundle of {size}"
    );
}

// ── What the specification says of it ──────────────────────────────────────

/// **Guarantee:** the specification gives the fields the note reads, each
/// beside its event type in §9.3, does not say elsewhere that nothing reads
/// them, and says in §10 how the note joins them and what it is worth. It
/// reads prose, so it holds words and not their sense.
#[test]
fn the_specification_defines_what_the_note_reads() {
    let spec = std::fs::read_to_string("docs/EVIDENCE-FORMAT.md")
        .expect("read the specification")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let between = |from: &str, to: &str| -> &str {
        let start = spec.find(from).unwrap_or_else(|| panic!("no {from:?}"));
        let end = spec[start..]
            .find(to)
            .unwrap_or_else(|| panic!("no {to:?}"));
        &spec[start..start + end]
    };
    let payloads = between("### 9.3 Event payloads", "## 10. Verification levels");
    for event_type in [NOT_SENT, INDETERMINATE, WITHHELD] {
        let named = payloads.match_indices(event_type).any(|(at, _)| {
            payloads[at..]
                .chars()
                .take(1200)
                .collect::<String>()
                .contains("`action_chain_version`")
        });
        assert!(named, "§9.3 gives {event_type} with its position");
    }
    let levels = between("## 10. Verification levels", "## 11. Versioning");
    assert!(
        levels.contains("The records beside an allowed action"),
        "§10 defines the note"
    );
    for named in [
        NOT_SENT,
        INDETERMINATE,
        WITHHELD,
        "`action_chain_version`",
        "`action_id`",
        "`response_chain_version`",
    ] {
        assert!(levels.contains(named), "§10 names {named}");
    }
    assert!(
        !spec.contains("Every other event type's `details` is informational")
            || !spec.contains("Four event types carry payloads"),
        "§9 says that a verifier reads four types and no other"
    );
}
