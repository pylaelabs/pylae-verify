//! What a later export may add to an action, by the decision of its call.
//!
//! Pylae sends a call to its server only when its decision is `allow`: any
//! other call is answered by Pylae itself, and nothing but an erasure writes to
//! its action again. So an answer, a type of personal data or a security mark
//! that turns up later in an action that was refused, held for approval or over
//! its limit is a change, and the same in an allowed one is what Pylae does.
//! `--earlier <earlier> <bundle>` has to tell the two apart, count the actions
//! written to since, and not speak of two chains when one of the two exports
//! holds no leaf.
//!
//! A deployment is grown from the demo row by row, stamped as the producer does
//! (spec §2 to §7). An operator who rewrites the evidence is played the same
//! way: the rows are edited and every hash and manifest is rebuilt over them.
//! The binary is also run on that bundle alone, and must find nothing wrong
//! with it: only the comparison can have seen the edit.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use pylae_verify::canonical::{canonical_params_hash, canonical_value_hash, sha256_hex};
use pylae_verify::chain::{
    block_root, genesis_hash, normalize_timestamp, tombstone_hash, ActionLeaf, ErasureLeaf,
    EventLeaf, ResponseLeaf, SnapshotInputs,
};
use serde_json::{json, Value};

const DEMO: &str = "tests/fixtures/demo-bundle";
const CONFORMANCE: &str = "tests/fixtures/conformance-bundle";
const DEADLINE: Duration = Duration::from_secs(30);

/// Every decision the producer stores but `allow`: the call reached no server.
const NOT_FORWARDED: [&str; 3] = ["block", "escalate", "rate_limited"];

/// The JSONL files of a bundle (spec §9), without their extension.
const FILES: [&str; 6] = [
    "blocks",
    "actions",
    "events",
    "snapshots",
    "erasures",
    "config_archive",
];

/// The columns that hold a leaf's slot, and the file each is in.
const SLOTS: [(&str, &str); 4] = [
    ("actions", "chain_version"),
    ("actions", "response_chain_version"),
    ("events", "chain_version"),
    ("erasures", "chain_version"),
];

/// What the answer to a call fills in beside its leaf.
const ANSWER: [&str; 6] = [
    "response_summary",
    "response_hash",
    "response_size_bytes",
    "response_tokens",
    "latency_us",
    "upstream_latency_us",
];

/// The leaf of an answer: all six, or none.
const ANSWER_LEAF: [&str; 6] = [
    "response_chain_version",
    "response_chain_hash",
    "response_raw_hash",
    "response_truncated",
    "response_original_size",
    "response_chain_timestamp",
];

/// What an erasure clears (spec §6).
const CLEARED: [&str; 9] = [
    "request_params",
    "response_summary",
    "evaluation_trace",
    "pii_detected",
    "metadata",
    "resource_uri",
    "prompt_name",
    "security_flags",
    "response_hash",
];

// ── The binary ─────────────────────────────────────────────────────────────

struct Ran {
    code: i32,
    stdout: String,
    stderr: String,
}

fn unique(tag: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("pylae-verify-{tag}-{}-{n}", std::process::id()))
}

fn run(args: &[OsString]) -> Ran {
    let (out_path, err_path) = (unique("later-out"), unique("later-err"));
    let mut child = Command::new(env!("CARGO_BIN_EXE_pylae-verify"))
        .args(args)
        .stdin(Stdio::null())
        .stdout(std::fs::File::create(&out_path).expect("stdout file"))
        .stderr(std::fs::File::create(&err_path).expect("stderr file"))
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
            panic!("{args:?}: pylae-verify did not finish within {DEADLINE:?}");
        }
        std::thread::sleep(Duration::from_millis(2));
    };
    let read = |p: &Path| {
        let s = String::from_utf8_lossy(&std::fs::read(p).unwrap_or_default()).into_owned();
        let _ = std::fs::remove_file(p);
        s
    };
    Ran {
        code: status.code().expect("an exit code"),
        stdout: read(&out_path),
        stderr: read(&err_path),
    }
}

/// The binary on a bundle alone, and on the same bundle held to an earlier one.
struct Compared {
    alone: Ran,
    held: Ran,
}

/// `later` exported, alone and held to `earlier` exported.
fn exports(earlier: &Deployment, later: &Deployment) -> Compared {
    let (earlier, later) = (earlier.export("earlier"), later.export("later"));
    let (earlier, later) = (earlier.0.as_path(), later.0.as_path());
    Compared {
        alone: run(&[later.into()]),
        held: run(&["--earlier".into(), earlier.into(), later.into()]),
    }
}

impl Compared {
    /// The lines the comparison adds to the report on the bundle alone.
    fn lines(&self) -> String {
        let alone: BTreeSet<&str> = self.alone.stdout.lines().collect();
        let held = self.held.stdout.lines().filter(|l| !alone.contains(l));
        held.map(|l| format!("{l}\n")).collect()
    }

    /// The last line, which is the result of the whole.
    fn result(&self) -> &str {
        let last = self.held.stdout.lines().next_back().unwrap_or("");
        assert!(
            last.starts_with("RESULT"),
            "the last line is no RESULT: {last}"
        );
        last
    }

    /// `what` and all that is wrong with it, or `None`. A bundle that does not
    /// verify on its own would prove nothing here, and is wrong itself.
    fn verdict(&self, what: &str, want: i32, mut wrong: Vec<String>) -> Option<String> {
        if self.held.code != want {
            wrong.insert(0, format!("exit {}, not {want}", self.held.code));
        }
        if !matches!(self.alone.code, 0 | 3) {
            wrong.push(format!(
                "PREMISE: the bundle must verify on its own, and exits {}:\n{}{}",
                self.alone.code, self.alone.stdout, self.alone.stderr
            ));
        }
        let said = format!("{}{}", self.lines(), self.held.stderr);
        (!wrong.is_empty()).then(|| {
            let wrong = wrong.join("; ");
            format!("{what}: {wrong}; the comparison says:\n{said}")
        })
    }

    /// Nothing of the earlier export is missing or changed: the bundle exits
    /// as it does alone.
    fn clean(&self, what: &str) -> Option<String> {
        self.verdict(what, self.alone.code, Vec::new())
    }

    /// Exit 1, with each of `columns` on a line that reports a change, beside
    /// one of `slots`.
    fn changed(&self, what: &str, columns: &[&str], slots: &[i64]) -> Option<String> {
        let text = self.lines();
        let failed: Vec<&str> = text.lines().filter(|l| l.contains("[FAIL]")).collect();
        let named = |column: &str| {
            let mut lines = failed.iter().filter(|l| names_word(l, column));
            lines.any(|l| slots.iter().any(|slot| names_number(l, *slot)))
        };
        let unnamed = columns.iter().filter(|column| !named(column));
        let unnamed = unnamed.map(|c| format!("{c} is not named as changed at {slots:?}"));
        self.verdict(what, 1, unnamed.collect())
    }
}

/// Whether `text` holds `word` whole, as a column's name is written.
fn names_word(text: &str, word: &str) -> bool {
    text.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .any(|w| w == word)
}

/// Whether `text` names the whole number `n`, on its own or inside a run given
/// by its two ends: `66–72`, `66-72`, `66..72`.
fn names_number(text: &str, n: i64) -> bool {
    let number = |w: &str| w.parse::<i64>().ok();
    let words = text.split(|c: char| !(c.is_alphanumeric() || "_.–-".contains(c)));
    words.map(|w| w.trim_end_matches('.')).any(|word| {
        number(word) == Some(n)
            || ["–", "-", ".."].iter().any(|dash| {
                let ends = word.split_once(dash);
                let ends = ends.and_then(|(a, b)| number(a).zip(number(b)));
                ends.is_some_and(|(a, b)| (a..=b).contains(&n))
            })
    })
}

/// `check` over every case, on every processor: what each found wrong.
fn each<T: Sync>(cases: &[T], check: impl Fn(&T) -> Option<String> + Sync) -> Vec<String> {
    let threads = std::thread::available_parallelism().map_or(4, usize::from);
    let next = AtomicUsize::new(0);
    let work = || {
        let mut found = Vec::new();
        loop {
            let i = next.fetch_add(1, Ordering::Relaxed);
            let Some(case) = cases.get(i) else {
                return found;
            };
            found.extend(check(case).map(|wrong| (i, wrong)));
        }
    };
    let mut found: Vec<(usize, String)> = std::thread::scope(|s| {
        let running: Vec<_> = (0..threads).map(|_| s.spawn(work)).collect();
        let ran = running.into_iter();
        ran.flat_map(|t| t.join().expect("a case panicked"))
            .collect()
    });
    found.sort();
    found.into_iter().map(|(_, wrong)| wrong).collect()
}

fn assert_all_hold(wrong: &[String], cases: usize) {
    assert!(
        wrong.is_empty(),
        "{} of {cases} cases do not hold:\n- {}",
        wrong.len(),
        wrong.join("\n- ")
    );
}

// ── A deployment ───────────────────────────────────────────────────────────

/// A folder in the temp directory, removed on drop.
struct Folder(PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The rows a deployment holds, by file, and what the producer does to them.
#[derive(Clone)]
struct Deployment {
    identity: Value,
    rows: BTreeMap<&'static str, Vec<Value>>,
    /// The slots stamped that no row holds, and the stamp each was given.
    lost: BTreeMap<i64, String>,
}

fn text(row: &Value, column: &str) -> String {
    let value = row[column].as_str();
    value.unwrap_or_else(|| panic!("{column}: {row}")).into()
}

fn number(row: &Value, column: &str) -> i64 {
    let value = row[column].as_i64();
    value.unwrap_or_else(|| panic!("{column}: {row}"))
}

fn at(slot: i64) -> String {
    format!("2026-12-01T{:02}:{:02}:00Z", slot / 60, slot % 60)
}

fn id_at(slot: i64) -> String {
    format!("01a30000-0000-7000-8000-{slot:012}")
}

impl Deployment {
    fn load(dir: &str) -> Self {
        let read = |name: &str| std::fs::read_to_string(Path::new(dir).join(name)).expect(name);
        let parse = |line: &str| serde_json::from_str::<Value>(line).expect("a JSON object");
        let rows = FILES.into_iter().map(|file| {
            let content = read(&format!("{file}.jsonl"));
            let rows = content.lines().filter(|l| !l.trim().is_empty());
            (file, rows.map(parse).collect())
        });
        Self {
            rows: rows.collect(),
            identity: parse(&read("identity.json")),
            lost: BTreeMap::new(),
        }
    }

    fn of(&self, file: &str) -> &[Value] {
        &self.rows[file]
    }

    fn of_mut(&mut self, file: &str) -> &mut Vec<Value> {
        self.rows.get_mut(file).expect("a file of the bundle")
    }

    fn action(&mut self, id: &str) -> &mut Value {
        let mut rows = self.of_mut("actions").iter_mut();
        rows.find(|r| r["id"] == id).expect("the action")
    }

    /// The slots the leaves of an action hold: its own, then its answer's.
    fn slots(&self, id: &str) -> Vec<i64> {
        let row = self.of("actions").iter().find(|r| r["id"] == id);
        let row = row.expect("the action");
        let slots = [&row["chain_version"], &row["response_chain_version"]];
        slots.iter().filter_map(|slot| slot.as_i64()).collect()
    }

    /// The slots a row holds.
    fn held(&self) -> BTreeSet<i64> {
        let slots = |(file, column)| self.of(file).iter().filter_map(move |r| r[column].as_i64());
        SLOTS.into_iter().flat_map(slots).collect()
    }

    fn last(&self) -> i64 {
        let held = self.held().last().copied();
        held.max(self.lost.keys().last().copied()).unwrap_or(0)
    }

    // What the producer does.

    /// A call and what was decided of it: its action leaf stamped, no answer.
    fn decided(&mut self, decision: &str) -> String {
        let slot = self.last() + 1;
        let mut row = Self::load(CONFORMANCE).of("actions")[0].clone();
        let params = json!({ "arguments": { "n": slot }, "name": "ping" });
        row["id"] = json!(id_at(slot));
        row["chain_version"] = json!(slot);
        row["timestamp"] = json!(at(slot));
        row["decision"] = json!(decision);
        row["request_params_raw_hash"] = json!(canonical_value_hash(&params));
        row["request_params"] = params;
        row["snapshot_hash"] = json!("");
        for column in ANSWER.into_iter().chain(ANSWER_LEAF) {
            row[column] = Value::Null;
        }
        self.of_mut("actions").push(row);
        id_at(slot)
    }

    /// A call sent to its server, not answered yet.
    fn call(&mut self) -> String {
        self.decided("allow")
    }

    /// The same, its cost reserved.
    fn reserved_call(&mut self) -> String {
        let id = self.call();
        let row = self.action(&id);
        row["cost_microcents"] = json!(500);
        row["cost_estimated"] = json!(true);
        id
    }

    /// The answer to a call, and its leaf.
    fn answer(&mut self, id: &str) {
        self.write_answer(id);
        self.stamp_answer(id);
    }

    /// The answer to a call whose leaf was withheld, or could not be stamped.
    fn write_answer(&mut self, id: &str) {
        let answer = json!({ "data": format!("the answer to {id}") });
        self.write_times(id);
        let row = self.action(id);
        row["response_hash"] = json!(canonical_value_hash(&answer));
        row["response_summary"] = answer;
        row["response_size_bytes"] = json!(13);
    }

    /// What is written of the answer to a call already erased: its times alone.
    fn write_times(&mut self, id: &str) {
        let row = self.action(id);
        row["latency_us"] = json!(200);
        row["upstream_latency_us"] = json!(100);
    }

    fn stamp_answer(&mut self, id: &str) {
        let slot = self.last() + 1;
        let raw_hash = canonical_value_hash(&json!({ "data": format!("the answer to {id}") }));
        let row = self.action(id);
        row["response_chain_version"] = json!(slot);
        row["response_raw_hash"] = json!(raw_hash);
        row["response_truncated"] = json!(false);
        row["response_original_size"] = json!(13);
        row["response_chain_timestamp"] = json!(at(slot));
    }

    /// A reserved cost charged at what the server reported.
    fn settle(&mut self, id: &str) {
        self.settle_at(id, json!(432), false);
    }

    fn settle_at(&mut self, id: &str, microcents: Value, estimated: bool) {
        let row = self.action(id);
        row["cost_microcents"] = microcents;
        row["cost_estimated"] = json!(estimated);
        row["cost_settled_at"] = json!(at(600));
    }

    fn detect(&mut self, id: &str, pii_type: &str) {
        let column = &mut self.action(id)["pii_detected"];
        if column.is_null() {
            *column = json!([]);
        }
        column.as_array_mut().expect("types").push(json!(pii_type));
    }

    fn mark(&mut self, id: &str, mark: &str) {
        self.action(id)["security_flags"][mark] = json!(true);
    }

    /// An erasure as the producer makes one (spec §6).
    fn erase(&mut self, id: &str) {
        let (actor, reason) = ("dpo-prod", "subject_request: Art.17");
        let slot = self.last() + 1;
        let row = self.action(id);
        let params = row["request_params"].clone();
        for column in CLEARED {
            row[column] = Value::Null;
        }
        row["redacted_at"] = json!(at(slot));
        row["redacted_actor"] = json!(actor);
        row["redacted_reason"] = json!(reason);
        let params = Some(&params).filter(|p| !p.is_null());
        self.of_mut("erasures").push(json!({
            "id": id_at(slot),
            "target_action_id": id,
            "actor": actor,
            "reason": reason,
            "timestamp": at(slot),
            "chain_hash": null,
            "chain_version": slot,
            "tombstone_hash": null,
            "original_params_hash": canonical_params_hash(params),
        }));
    }

    /// A slot stamped whose row never landed.
    fn lose(&mut self) {
        let slot = self.last() + 1;
        let stamp = sha256_hex(format!("lost {slot}").as_bytes());
        self.lost.insert(slot, stamp);
    }

    /// Every hash computed over the rows as they are: snapshots, tombstones,
    /// leaves and blocks, and the sealed frontier.
    fn rebuild(&mut self) {
        let mut snapshots = BTreeMap::new();
        for s in self.of_mut("snapshots") {
            let ids = s["active_policy_ids"].as_array().expect("policy ids");
            let ids = ids.iter().map(|id| id.as_str().expect("an id").to_string());
            let hash = SnapshotInputs {
                security_posture: &s["security_posture"],
                cost_ceiling: &s["cost_ceiling"],
                agent_profile_id: s["agent_profile_id"].as_str(),
                active_policy_ids: &ids.collect::<Vec<_>>(),
                active_contract_id: s["active_contract_id"].as_str(),
                damage_estimate: &s["damage_estimate"],
            }
            .hash();
            s["snapshot_hash"] = json!(hash);
            snapshots.insert(text(s, "action_id"), hash);
        }
        let mut tombstones = BTreeMap::new();
        for e in self.of_mut("erasures") {
            let (id, original) = (text(e, "target_action_id"), text(e, "original_params_hash"));
            let when = normalize_timestamp(&text(e, "timestamp"));
            let hash = tombstone_hash(&id, &when, &text(e, "actor"), &text(e, "reason"), &original);
            e["tombstone_hash"] = json!(hash);
            tombstones.insert(id, (hash, original));
        }
        for a in self.of_mut("actions") {
            let id = text(a, "id");
            if let Some(hash) = snapshots.get(&id) {
                a["snapshot_hash"] = json!(hash);
            }
            if let Some((hash, _)) = tombstones.get(&id) {
                a["redacted_marker_hash"] = json!(hash);
            }
        }
        let fingerprint = text(&self.identity, "stored_seed_fingerprint");
        let mut prev = genesis_hash(&fingerprint).expect("a genesis");
        let mut stamps = BTreeMap::new();
        for slot in 1..=self.last() {
            prev = match self.lost.get(&slot) {
                Some(lost) => lost.clone(),
                None => self.stamp(slot, &prev, &tombstones),
            };
            stamps.insert(slot, prev.clone());
        }
        let (mut before, mut frontier) = (Value::Null, 0);
        let blocks = self.of_mut("blocks");
        blocks.sort_by_key(|b| b["block_number"].as_i64());
        for block in blocks {
            let last = number(block, "last_chain_version");
            let range = number(block, "first_chain_version")..=last;
            let leaves: Vec<&str> = stamps.range(range).map(|(_, h)| h.as_str()).collect();
            block["merkle_root"] = json!(block_root(&leaves, leaves.len() as u64));
            block["actions_count"] = json!(leaves.len());
            block["last_chain_hash"] = json!(stamps[&last]);
            block["prev_block_merkle"] = before;
            before = block["merkle_root"].clone();
            frontier = frontier.max(last);
        }
        self.identity["last_sealed_version"] = json!(frontier);
    }

    /// The leaf at `slot` hashed onto `prev` (spec §5) and written in its row.
    fn stamp(
        &mut self,
        slot: i64,
        prev: &str,
        tombstones: &BTreeMap<String, (String, String)>,
    ) -> String {
        let find = |rows: &[Value], column: &str| rows.iter().position(|r| r[column] == slot);
        if let Some(i) = find(self.of("actions"), "chain_version") {
            let a = &mut self.of_mut("actions")[i];
            let truncated = a["request_params_truncated"].as_bool().unwrap_or(false);
            let raw = a["request_params_raw_hash"].as_str().map(str::to_string);
            let params = Some(&a["request_params"]).filter(|p| !p.is_null());
            let params_hash = match tombstones.get(&text(a, "id")) {
                _ if truncated => raw.expect("a truncated call's raw hash"),
                Some((_, original)) => raw.unwrap_or_else(|| original.clone()),
                None => canonical_params_hash(params),
            };
            let size = a["request_params_original_size"].as_i64();
            let hash = ActionLeaf {
                prev_hash: prev,
                chain_version: slot,
                agent_id: &text(a, "agent_id"),
                method: &text(a, "method"),
                tool_name: a["tool_name"].as_str(),
                params_hash: &params_hash,
                decision: &text(a, "decision"),
                decision_source: a["decision_source"].as_str(),
                policy_id: a["policy_id"].as_str(),
                server_id: &text(a, "server_id"),
                timestamp: &normalize_timestamp(&text(a, "timestamp")),
                snapshot_hash: &text(a, "snapshot_hash"),
                request_params_truncated: truncated,
                request_params_original_size: size.unwrap_or(0),
            }
            .hash();
            a["chain_hash"] = json!(hash);
            return hash;
        }
        if let Some(i) = find(self.of("actions"), "response_chain_version") {
            let a = &mut self.of_mut("actions")[i];
            let hash = ResponseLeaf {
                prev_hash: prev,
                chain_version: slot,
                action_id: &text(a, "id"),
                response_raw_hash: &text(a, "response_raw_hash"),
                response_truncated: a["response_truncated"].as_bool().expect("a flag"),
                response_original_size: number(a, "response_original_size"),
                timestamp: &normalize_timestamp(&text(a, "response_chain_timestamp")),
            }
            .hash();
            a["response_chain_hash"] = json!(hash);
            return hash;
        }
        if let Some(i) = find(self.of("erasures"), "chain_version") {
            let e = &mut self.of_mut("erasures")[i];
            let hash = ErasureLeaf {
                prev_hash: prev,
                chain_version: slot,
                target_action_id: &text(e, "target_action_id"),
                actor: &text(e, "actor"),
                reason: &text(e, "reason"),
                timestamp: &normalize_timestamp(&text(e, "timestamp")),
                tombstone_hash: &text(e, "tombstone_hash"),
            }
            .hash();
            e["chain_hash"] = json!(hash);
            return hash;
        }
        let i = find(self.of("events"), "chain_version").expect("a row at every slot");
        let e = &mut self.of_mut("events")[i];
        let hash = EventLeaf {
            prev_hash: prev,
            chain_version: slot,
            event_uid: &text(e, "event_uid"),
            event_type: &text(e, "event_type"),
            timestamp: &normalize_timestamp(&text(e, "timestamp")),
            details_canonical_hash: &canonical_value_hash(&e["details"]),
        }
        .hash();
        e["chain_hash"] = json!(hash);
        hash
    }

    /// The bundle an export writes, every hash of it computed over the rows as
    /// they are.
    fn export(&self, tag: &str) -> Folder {
        let mut d = self.clone();
        d.rebuild();
        let folder = Folder(unique(tag));
        std::fs::create_dir_all(&folder.0).expect("create the folder");
        d.of_mut("actions").sort_by_key(|r| {
            let own = r["chain_version"].as_i64();
            (own.is_none(), own, r["response_chain_version"].as_i64())
        });
        let mut files: Vec<(String, String)> = Vec::new();
        for file in FILES {
            let rows = d.of(file).iter().map(|r| format!("{r}\n"));
            files.push((format!("{file}.jsonl"), rows.collect()));
        }
        files.push(("identity.json".into(), d.identity.to_string()));
        files.push(("REPORT.md".into(), "# Report\n".into()));
        let mut entries = Vec::new();
        for (name, content) in files {
            std::fs::write(folder.0.join(&name), &content).expect("write a bundle file");
            let sha256 = sha256_hex(content.as_bytes());
            entries.push(json!({ "name": name, "sha256": sha256, "bytes": content.len() }));
        }
        let version = &d.identity["tool_version"];
        let manifest = json!({ "created_at": at(0), "tool_version": version, "files": entries });
        std::fs::write(folder.0.join("MANIFEST.json"), manifest.to_string()).expect("MANIFEST");
        folder
    }
}

/// The demo, exported by a version whose erasures clear every column of
/// [`CLEARED`].
fn demo() -> Deployment {
    let mut d = Deployment::load(DEMO);
    d.identity["tool_version"] = json!("0.2.6");
    d
}

// ── A call that reached no server ──────────────────────────────────────────

/// Something done to an action.
type Edit = fn(&mut Deployment, &str);

/// The same, and what it is called.
type Did = (&'static str, Edit);

const NOTHING: Did = ("nothing", |_, _| {});
const ANSWERED: Did = ("answered", |d, id| d.answer(id));
const ERASED: Did = ("erased", |d, id| d.erase(id));
const SCANNED: Did = ("scanned", |d, id| {
    d.detect(id, "email");
    d.mark(id, "firewall_flagged");
});

/// Each edit made to an action of each decision but `allow`, after each thing
/// done to it before the earlier export: a change, with every column it touches
/// named beside a slot of the action.
fn changes_whatever_the_decision(before: &[Did], edits: &[(Did, Vec<&str>)]) {
    let mut wrong = Vec::new();
    let mut cases = Vec::new();
    let mut controls = 0;
    for decision in NOT_FORWARDED {
        for (state, first) in before {
            let mut earlier = demo();
            let id = earlier.decided(decision);
            first(&mut earlier, &id);
            // The control: exported twice, it is missing nothing and changed
            // nothing, so what a case finds is what the case did.
            let again = format!("control, {decision}: {state}, exported again");
            wrong.extend(exports(&earlier, &earlier).clean(&again));
            controls += 1;
            for ((since, edit), columns) in edits {
                let mut later = earlier.clone();
                edit(&mut later, &id);
                let what = format!("{decision}: {state}, then {since}");
                let slots = later.slots(&id);
                cases.push((what, earlier.clone(), later, slots, columns));
            }
        }
    }
    wrong.extend(each(&cases, |(what, earlier, later, slots, columns)| {
        exports(earlier, later).changed(what, columns, slots)
    }));
    assert_all_hold(&wrong, cases.len() + controls);
}

/// **Guarantee:** a call that was refused, held for approval or over its limit
/// reached no server, so any part of an answer that turns up later in its
/// action is a change: each column on its own, the answer whole with its leaf
/// or without it, and the leaf alone. Every column is named with the slot, and
/// the exit is 1, though the bundle verifies on its own.
///
/// **Kill mutations:** admit an answer whatever was decided; refuse it for
/// `block` alone; judge only the columns of the leaf, or only the others.
#[test]
fn an_answer_to_a_call_that_reached_no_server_is_a_change() {
    let unstamped = ANSWER.into_iter().filter(|c| *c != "response_tokens");
    let whole = ANSWER.into_iter().chain(ANSWER_LEAF);
    let edits: [(Did, Vec<&str>); 9] = [
        (
            ("a summary", |d, id| {
                d.action(id)["response_summary"] = json!({ "data": "sent" });
            }),
            vec!["response_summary"],
        ),
        (
            ("a hash", |d, id| {
                d.action(id)["response_hash"] = json!(sha256_hex(b"sent"));
            }),
            vec!["response_hash"],
        ),
        (
            ("a size", |d, id| {
                d.action(id)["response_size_bytes"] = json!(13);
            }),
            vec!["response_size_bytes"],
        ),
        (
            ("a count of tokens", |d, id| {
                d.action(id)["response_tokens"] = json!(45);
            }),
            vec!["response_tokens"],
        ),
        (
            ("a time", |d, id| {
                d.action(id)["latency_us"] = json!(200);
            }),
            vec!["latency_us"],
        ),
        (
            ("its server's time", |d, id| {
                d.action(id)["upstream_latency_us"] = json!(100);
            }),
            vec!["upstream_latency_us"],
        ),
        (
            ("an answer with no leaf", |d, id| d.write_answer(id)),
            unstamped.collect(),
        ),
        (
            ("the leaf of an answer alone", |d, id| d.stamp_answer(id)),
            ANSWER_LEAF.to_vec(),
        ),
        (
            ("an answer and its leaf", |d, id| {
                d.answer(id);
                d.action(id)["response_tokens"] = json!(45);
            }),
            whole.collect(),
        ),
    ];
    changes_whatever_the_decision(&[NOTHING], &edits);
}

/// **Guarantee:** what a scan finds in an answer is not found in a call that
/// got none: a type of personal data or a security mark added later to its
/// action is a change, whether the action held others already or not.
///
/// **Kill mutations:** admit what is only added whatever was decided; refuse it
/// only where there was nothing, or only where there was something.
#[test]
fn a_type_or_a_mark_added_to_a_call_that_reached_no_server_is_a_change() {
    let edits: [(Did, Vec<&str>); 3] = [
        (
            ("a type of personal data", |d, id| d.detect(id, "iban")),
            vec!["pii_detected"],
        ),
        (
            ("a security mark", |d, id| d.mark(id, "parasitic_detected")),
            vec!["security_flags"],
        ),
        (
            ("one of each", |d, id| {
                d.detect(id, "iban");
                d.mark(id, "parasitic_detected");
            }),
            vec!["pii_detected", "security_flags"],
        ),
    ];
    changes_whatever_the_decision(&[NOTHING, SCANNED], &edits);
}

/// **Guarantee:** the decision that counts is the one the earlier export holds.
/// When the later one says that the call was allowed, its decision is a change,
/// and so is every column of the answer, the types and the marks beside it.
///
/// **Kill mutation:** read the decision in the later export's row.
#[test]
fn a_call_rewritten_as_allowed_gets_no_answer_either() {
    let answer = ANSWER.into_iter().filter(|c| *c != "response_tokens");
    let columns = ["decision", "pii_detected", "security_flags"].into_iter();
    let columns = columns.chain(answer).chain(ANSWER_LEAF).collect();
    let rewritten: Did = ("allowed, answered and scanned", |d, id| {
        d.action(id)["decision"] = json!("allow");
        d.answer(id);
        d.detect(id, "iban");
        d.mark(id, "parasitic_detected");
    });
    changes_whatever_the_decision(&[NOTHING], &[(rewritten, columns)]);
}

/// **Guarantee:** an erased call is held to the same rule. One that reached no
/// server has no times to be written after its erasure, whichever of the two
/// exports first held it.
///
/// **Kill mutations:** admit the times of any erased action; admit them only
/// when the erasure came with them.
#[test]
fn an_erased_call_that_reached_no_server_gets_no_times() {
    let times: Did = ("its times, erased", |d, id| {
        if d.action(id)["redacted_at"].is_null() {
            d.erase(id);
        }
        d.write_times(id);
    });
    let columns = vec!["latency_us", "upstream_latency_us"];
    changes_whatever_the_decision(&[NOTHING, ERASED], &[(times, columns)]);
}

// ── What Pylae does ────────────────────────────────────────────────────────

/// **Guarantee:** nothing Pylae does to an action between two exports is a
/// change. An allowed call is answered, with its leaf or without it; its
/// reserved cost is settled, as reported, as estimated or as nothing; its answer
/// is scanned, after the earlier export held it or not; and any action, whatever
/// was decided, is erased. A call erased while it was in progress still gets its
/// times, and the settlement of its cost, whichever of the two exports first
/// held the erasure; and the leaf of its answer, when it was stamped as the
/// erasure landed.
///
/// **Kill mutations:** refuse any of them; ask for a whole answer; take the
/// times of an erased call for a change; admit an erasure for `allow` alone.
#[test]
fn nothing_pylae_does_to_an_action_is_a_change() {
    let allowed: [(Did, Did); 20] = [
        (NOTHING, ANSWERED),
        (NOTHING, ("answered, no leaf", |d, id| d.write_answer(id))),
        (
            NOTHING,
            ("answered, its tokens counted", |d, id| {
                d.answer(id);
                d.action(id)["response_tokens"] = json!(45);
            }),
        ),
        (
            NOTHING,
            ("answered with no payload", |d, id| {
                d.write_times(id);
                d.action(id)["response_size_bytes"] = json!(4);
            }),
        ),
        (
            NOTHING,
            ("its cost settled as reported", |d, id| d.settle(id)),
        ),
        (
            NOTHING,
            ("its cost settled as estimated", |d, id| {
                d.settle_at(id, json!(500), true);
            }),
        ),
        (
            NOTHING,
            ("its cost released", |d, id| {
                d.settle_at(id, Value::Null, false);
            }),
        ),
        (NOTHING, ("a type found", |d, id| d.detect(id, "iban"))),
        (
            NOTHING,
            ("a mark added", |d, id| {
                d.mark(id, "upstream_delivery_indeterminate");
            }),
        ),
        (SCANNED, ("a type found", |d, id| d.detect(id, "iban"))),
        (
            SCANNED,
            ("a mark added", |d, id| d.mark(id, "parasitic_detected")),
        ),
        (
            ANSWERED,
            ("scanned, and its cost settled", |d, id| {
                d.detect(id, "iban");
                d.mark(id, "parasitic_detected");
                d.settle(id);
            }),
        ),
        (ANSWERED, ERASED),
        (NOTHING, ERASED),
        (
            NOTHING,
            ("erased, and then its times", |d, id| {
                d.erase(id);
                d.write_times(id);
            }),
        ),
        (ERASED, ("its times", |d, id| d.write_times(id))),
        (
            NOTHING,
            ("erased, and then its times and its cost", |d, id| {
                d.erase(id);
                d.write_times(id);
                d.settle(id);
            }),
        ),
        (
            ERASED,
            ("its times and its cost", |d, id| {
                d.write_times(id);
                d.settle(id);
            }),
        ),
        (
            NOTHING,
            ("erased as the leaf of its answer was stamped", |d, id| {
                d.stamp_answer(id);
                d.erase(id);
                d.write_times(id);
            }),
        ),
        (
            ERASED,
            ("its times, and the leaf already stamped", |d, id| {
                d.stamp_answer(id);
                d.write_times(id);
            }),
        ),
    ];
    let mut cases = Vec::new();
    for ((before, first), (since, then)) in allowed {
        let mut earlier = demo();
        let id = earlier.reserved_call();
        first(&mut earlier, &id);
        let mut later = earlier.clone();
        then(&mut later, &id);
        cases.push((format!("allow: {before}, then {since}"), earlier, later));
    }
    for decision in NOT_FORWARDED {
        let mut earlier = demo();
        let id = earlier.decided(decision);
        SCANNED.1(&mut earlier, &id);
        let mut later = earlier.clone();
        later.erase(&id);
        cases.push((format!("{decision}: erased"), earlier.clone(), later));
        // Presented again once approved, or within its limit: another action.
        let mut later = earlier.clone();
        let again = later.reserved_call();
        later.answer(&again);
        later.settle(&again);
        let what = format!("{decision}: the call made again, and answered");
        cases.push((what, earlier, later));
    }
    let wrong = each(&cases, |(what, earlier, later)| {
        exports(earlier, later).clean(what)
    });
    assert_all_hold(&wrong, cases.len());
}

// ── What the result says ───────────────────────────────────────────────────

/// **Guarantee:** `RESULT` says how many actions were written to since the
/// earlier export: each once, however many of the writes it got, and not the
/// ones erased since, which it counts apart, even when their times came later.
/// One that the earlier export held erased already was not erased since: its
/// times are a write like any other. It says so whether the bundle has gaps or
/// not.
///
/// **Kill mutations:** add up the writes; count an erased action in both, or
/// one erased before the earlier export in neither; leave the count out when
/// there are gaps.
#[test]
fn the_result_counts_each_action_written_to_once() {
    let did: [(usize, Edit); 8] = [
        (4, NOTHING.1),
        (5, |d, id| d.answer(id)),
        (4, |d, id| {
            d.answer(id);
            d.settle(id);
        }),
        (3, |d, id| {
            d.answer(id);
            d.settle(id);
            d.detect(id, "iban");
            d.mark(id, "parasitic_detected");
        }),
        (2, |d, id| d.settle(id)),
        (7, |d, id| d.detect(id, "iban")),
        (3, |d, id| d.erase(id)),
        (6, |d, id| {
            d.erase(id);
            d.write_times(id);
            d.settle(id);
        }),
    ];
    let erased_before = 8;
    let (written, erased) = (5 + 4 + 3 + 2 + 7 + erased_before, 3 + 6);
    let mut earlier = demo();
    let calls = did.iter().map(|(count, _)| count).sum();
    let calls: Vec<String> = (0..calls).map(|_| earlier.reserved_call()).collect();
    let gone: Vec<String> = (0..erased_before).map(|_| earlier.call()).collect();
    gone.iter().for_each(|id| earlier.erase(id));
    let mut later = earlier.clone();
    gone.iter().for_each(|id| later.write_times(id));
    let mut ids = calls.iter();
    for (count, write) in did {
        for id in ids.by_ref().take(count) {
            write(&mut later, id);
        }
    }
    let mut gaps = later.clone();
    gaps.lose();
    gaps.call();

    let mut wrong = Vec::new();
    for (what, later, code) in [("no gaps", later, 0), ("a gap", gaps, 3)] {
        let compared = exports(&earlier, &later);
        let rows: usize = FILES.iter().map(|file| earlier.of(file).len()).sum();
        let others = [later.held().len(), later.of("blocks").len(), rows];
        assert!(
            !others.contains(&written) && !others.contains(&erased),
            "premise: no other count of the line, {others:?}, reads as one of the two"
        );
        let result = compared.result();
        let mut unsaid = Vec::new();
        for (of, count) in [("written to", written), ("erased", erased)] {
            if !names_number(result, i64::try_from(count).expect("a count")) {
                unsaid.push(format!("{count} actions {of}, and RESULT does not say so"));
            }
        }
        wrong.extend(compared.verdict(what, code, unsaid));
    }
    assert_all_hold(&wrong, 2);
}

/// **Guarantee:** the report says that the two exports share no leaf only when
/// each of them holds one: an export with none is of no chain that could be
/// another. What is missing from it is a row missing all the same, and two
/// exports whose chains differ from the first leaf on are still told apart.
///
/// **Kill mutations:** look at the earlier export's leaves alone, or at the
/// later's; never say it.
#[test]
fn two_chains_are_told_apart_only_when_both_exports_hold_a_leaf() {
    const NOTE: &str = "no leaf of the earlier bundle is in this one";
    let whole = demo();
    let mut none = whole.clone();
    for file in ["actions", "events", "erasures", "snapshots", "blocks"] {
        none.of_mut(file).clear();
    }
    assert!(!whole.held().is_empty(), "premise: the demo holds leaves");
    let mut rebuilt = whole.clone();
    let first = rebuilt.of_mut("actions").iter_mut();
    let first = first.min_by_key(|r| r["chain_version"].as_i64().unwrap_or(i64::MAX));
    let first = first.expect("an action");
    let slot = number(first, "chain_version");
    first["tool_name"] = json!("another");
    // Whatever holds the slots before it differs too.
    for event in rebuilt.of_mut("events") {
        if number(event, "chain_version") < slot {
            event["details"] = json!({ "edited": true });
        }
    }

    let mut wrong = Vec::new();
    for (what, earlier, later, code, said) in [
        ("the later holds no leaf", &whole, &none, 1, false),
        ("the earlier holds no leaf", &none, &whole, 0, false),
        ("neither holds a leaf", &none, &none, 0, false),
        ("no leaf in common", &whole, &rebuilt, 1, true),
        ("the same leaves", &whole, &whole, 0, false),
    ] {
        let compared = exports(earlier, later);
        let says = compared.held.stdout.contains(NOTE);
        let found = (says != said).then(|| format!("it says that they share none: {says}"));
        wrong.extend(compared.verdict(what, code, found.into_iter().collect()));
    }
    assert_all_hold(&wrong, 5);
}
