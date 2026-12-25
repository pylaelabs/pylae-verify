//! Two exports of one deployment, compared: `--earlier <earlier> <bundle>`
//! says whether anything of the earlier export is missing from the bundle or
//! changed in it, even when the bundle verifies on its own, and holds nothing
//! against what Pylae itself does to an action after writing it.
//!
//! The exports are the two real ones, and a deployment grown from the demo
//! row by row, stamped and sealed as the producer does (spec §2 to §7). An
//! operator who rewrites the evidence is played the same way: the rows are
//! edited, and every hash, block and manifest is rebuilt over them. The binary
//! is also run on that bundle alone, and must find nothing wrong with it: only
//! the comparison can have seen the edit.
//!
//! Each test runs the binary with a deadline, stdin closed, stdout and stderr
//! read apart.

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

/// What the response to a call fills in, the six columns of its leaf last.
const RESPONSE: [&str; 12] = [
    "response_summary",
    "response_hash",
    "response_size_bytes",
    "response_tokens",
    "latency_us",
    "upstream_latency_us",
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

/// The marks an erasure leaves on its action, and the column of its own row
/// each one repeats (spec §6).
const MARKS: [(&str, &str); 4] = [
    ("redacted_marker_hash", "tombstone_hash"),
    ("redacted_at", "timestamp"),
    ("redacted_actor", "actor"),
    ("redacted_reason", "reason"),
];

/// The action columns every row holds a value in.
const REQUIRED: [&str; 11] = [
    "id",
    "agent_id",
    "server_id",
    "method",
    "decision",
    "timestamp",
    "currency",
    "cost_estimated",
    "chain_version",
    "chain_hash",
    "snapshot_hash",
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

fn run_in(cwd: &Path, args: &[OsString]) -> Ran {
    let (out_path, err_path) = (unique("compare-out"), unique("compare-err"));
    let mut child = Command::new(env!("CARGO_BIN_EXE_pylae-verify"))
        .args(args)
        .current_dir(cwd)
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

fn args(list: &[&str]) -> Vec<OsString> {
    list.iter().map(OsString::from).collect()
}

/// The binary on a bundle alone, and on the same bundle held to an earlier
/// one, whose folder's name and manifest's SHA-256 the report has to carry.
struct Compared {
    folder: String,
    manifest: Option<String>,
    alone: Ran,
    held: Ran,
}

fn compare(earlier: &Path, later: &Path) -> Compared {
    let here = Path::new(".");
    let folder = earlier.file_name().expect("a folder name");
    let manifest = std::fs::read(earlier.join("MANIFEST.json")).ok();
    Compared {
        folder: folder.to_string_lossy().into_owned(),
        manifest: manifest.map(|bytes| sha256_hex(&bytes)),
        alone: run_in(here, &[later.into()]),
        held: run_in(here, &["--earlier".into(), earlier.into(), later.into()]),
    }
}

impl Compared {
    /// The lines the comparison adds to the report on the bundle alone.
    fn lines(&self) -> String {
        let alone: BTreeSet<&str> = self.alone.stdout.lines().collect();
        let held = self.held.stdout.lines().filter(|l| !alone.contains(l));
        held.map(|l| format!("{l}\n")).collect()
    }

    /// What every comparison's report carries and this one does not: one line
    /// that starts with `RESULT`, the last, and the earlier folder by its name
    /// and by the SHA-256 of its `MANIFEST.json`.
    fn missing_from_the_report(&self) -> Vec<String> {
        let mut wrong = Vec::new();
        let lines: Vec<&str> = self.held.stdout.lines().collect();
        let results = lines.iter().filter(|l| l.starts_with("RESULT")).count();
        if results != 1 {
            wrong.push(format!("{results} lines start with RESULT, not 1"));
        }
        if !lines.last().is_some_and(|l| l.starts_with("RESULT")) {
            wrong.push("the last line is not the RESULT".to_string());
        }
        if !self.held.stdout.contains(&self.folder) {
            wrong.push("the earlier folder is not named".to_string());
        }
        let manifest = self.manifest.as_ref().expect("an earlier manifest");
        if !self.held.stdout.contains(manifest) {
            wrong.push("the SHA-256 of the earlier MANIFEST.json is not named".to_string());
        }
        wrong
    }

    /// `what` and all that is wrong with it, or `None`. A bundle that does not
    /// verify on its own would prove nothing here, and is wrong itself.
    fn verdict(&self, what: &str, want: i32, mut wrong: Vec<String>) -> Option<String> {
        if self.held.code == want {
            wrong.extend(self.missing_from_the_report());
        } else {
            let why = self.held.stderr.lines().next().unwrap_or("").trim();
            wrong = vec![format!("exit {}, not {want}: {why}", self.held.code)];
        }
        if !wrong.is_empty() && !self.held.stdout.is_empty() {
            wrong.push(format!("the comparison says:\n{}", self.lines()));
        }
        if !matches!(self.alone.code, 0 | 3) {
            wrong.push(format!(
                "PREMISE: the bundle must verify on its own, and exits {}:\n{}{}",
                self.alone.code, self.alone.stdout, self.alone.stderr
            ));
        }
        (!wrong.is_empty()).then(|| format!("{what}: {}", wrong.join("; ")))
    }

    /// Nothing of the earlier export is missing or changed: the bundle exits
    /// as it does alone, with 0, or with 3 when it has gaps.
    fn clean(&self, what: &str) -> Option<String> {
        self.verdict(what, self.alone.code, Vec::new())
    }

    /// Something of the earlier export is missing or changed: exit 1, with
    /// each of `names` and one of `slots` named, and no line saying that a
    /// bundle which verifies on its own is not intact.
    fn differs(&self, what: &str, names: &[&str], slots: &[i64]) -> Option<String> {
        let text = self.lines();
        let mut wrong = Vec::new();
        for name in names.iter().filter(|n| !names_word(&text, n)) {
            wrong.push(format!("{name} is not named"));
        }
        if !slots.is_empty() && !slots.iter().any(|s| names_number(&text, *s)) {
            wrong.push(format!("none of {slots:?} is named"));
        }
        if text.to_lowercase().contains("not intact") {
            wrong.push("it says that a bundle is not intact, and both are".to_string());
        }
        self.verdict(what, 1, wrong)
    }
}

/// Whether `text` holds `word` whole, as a column's name is written.
fn names_word(text: &str, word: &str) -> bool {
    text.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .any(|w| w == word)
}

/// The whole numbers `text` names, each as a run of one, and each run given by
/// its two ends, however it is written: `66–72`, `66-72`, `66..72`, `66..=72`,
/// `#66–#72`, `66 to 72`.
fn runs(text: &str) -> Vec<(i64, i64)> {
    const DASHES: [&str; 5] = ["..", "…", "–", "—", "-"];
    let number = |w: &str| {
        let digits = w.chars().all(|c| c.is_ascii_digit());
        digits.then(|| w.parse::<i64>().ok()).flatten()
    };
    let text = text.replace("..=", "..").replace('#', "");
    let words: Vec<&str> = text
        .split(|c: char| !(c.is_alphanumeric() || "_.…–—-:".contains(c)))
        .map(|w| w.trim_start_matches(':').trim_end_matches(':'))
        .map(|w| w.strip_suffix('.').filter(|s| !s.is_empty()).unwrap_or(w))
        .collect();
    let mut found = Vec::new();
    for (i, word) in words.iter().enumerate() {
        if let Some(first) = number(word) {
            found.push((first, first));
            let joined = words
                .get(i + 1)
                .is_some_and(|w| DASHES.contains(w) || ["to", "through"].contains(w));
            if let Some(last) = words.get(i + 2).and_then(|w| number(w)).filter(|_| joined) {
                found.push((first, last));
            }
        }
        for dash in DASHES {
            if let Some((first, last)) = word.split_once(dash) {
                found.extend(number(first).zip(number(last)));
            }
        }
    }
    found
}

fn names_number(text: &str, n: i64) -> bool {
    runs(text).iter().any(|(a, b)| (*a..=*b).contains(&n))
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

// ── A bundle folder ────────────────────────────────────────────────────────

/// A folder in the temp directory, removed on drop.
struct Folder(PathBuf);

impl Folder {
    fn new(tag: &str) -> Self {
        let dir = unique(tag);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create the folder");
        Self(dir)
    }

    fn copy_of(src: &str, tag: &str) -> Self {
        let folder = Self::new(tag);
        copy(Path::new(src), &folder.0);
        folder
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.0.join(name)).expect("read a bundle file")
    }

    fn edit_manifest(&self, edit: impl Fn(&mut Value)) {
        let mut m = serde_json::from_str(&self.read("MANIFEST.json")).expect("MANIFEST.json");
        edit(&mut m);
        std::fs::write(self.0.join("MANIFEST.json"), m.to_string()).expect("write MANIFEST.json");
    }

    /// Write `name`, with the manifest held to it.
    fn write(&self, name: &str, content: &str) {
        std::fs::write(self.0.join(name), content).expect("write a bundle file");
        self.edit_manifest(|m| {
            let files = m["files"].as_array_mut().expect("files");
            let entry = files.iter_mut().find(|e| e["name"] == name);
            let entry = entry.expect("the file's entry");
            entry["sha256"] = json!(sha256_hex(content.as_bytes()));
            entry["bytes"] = json!(content.len());
        });
    }

    /// `name` with the first `from` in it written `to`, and the manifest held
    /// to it.
    fn edit(&self, name: &str, from: &str, to: &str) {
        let content = self.read(name);
        assert!(content.contains(from), "premise: {name} holds {from}");
        self.write(name, &content.replacen(from, to, 1));
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn copy(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("create the copy");
    for e in std::fs::read_dir(from).expect("read the bundle") {
        let e = e.expect("an entry");
        std::fs::copy(e.path(), to.join(e.file_name())).expect("copy a file");
    }
}

// ── A deployment ───────────────────────────────────────────────────────────

/// The rows a deployment holds, by file, and what the producer does to them.
#[derive(Clone)]
struct Deployment {
    identity: Value,
    rows: BTreeMap<&'static str, Vec<Value>>,
    /// The slots stamped that no row holds, and the stamp each was given.
    lost: BTreeMap<i64, String>,
    /// Each action erased since the load, as its row was before.
    before_erasure: BTreeMap<String, Value>,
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
            before_erasure: BTreeMap::new(),
        }
    }

    fn of(&self, file: &str) -> &[Value] {
        &self.rows[file]
    }

    fn of_mut(&mut self, file: &str) -> &mut Vec<Value> {
        self.rows.get_mut(file).expect("a file of the bundle")
    }

    /// The row of `file` whose `column` is `value`.
    fn row(&mut self, file: &str, column: &str, value: impl Into<Value>) -> &mut Value {
        let value = value.into();
        let row = self.of_mut(file).iter_mut().find(|r| r[column] == value);
        row.unwrap_or_else(|| panic!("no row of {file} has {column} {value}"))
    }

    fn action(&mut self, id: &str) -> &mut Value {
        self.row("actions", "id", id)
    }

    /// The slot of an action's own leaf.
    fn slot(&self, id: &str) -> i64 {
        let row = self.of("actions").iter().find(|r| r["id"] == id);
        number(row.expect("the action"), "chain_version")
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

    /// A call in progress: its action leaf stamped, its response not there.
    fn call(&mut self) -> String {
        let slot = self.last() + 1;
        let mut row = Self::load(CONFORMANCE).of("actions")[0].clone();
        let params = json!({ "arguments": { "n": slot }, "name": "ping" });
        row["id"] = json!(id_at(slot));
        row["chain_version"] = json!(slot);
        row["timestamp"] = json!(at(slot));
        row["request_params_raw_hash"] = json!(canonical_value_hash(&params));
        row["request_params"] = params;
        row["snapshot_hash"] = json!("");
        for column in RESPONSE {
            row[column] = Value::Null;
        }
        self.of_mut("actions").push(row);
        id_at(slot)
    }

    /// A call whose cost is reserved, and not settled yet.
    fn reserved_call(&mut self) -> String {
        let id = self.call();
        let row = self.action(&id);
        row["cost_microcents"] = json!(500);
        row["cost_estimated"] = json!(true);
        id
    }

    /// A call whose payload was past the producer's threshold (spec §9), with
    /// the forensic snapshot taken of it.
    fn truncated_call(&mut self) -> String {
        let id = self.call();
        self.snapshot(&id);
        let row = self.action(&id);
        row["request_params"] = json!({ "size": 2036, "truncated": true });
        row["request_params_truncated"] = json!(true);
        row["request_params_original_size"] = json!(2036);
        id
    }

    fn snapshot(&mut self, id: &str) {
        let mut row = Self::load(CONFORMANCE).of("snapshots")[0].clone();
        row["action_id"] = json!(id);
        row["chain_version"] = json!(self.slot(id));
        self.of_mut("snapshots").push(row);
    }

    /// The response to a call, and its leaf.
    fn respond(&mut self, id: &str) {
        self.write_response(id);
        self.stamp_response(id);
    }

    fn write_response(&mut self, id: &str) {
        let answer = json!({ "data": format!("the answer to {id}") });
        let row = self.action(id);
        row["response_hash"] = json!(canonical_value_hash(&answer));
        row["response_summary"] = answer;
        row["response_size_bytes"] = json!(13);
        row["latency_us"] = json!(200);
        row["upstream_latency_us"] = json!(100);
    }

    fn stamp_response(&mut self, id: &str) {
        let slot = self.last() + 1;
        let row = self.action(id);
        row["response_chain_version"] = json!(slot);
        row["response_raw_hash"] = row["response_hash"].clone();
        row["response_truncated"] = json!(false);
        row["response_original_size"] = json!(13);
        row["response_chain_timestamp"] = json!(at(slot));
    }

    /// The response of an action whose own leaf was never stamped (spec §9).
    fn response_only(&mut self) {
        let slot = self.last() + 1;
        let mut row = Self::load(CONFORMANCE).of("actions")[3].clone();
        assert!(row["chain_version"].is_null(), "premise: no action leaf");
        row["id"] = json!(id_at(slot));
        row["response_chain_version"] = json!(slot);
        self.of_mut("actions").push(row);
    }

    fn settle(&mut self, id: &str) {
        let row = self.action(id);
        row["cost_microcents"] = json!(432);
        row["cost_estimated"] = json!(false);
        row["cost_settled_at"] = json!(at(600));
    }

    fn detect(&mut self, id: &str, pii_type: &str) {
        let column = &mut self.action(id)["pii_detected"];
        if column.is_null() {
            *column = json!([]);
        }
        column.as_array_mut().expect("types").push(json!(pii_type));
    }

    fn event(&mut self) -> i64 {
        let slot = self.last() + 1;
        let uid = sha256_hex(format!("uid {slot}").as_bytes());
        self.of_mut("events").push(json!({
            "id": id_at(slot),
            "event_type": "policy.changed",
            "timestamp": at(slot),
            "details": { "slot": slot },
            "signature": format!("v1:{uid}"),
            "event_uid": uid[..32],
            "chain_hash": null,
            "chain_version": slot,
        }));
        slot
    }

    /// An erasure as the producer makes one (spec §6).
    fn erase(&mut self, id: &str, actor: &str, reason: &str) -> i64 {
        let slot = self.last() + 1;
        let row = self.action(id);
        let before = row.clone();
        for column in CLEARED {
            row[column] = Value::Null;
        }
        row["redacted_at"] = json!(at(slot));
        row["redacted_actor"] = json!(actor);
        row["redacted_reason"] = json!(reason);
        let params = Some(&before["request_params"]).filter(|p| !p.is_null());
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
        self.before_erasure.insert(id.into(), before);
        slot
    }

    /// A block over every slot no block covers yet.
    fn seal(&mut self) {
        let highest = |column: &str| {
            let values = self.of("blocks").iter().map(|b| number(b, column));
            values.max().unwrap_or(0)
        };
        let (block, first) = (
            highest("block_number") + 1,
            highest("last_chain_version") + 1,
        );
        let last = self.last();
        if first > last {
            return;
        }
        let mut row = Self::load(DEMO).of("blocks")[0].clone();
        row["block_number"] = json!(block);
        row["first_chain_version"] = json!(first);
        row["last_chain_version"] = json!(last);
        row["first_action_id"] = json!(id_at(first));
        row["last_action_id"] = json!(id_at(last));
        row["created_at"] = json!(at(last));
        self.of_mut("blocks").push(row);
    }

    fn archive(&mut self) {
        let content = json!({ "revision": self.last() }).to_string();
        let mut row = Self::load(DEMO).of("config_archive")[1].clone();
        assert_eq!(row["kind"], "effective_rules", "premise");
        row["content_hash"] = json!(sha256_hex(content.as_bytes()));
        row["content"] = json!(content);
        self.of_mut("config_archive").push(row);
    }

    /// A slot stamped whose row never landed.
    fn lose(&mut self) {
        let slot = self.last() + 1;
        let stamp = sha256_hex(format!("lost {slot}").as_bytes());
        self.lost.insert(slot, stamp);
    }

    // What an operator who rewrites the evidence does.

    /// The deployment as it was when `last` was the last slot.
    fn cut(&self, last: i64) -> Self {
        let mut d = self.clone();
        for erasure in self.of("erasures") {
            let id = text(erasure, "target_action_id");
            if number(erasure, "chain_version") > last {
                let before = self.before_erasure.get(&id);
                *d.action(&id) = before.expect("premise: the row before its erasure").clone();
            }
        }
        for row in d.of_mut("actions") {
            if row["response_chain_version"].as_i64() > Some(last) {
                for column in RESPONSE {
                    row[column] = Value::Null;
                }
            }
        }
        d.of_mut("actions").retain(|r| {
            let own = r["chain_version"].as_i64();
            own.or(r["response_chain_version"].as_i64())
                .is_some_and(|slot| slot <= last)
        });
        for file in ["events", "erasures", "snapshots"] {
            let rows = d.of_mut(file);
            rows.retain(|r| number(r, "chain_version") <= last);
        }
        let blocks = d.of_mut("blocks");
        blocks.retain(|b| number(b, "last_chain_version") <= last);
        d.lost.retain(|slot, _| *slot <= last);
        d
    }

    /// The row that holds `slot` taken out, and the chain after it left as it
    /// was stamped: a gap.
    fn take_out(&mut self, slot: i64) {
        self.rebuild();
        for (file, column) in SLOTS {
            let rows = self.of_mut(file);
            let Some(i) = rows.iter().position(|r| r[column] == slot) else {
                continue;
            };
            let row = rows.remove(i);
            for (slot, hash) in [
                ("chain_version", "chain_hash"),
                ("response_chain_version", "response_chain_hash"),
            ] {
                if let Some(slot) = row[slot].as_i64() {
                    self.lost.insert(slot, text(&row, hash));
                }
            }
            let snapshots = self.of_mut("snapshots");
            snapshots.retain(|s| s["action_id"] != row["id"]);
        }
    }

    /// Every leaf moved down until no slot is empty.
    fn close_up(&mut self) {
        let held = self.held();
        let rank: BTreeMap<i64, i64> = held.iter().copied().zip(1..).collect();
        for (file, column) in SLOTS.into_iter().chain([("snapshots", "chain_version")]) {
            for row in self.of_mut(file) {
                if let Some(slot) = row[column].as_i64() {
                    row[column] = json!(rank[&slot]);
                }
            }
        }
        for block in self.of_mut("blocks") {
            let range = number(block, "first_chain_version")..=number(block, "last_chain_version");
            let slots: Vec<i64> = held.range(range).map(|slot| rank[slot]).collect();
            block["first_chain_version"] = json!(slots.first());
            block["last_chain_version"] = json!(slots.last());
        }
        self.lost.clear();
    }

    /// Every hash computed again over the rows as they are: snapshots,
    /// tombstones, leaves and blocks, and the sealed frontier.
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
        let blocks = self.of("blocks").iter();
        let numbers: BTreeSet<i64> = blocks.map(|b| number(b, "block_number")).collect();
        let (mut before, mut frontier) = (Value::Null, 0);
        for n in numbers {
            let block = self.row("blocks", "block_number", n);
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
        let e = self.row("events", "chain_version", slot);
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
        d.write(tag)
    }

    /// The bundle of these rows, with the hashes they hold. No two share an
    /// `identity.json` or a `REPORT.md`.
    fn write(&self, tag: &str) -> Folder {
        let folder = Folder::new(tag);
        let mut d = self.clone();
        d.identity["exported_at"] = json!(folder.0.to_string_lossy());
        d.of_mut("actions").sort_by_key(|r| {
            let own = r["chain_version"].as_i64();
            (own.is_none(), own, r["response_chain_version"].as_i64())
        });
        let blocks = d.of_mut("blocks");
        blocks.sort_by_key(|b| b["block_number"].as_i64());
        let mut files: Vec<(String, String)> = Vec::new();
        for file in FILES {
            let rows = d.of(file).iter().map(|r| format!("{r}\n"));
            files.push((format!("{file}.jsonl"), rows.collect()));
        }
        files.push(("identity.json".into(), d.identity.to_string()));
        files.push(("REPORT.md".into(), format!("# {}\n", folder.0.display())));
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

/// `later` exported, and held to `earlier` exported.
fn exports(earlier: &Deployment, later: &Deployment) -> Compared {
    let (earlier, later) = (earlier.export("earlier"), later.export("later"));
    compare(&earlier.0, &later.0)
}

/// A deployment grown from the demo until it holds every shape an export
/// carries, seven sealed blocks, and two leaves no block covers.
struct Grown {
    d: Deployment,
    /// Answered, settled, with a snapshot: a value in every column but the
    /// marks of an erasure.
    full: String,
    /// Null in every column that may be.
    bare: String,
    truncated: String,
    erased: String,
    /// Its cost reserved, its response not there.
    reserved: String,
    /// Its response written, with no count of tokens.
    untold: String,
    /// Its response written, and never stamped.
    unstamped: String,
}

fn grown() -> Grown {
    let mut d = Deployment::load(DEMO);
    let exported = d.rows.clone();
    d.rebuild();
    assert!(
        d.rows == exported,
        "premise: rebuilding the demo gives the hashes its producer stored"
    );
    d.identity["tool_version"] = json!("0.2.5");

    let full = d.call();
    d.snapshot(&full);
    d.respond(&full);
    d.settle(&full);
    let row = d.action(&full);
    for (column, value) in [
        ("session_id", json!(id_at(901))),
        ("resource_uri", json!("res://reports/q3")),
        ("prompt_name", json!("weekly-summary")),
        ("model_id", json!("claude-haiku-3.5")),
        ("request_tokens", json!(120)),
        ("response_tokens", json!(45)),
        ("metadata", json!({ "team": "billing" })),
        ("abc_id", json!(id_at(902))),
        ("pii_detected", json!(["email", "iban"])),
        (
            "security_flags",
            json!({ "firewall_flagged": false, "parasitic_check": "clean" }),
        ),
        ("blast_radius_score", json!(12)),
        ("blast_radius_cumulative", json!(340)),
    ] {
        row[column] = value;
    }
    d.seal();

    let bare = d.call();
    for (column, value) in d.action(&bare).as_object_mut().expect("a row") {
        if !REQUIRED.contains(&column.as_str()) {
            *value = Value::Null;
        }
    }
    d.event();
    d.seal();
    let truncated = d.truncated_call();
    d.response_only();
    d.seal();
    let erased = d.call();
    d.erase(&erased, "dpo-prod", "subject_request: Art.17");
    d.seal();
    let reserved = d.reserved_call();
    let untold = d.call();
    d.respond(&untold);
    d.seal();
    let unstamped = d.call();
    d.write_response(&unstamped);
    d.event();
    Grown {
        d,
        full,
        bare,
        truncated,
        erased,
        reserved,
        untold,
        unstamped,
    }
}

// ── What is missing or changed ─────────────────────────────────────────────

/// A later export of an operator who touched the evidence, and what the report
/// on it must name: every one of `names`, one of `slots`, one of `data`.
struct Case {
    what: String,
    later: Deployment,
    names: Vec<String>,
    slots: Vec<i64>,
    data: Vec<String>,
}

impl Case {
    fn new(what: impl Into<String>, later: Deployment, names: &[&str], slots: &[i64]) -> Self {
        Self {
            what: what.into(),
            later,
            names: names.iter().map(ToString::to_string).collect(),
            slots: slots.to_vec(),
            data: Vec::new(),
        }
    }

    fn naming(mut self, data: &[&str]) -> Self {
        self.data = data.iter().map(ToString::to_string).collect();
        self
    }

    fn check(&self, earlier: &Folder) -> Option<String> {
        let later = self.later.export("later");
        let compared = compare(&earlier.0, &later.0);
        let names: Vec<&str> = self.names.iter().map(String::as_str).collect();
        let found = compared.differs(&self.what, &names, &self.slots);
        // An action's column is not the row of `snapshots.jsonl` it points to.
        let text = compared.lines().to_lowercase();
        let text = text.replace("snapshot_hash", "");
        found.or_else(|| {
            let named = self.data.is_empty() || self.data.iter().any(|d| text.contains(d));
            (!named).then(|| {
                let data = &self.data;
                format!("{}: none of {data:?} is named in:\n{text}", self.what)
            })
        })
    }
}

/// Every case held to the export of `earlier`, after the control: the same
/// deployment, exported again, is missing nothing and changed nothing.
fn all_are_found(earlier: &Deployment, cases: &[Case]) {
    let folder = earlier.export("earlier");
    let mut wrong = Vec::new();
    let again = earlier.export("later");
    wrong.extend(compare(&folder.0, &again.0).clean("control: the same rows, exported again"));
    wrong.extend(each(cases, |case| case.check(&folder)));
    assert_all_hold(&wrong, cases.len() + 1);
}

/// `d` with `column` of the row of `file` that `key` names set to `value`, or
/// taken out of the row.
fn with(
    d: &Deployment,
    file: &str,
    key: (&str, &Value),
    column: &str,
    value: Option<Value>,
) -> Deployment {
    let mut d = d.clone();
    let row = d.row(file, key.0, key.1.clone());
    match value {
        Some(value) => row[column] = value,
        None => {
            row.as_object_mut().expect("a row").remove(column);
        }
    }
    d
}

/// Another value of the shape of `value`.
fn other(value: &Value) -> Value {
    match value {
        Value::Null => json!("a value"),
        Value::Bool(b) => json!(!b),
        Value::Number(n) => json!(n.as_i64().expect("an integer") + 1),
        Value::String(s) if s.starts_with("2026-") => json!(s.replacen("2026", "2025", 1)),
        Value::String(s) => {
            let end = if s.ends_with('0') { "1" } else { "0" };
            json!(format!("{}{end}", &s[..s.len() - 1]))
        }
        Value::Array(items) => items.iter().rev().cloned().collect(),
        Value::Object(_) => {
            let mut value = value.clone();
            value["edited"] = json!(true);
            value
        }
    }
}

/// **Guarantee:** a change to any column of any row of the earlier export, in
/// any of its six files, is found and named with its slot — a block with its
/// number — whether a leaf commits the column or not, and though every hash
/// was rebuilt over it until the bundle verifies on its own.
///
/// The columns are the ones the rows hold, so none can be left out unseen; the
/// hashes and the slots move with an edit to something else.
///
/// **Kill mutations:** compare only what a leaf commits; leave out a file or a
/// column; pass a null that gets a value, or a value that turns null.
#[test]
fn a_change_to_any_column_is_found_whatever_was_rebuilt_over_it() {
    let g = grown();
    let d = &g.d;
    let mut cases = Vec::new();
    let mut edit = |file: &str, key: (&str, &Value), column: &str, value, slots: &[i64]| {
        let to = match &value {
            Some(value) => format!("set to {value}"),
            None => "taken out".to_string(),
        };
        let what = format!("{file} {} {}: {column} {to}", key.0, key.1);
        let later = with(d, file, key, column, value);
        // What may tell a row from the others is not held to be named as a
        // column: another value of it is as much one row gone and one added.
        let names_the_row = ["id", "event_uid", "kind"].contains(&column);
        let named = if names_the_row { vec![] } else { vec![column] };
        cases.push(Case::new(what, later, &named, slots));
    };
    let row = |file: &str, column: &str, value: Value| {
        let row = d.of(file).iter().find(|r| r[column] == value);
        let row = row.unwrap_or_else(|| panic!("no {file} row has {column} {value}"));
        row.as_object().expect("a row").clone()
    };

    // An action with a value in every column.
    let full = row("actions", "id", json!(g.full));
    let key = ("id", &full["id"]);
    let own = d.slot(&g.full);
    let answered = full["response_chain_version"].as_i64().expect("a slot");
    for (column, value) in &full {
        let slots = [own, answered];
        let slots = &slots[..1 + usize::from(RESPONSE.contains(&column.as_str()))];
        let values = match column.as_str() {
            "chain_version"
            | "chain_hash"
            | "response_chain_version"
            | "response_chain_hash"
            | "snapshot_hash"
            | "id" => continue,
            mark if mark.starts_with("redacted_") => continue,
            "pii_detected" => vec![json!(["email"]), json!(["email", "phone"])],
            "security_flags" => vec![
                json!({ "firewall_flagged": true, "parasitic_check": "clean" }),
                json!({ "parasitic_check": "clean" }),
            ],
            // Another instant, two hours before, at the same time of day.
            "cost_settled_at" => {
                let settled = value.as_str().expect("an instant");
                vec![other(value), json!(settled.replace('Z', "+02:00"))]
            }
            _ => vec![other(value)],
        };
        assert!(!value.is_null(), "premise: {column} holds a value");
        for value in values {
            edit("actions", key, column, Some(value), slots);
        }
        let stays = REQUIRED.contains(&column.as_str())
            || RESPONSE[6..].contains(&column.as_str())
            || column == "request_params_truncated";
        if !stays {
            edit("actions", key, column, Some(Value::Null), slots);
        }
    }

    // An action with a null in every column that may hold one: only what the
    // response fills in, a type or a mark may ever get a value.
    let bare = row("actions", "id", json!(g.bare));
    let (key, at) = (("id", &bare["id"]), d.slot(&g.bare));
    edit("actions", key, "id", Some(json!(id_at(903))), &[at]);
    for (column, _) in bare.iter().filter(|(_, value)| value.is_null()) {
        let may_get_one = RESPONSE.contains(&column.as_str())
            || ["pii_detected", "security_flags"].contains(&column.as_str());
        let marks = column.starts_with("redacted_") || column == "request_params_truncated";
        if !may_get_one && !marks {
            edit("actions", key, column, Some(full[column].clone()), &[at]);
        }
    }

    // What a truncated payload left in its row: no leaf commits it.
    let id = json!(g.truncated);
    let marker = json!({ "size": 2037, "truncated": true });
    let (key, slots) = (("id", &id), [d.slot(&g.truncated)]);
    edit("actions", key, "request_params", Some(marker), &slots);

    // A cost reserved and not settled.
    let (id, at) = (json!(g.reserved), d.slot(&g.reserved));
    for (column, value) in [
        ("cost_microcents", json!(700)),
        ("cost_microcents", Value::Null),
        ("cost_estimated", json!(false)),
    ] {
        edit("actions", ("id", &id), column, Some(value), &[at]);
    }

    // A response written without its count of tokens.
    let id = json!(g.untold);
    assert!(
        row("actions", "id", id.clone())["response_tokens"].is_null(),
        "premise"
    );
    let (key, at) = (("id", &id), d.slot(&g.untold));
    edit(
        "actions",
        key,
        "response_tokens",
        Some(json!(45)),
        &[at, at + 1],
    );

    // The marks of an action erased before the earlier export.
    let id = json!(g.erased);
    let erasure = row("erasures", "target_action_id", id.clone());
    let erased_at = erasure["chain_version"].as_i64().expect("a slot");
    for (mark, column) in MARKS.into_iter().skip(1) {
        let value = Some(other(&erasure[column]));
        edit("actions", ("id", &id), mark, value, &[d.slot(&g.erased)]);
    }

    let event = row("events", "chain_version", json!(d.slot(&g.bare) + 1));
    let slot = event["chain_version"].as_i64().expect("a slot");
    for (column, value) in &event {
        let values = match column.as_str() {
            "chain_version" | "chain_hash" => continue,
            "signature" => vec![Some(other(value)), Some(Value::Null), None],
            _ => vec![Some(other(value))],
        };
        for value in values {
            edit("events", ("id", &event["id"]), column, value, &[slot]);
        }
    }

    let snapshot = row("snapshots", "action_id", json!(g.full));
    let key = ("action_id", &snapshot["action_id"]);
    for (column, value) in &snapshot {
        if ["action_id", "chain_version", "snapshot_hash"].contains(&column.as_str()) {
            continue;
        }
        edit("snapshots", key, column, Some(other(value)), &[own]);
    }

    let key = ("id", &erasure["id"]);
    for (column, value) in &erasure {
        match column.as_str() {
            "chain_version" | "chain_hash" | "tombstone_hash" => {}
            // Below, with the marks and the action each of them names.
            "target_action_id" | "timestamp" | "actor" | "reason" => {}
            _ => edit("erasures", key, column, Some(other(value)), &[erased_at]),
        }
    }

    let block = row("blocks", "block_number", json!(7));
    for (column, value) in &block {
        match column.as_str() {
            "block_number" | "merkle_root" | "prev_block_merkle" | "actions_count" => continue,
            "first_chain_version" | "last_chain_version" | "last_chain_hash" => continue,
            _ => {}
        }
        for value in [Some(other(value)), Some(Value::Null), None] {
            edit("blocks", ("block_number", &json!(7)), column, value, &[7]);
        }
    }

    // An archived configuration holds no slot.
    let feed = row("config_archive", "kind", json!("cve_feed"));
    let key = ("content_hash", &feed["content_hash"]);
    for (column, value) in &feed {
        let values = match column.as_str() {
            "content_hash" => continue,
            "kind" => vec![Some(json!("cve_list"))],
            // The same feed, and the same address, in other bytes.
            "content" => vec![Some(json!(format!("{}\n", value.as_str().expect("text"))))],
            _ => vec![Some(other(value)), Some(Value::Null), None],
        };
        for value in values {
            edit("config_archive", key, column, value, &[]);
        }
    }
    let address = &text(&json!(feed), "content_hash")[..8];
    for case in cases.iter_mut().filter(|c| c.what.starts_with("config")) {
        case.data = vec![address.to_string(), "cve_feed".to_string()];
    }

    // The slots, the marks with their erasure, and what an erasure targets.
    let mut later = d.clone();
    let (first, second) = (d.slot(&g.reserved), d.slot(&g.untold));
    later.action(&g.reserved)["chain_version"] = json!(second);
    later.action(&g.untold)["chain_version"] = json!(first);
    let what = "two calls, each in the slot of the other";
    cases.push(Case::new(what, later, &[], &[first, second]));

    for (mark, column) in MARKS.into_iter().skip(1) {
        let mut later = d.clone();
        let value = other(&erasure[column]);
        later.row("erasures", "target_action_id", g.erased.as_str())[column] = value.clone();
        later.action(&g.erased)[mark] = value;
        let what = format!("an erasure and its action, of another {column}");
        cases.push(Case::new(what, later, &[mark, column], &[erased_at]));
    }

    let mut later = d.clone();
    *later.action(&g.erased) = d.before_erasure[&g.erased].clone();
    let retargeted = later.action(&g.bare);
    for (mark, column) in MARKS.into_iter().skip(1) {
        retargeted[mark] = erasure[column].clone();
    }
    let moved = later.row("erasures", "target_action_id", g.erased.as_str());
    moved["target_action_id"] = json!(g.bare);
    moved["original_params_hash"] = json!("");
    let what = "an erasure moved to another action";
    cases.push(Case::new(what, later, &[], &[erased_at]));

    let mut later = d.clone();
    let boundary = later.row("blocks", "block_number", 6);
    let slot = number(boundary, "last_chain_version") + 1;
    boundary["last_chain_version"] = json!(slot);
    later.row("blocks", "block_number", 7)["first_chain_version"] = json!(slot + 1);
    for block in [6, 7] {
        let what = format!("the boundary of blocks 6 and 7 moved, read of block {block}");
        cases.push(Case::new(what, later.clone(), &[], &[block]).naming(&["block"]));
    }

    all_are_found(d, &cases);
}

/// **Guarantee:** a row of the earlier export that is gone is found and named,
/// from any of the six files: with a gap in its place, with the whole chain
/// closed up and rebuilt over it, or with the end of the chain cut off and
/// other rows grown there.
///
/// **Kill mutations:** compare only the rows both exports hold; read a slot
/// the earlier export filled as a gap, exit 3; leave out a file.
#[test]
fn a_row_that_is_gone_is_found_whatever_was_rebuilt_over_it() {
    let mut g = grown();
    g.d.archive();
    let d = &g.d;
    let mut cases = Vec::new();
    let (bare, full) = (d.slot(&g.bare), d.slot(&g.full));
    let alone = d.of("actions").iter().find(|r| {
        let slot = r["response_chain_version"].as_i64();
        r["chain_version"].is_null() && slot.is_some()
    });
    let alone = number(alone.expect("premise"), "response_chain_version");
    for (what, slot) in [
        ("an action", bare),
        ("an event", bare + 1),
        ("a row that holds only its response", alone),
    ] {
        let mut later = d.clone();
        later.take_out(slot);
        let gap = format!("{what} gone, a gap left");
        cases.push(Case::new(gap, later.clone(), &[], &[slot]));
        later.close_up();
        let closed = format!("{what} gone, closed up");
        cases.push(Case::new(closed, later, &[], &[slot]));
    }

    let mut later = d.clone();
    for column in RESPONSE {
        later.action(&g.full)[column] = Value::Null;
    }
    later.close_up();
    let what = "a response gone, closed up";
    cases.push(Case::new(what, later, &[], &[full, full + 1]));

    let mut later = d.clone();
    *later.action(&g.erased) = d.before_erasure[&g.erased].clone();
    let erasures = later.of_mut("erasures");
    let erased_at = number(&erasures.pop().expect("the last erasure"), "chain_version");
    later.close_up();
    let what = "an erasure undone, closed up";
    cases.push(Case::new(what, later, &[], &[erased_at]));

    let last = d.last();
    // Slots 77 and 78 are in no block.
    let sealed = last - 2;
    let what = "the end of the chain cut off";
    cases.push(Case::new(what, d.cut(sealed), &[], &[last]));
    let mut later = d.cut(sealed);
    while later.last() < last + 3 {
        let id = later.call();
        later.action(&id)["id"] = json!(id_at(900 + later.last()));
    }
    let what = "the end of the chain cut off, and other calls there";
    cases.push(Case::new(what, later, &[], &[last]));

    let mut later = d.clone();
    later.of_mut("blocks").retain(|b| b["block_number"] != 7);
    cases.push(Case::new("the last block gone", later, &[], &[7]).naming(&["block"]));

    let mut later = d.clone();
    later
        .of_mut("snapshots")
        .retain(|s| s["action_id"] != g.full.as_str());
    later.action(&g.full)["snapshot_hash"] = json!("");
    cases.push(Case::new("a snapshot gone", later, &[], &[full]).naming(&["snapshot"]));

    let mut later = d.clone();
    let archived = later
        .of_mut("config_archive")
        .pop()
        .expect("a configuration");
    let address = &text(&archived, "content_hash")[..8];
    let what = "an archived configuration gone";
    cases.push(Case::new(what, later, &[], &[]).naming(&[address, "effective_rules"]));

    all_are_found(d, &cases);
}

/// **Guarantee:** what is missing or changed is placed by its runs of slots:
/// a run is given by its ends and not slot by slot, and a slot between two
/// runs, which nothing happened to, is not named. The result counts the rows
/// missing as missing, and the changed as changed.
///
/// **Kill mutations:** list every slot; give the first and the last as one
/// run; take one count for the other in the result.
#[test]
fn what_is_missing_or_changed_is_placed_by_its_runs_of_slots() {
    // Neither export holds a number of rows that reads as one of these slots.
    let mut d = Deployment::load(DEMO);
    while d.last() < 170 {
        d.call();
    }
    let touched = || (101..=110).chain(121..=130);
    let mut gone = d.clone();
    let mut edited = d.clone();
    for slot in touched() {
        gone.take_out(slot);
        edited.row("actions", "chain_version", slot)["model_id"] = json!("another-model");
    }
    let mut wrong = Vec::new();
    for (what, later, count) in [
        ("twenty actions gone", gone, "20 missing"),
        ("a column of twenty", edited, "20 changed"),
    ] {
        let compared = exports(&d, &later);
        let text = compared.lines();
        let mut unplaced = Vec::new();
        for slot in touched().filter(|slot| !names_number(&text, *slot)) {
            unplaced.push(format!("slot {slot} is not named"));
        }
        for slot in (111..=120).filter(|slot| names_number(&text, *slot)) {
            unplaced.push(format!("slot {slot} is named, and nothing happened to it"));
        }
        for slot in (102..=109).chain(122..=129) {
            if runs(&text).contains(&(slot, slot)) {
                unplaced.push(format!("slot {slot} is named apart from its run"));
            }
        }
        if !text.lines().last().is_some_and(|l| l.contains(count)) {
            unplaced.push(format!("the result does not say {count}"));
        }
        wrong.extend(compared.verdict(what, 1, unplaced));
    }
    assert_all_hold(&wrong, 2);
}

/// **Guarantee:** a run of slots is of one class of row: all there are of it
/// between the two ends, whatever leaves of others hold slots there, and the
/// line says so. It does not when one is left out: a row between the two, or
/// one that shares its slot with an end, as two of a forged export may.
///
/// **Kill mutations:** say it of any run, or of none; run past a row nothing
/// happened to.
#[test]
fn a_run_says_when_it_is_all_there_are_between_its_ends() {
    let g = grown();
    let actions = [&g.full, &g.bare, &g.truncated].map(|id| g.d.slot(id));
    let last = g.d.last();
    let mut forged = g.d.clone();
    let mut twin = forged.row("events", "chain_version", last).clone();
    twin["id"] = json!(id_at(906));
    forged.of_mut("events").push(twin);
    let mut wrong = Vec::new();
    let mut check = |what: &str, earlier: &Deployment, file: &str, slots: &[i64], all: bool| {
        let column = if file == "events" {
            "signature"
        } else {
            "model_id"
        };
        let mut later = g.d.clone();
        for slot in slots {
            later.row(file, "chain_version", *slot)[column] = json!("another");
        }
        let compared = exports(earlier, &later);
        let text = compared.lines().to_lowercase();
        let line = text.lines().find(|l| names_word(l, column)).unwrap_or("");
        let run = runs(line).contains(&(slots[0], slots[slots.len() - 1]));
        let said = names_word(line, "all") || names_word(line, "every");
        let holds = if all { run && said } else { !said };
        let found = (!holds).then(|| format!("all there are: {all}, and the line: {line}"));
        wrong.extend(compared.verdict(what, 1, found.into_iter().collect()));
    };
    let ends = [actions[0], actions[2]];
    check("three actions", &g.d, "actions", &actions, true);
    check("two of the three", &g.d, "actions", &ends, false);
    let events = [actions[1] + 1, last];
    check("one of two in a slot", &forged, "events", &events, false);
    assert_all_hold(&wrong, 3);
}

/// **Guarantee:** when either export carries two rows under one key, each of
/// them must say what the row of the other says: a copy that says otherwise is
/// a change, before the true one or after it, and a copy that says the same is
/// not. An archived configuration holds no slot, so a bundle can carry its row
/// twice and still verify on its own.
///
/// **Kill mutations:** keep the first row of a key, or the last, of either
/// export.
#[test]
fn a_second_row_under_an_earlier_key_must_say_the_same() {
    let g = grown();
    let earlier = g.d.export("earlier");
    let mut wrong = Vec::new();
    let mut same = g.d.clone();
    let row = same.row("config_archive", "kind", "cve_feed").clone();
    same.of_mut("config_archive").push(row.clone());
    let what = "a second row that says the same";
    wrong.extend(compare(&earlier.0, &same.export("later").0).clean(what));
    for column in ["archived_at_utc", "metadata"] {
        let mut altered = row.clone();
        altered[column] = other(&altered[column]);
        for (place, at) in [("before", 0), ("after", g.d.of("config_archive").len())] {
            let mut both = g.d.clone();
            both.of_mut("config_archive").insert(at, altered.clone());
            let both = both.export("both");
            for (which, earlier, later) in [
                ("later", &earlier.0, &both.0),
                ("earlier", &both.0, &earlier.0),
            ] {
                let what =
                    format!("{which}: a second row {place} the true one, of another {column}");
                wrong.extend(compare(earlier, later).differs(&what, &[column], &[]));
            }
        }
    }
    assert_all_hold(&wrong, 9);
}

/// **Guarantee:** a row that differs, and that cannot be read in one of the two
/// exports, is a row changed, and hides nothing. It holds a number out of the
/// range of a double, a lone surrogate or more nesting than the reader follows,
/// and its bundle verifies on its own. A line of its class places it and says
/// that it cannot be read, `RESULT` counts it, and the rest is reported: here a
/// column at a later slot of the same file, and a row gone and a column in
/// later files. The same line in both exports is no change.
///
/// **Kill mutations:** stop at a row that cannot be read, its file or the whole
/// comparison; pass over it; leave it out of the count; do this for one of the
/// two exports alone; read a line that is the same in both.
#[test]
fn a_row_that_cannot_be_read_is_changed_and_hides_no_other() {
    let g = grown();
    let (full, untold, last) = (g.d.slot(&g.full), g.d.slot(&g.untold), g.d.last());
    let mut later = g.d.cut(last - 1);
    later.action(&g.untold)["model_id"] = json!("another");
    later.row("blocks", "block_number", 7)["created_at"] = json!(at(600));

    // The one action with a score of 12 is `full`.
    let score = |value: &str| format!("\"blast_radius_score\":{value}");
    let nested = "[".repeat(200) + &"]".repeat(200);

    let both = || [g.d.export("earlier"), later.export("later")];
    let good = both();
    let mut wrong = Vec::new();
    for (what, value) in [
        ("a number no double holds", "1e999"),
        ("a lone surrogate", "\"\\ud800\""),
        ("two hundred levels", nested.as_str()),
    ] {
        let bad = both();
        for folder in &bad {
            folder.edit("actions.jsonl", &score("12"), &score(value));
        }
        let same = compare(&bad[0].0, &bad[0].0);
        wrong.extend(same.clean(&format!("{what}, the same in both")));
        for (side, compared) in [
            ("the earlier", compare(&bad[0].0, &good[1].0)),
            ("the later", compare(&good[0].0, &bad[1].0)),
        ] {
            let text = compared.lines().to_lowercase();
            let failed = |word: &str, n: i64| {
                let mut lines = text.lines().filter(|l| l.contains("[fail]"));
                lines.find(|l| l.contains(word) && names_number(l, n))
            };
            let row = failed("actions", full).unwrap_or("");
            let unread = row.contains("read") || row.contains("parse");
            let result = text.lines().next_back().unwrap_or("");
            let unsaid = [
                ("the row", !row.is_empty()),
                ("that it cannot be read", unread),
                ("a later slot", failed("model_id", untold).is_some()),
                ("the event gone", failed("events", last).is_some()),
                ("a later file", failed("created_at", 7).is_some()),
                ("three changed, in RESULT", names_number(result, 3)),
                ("exit 0, the later alone", compared.alone.code == 0),
            ]
            .into_iter()
            .filter(|(_, said)| !said)
            .map(|(fact, _)| format!("missing: {fact}"))
            .collect();
            wrong.extend(compared.verdict(&format!("{what}, in {side}"), 1, unsaid));
        }
    }
    assert_all_hold(&wrong, 9);
}

// ── What Pylae does to an action after writing it ──────────────────────────

/// A small deterministic generator (xorshift): a history that fails is the
/// same one on every run.
struct Dice(u64);

impl Dice {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    /// A number below `sides`.
    fn roll(&mut self, sides: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 >> 40).expect("24 bits") % sides
    }
}

fn standing(row: &Value) -> bool {
    row["redacted_at"].is_null() && !row["chain_version"].is_null()
}

/// Only a call that was let through reaches a server.
fn let_through(row: &Value) -> bool {
    standing(row) && row["decision"] == "allow"
}

fn in_progress(row: &Value) -> bool {
    let_through(row) && RESPONSE.iter().all(|column| row[*column].is_null())
}

fn cost_reserved(row: &Value) -> bool {
    standing(row) && row["cost_estimated"] == true && row["cost_settled_at"].is_null()
}

impl Deployment {
    /// One of the actions `wanted` holds for, or `new` when there is none.
    fn pick(
        &mut self,
        dice: &mut Dice,
        wanted: fn(&Value) -> bool,
        new: fn(&mut Self) -> String,
    ) -> String {
        let rows = self.of("actions").iter().filter(|r| wanted(r));
        let ids: Vec<String> = rows.map(|r| text(r, "id")).collect();
        match ids.len() {
            0 => new(self),
            n => ids[dice.roll(n)].clone(),
        }
    }
}

type Step = fn(&mut Deployment, &mut Dice);

/// All a deployment does between two exports.
const STEPS: [(&str, Step); 17] = [
    ("a call", |d, _| {
        d.call();
    }),
    ("a call whose cost is reserved", |d, _| {
        d.reserved_call();
    }),
    ("a truncated call and its snapshot", |d, _| {
        d.truncated_call();
    }),
    ("the response to a call in progress", |d, dice| {
        let id = d.pick(dice, in_progress, Deployment::call);
        d.respond(&id);
    }),
    ("the same, with its count of tokens", |d, dice| {
        let id = d.pick(dice, in_progress, Deployment::call);
        d.respond(&id);
        d.action(&id)["response_tokens"] = json!(45);
    }),
    ("the same, and then its erasure", |d, dice| {
        let id = d.pick(dice, in_progress, Deployment::call);
        d.respond(&id);
        d.erase(&id, "dpo-prod", "subject_request: Art.17");
    }),
    ("the response to a call erased in progress", |d, dice| {
        let id = d.pick(dice, in_progress, Deployment::call);
        d.erase(&id, "dpo-prod", "subject_request: Art.17");
        // Neither what it says nor a leaf of it is kept: its times are.
        d.action(&id)["latency_us"] = json!(200);
        d.action(&id)["upstream_latency_us"] = json!(100);
    }),
    ("a response with no action leaf", |d, _| d.response_only()),
    ("a reserved cost settled", |d, dice| {
        let id = d.pick(dice, cost_reserved, Deployment::reserved_call);
        d.settle(&id);
    }),
    ("a type of personal data found", |d, dice| {
        let id = d.pick(dice, let_through, Deployment::call);
        let pii_type = format!("type_{}", d.last());
        d.detect(&id, &pii_type);
    }),
    ("a security mark added", |d, dice| {
        let id = d.pick(dice, let_through, Deployment::call);
        let mark = format!("mark_{}", d.last());
        d.action(&id)["security_flags"][mark] = json!("raised");
    }),
    ("an erasure a person asked for", |d, dice| {
        let id = d.pick(dice, standing, Deployment::call);
        d.erase(&id, "dpo-prod", "subject_request: Art.17");
    }),
    ("an erasure by retention", |d, dice| {
        let id = d.pick(dice, standing, Deployment::call);
        d.erase(&id, "system", "retention: past its horizon");
    }),
    ("an event", |d, _| {
        d.event();
    }),
    ("a configuration archived", |d, _| d.archive()),
    ("a block sealed", |d, _| d.seal()),
    ("a slot lost", |d, _| d.lose()),
];

/// A deployment's history: the export taken after some steps, the state after
/// some more, and what those were.
fn history(seed: u64) -> (Deployment, Deployment, Vec<&'static str>) {
    let mut dice = Dice::new(seed);
    let mut d = grown().d;
    let step = |d: &mut Deployment, dice: &mut Dice| {
        let (name, step) = STEPS[dice.roll(STEPS.len())];
        step(d, dice);
        name
    };
    for _ in 0..dice.roll(8) {
        step(&mut d, &mut dice);
    }
    let earlier = d.clone();
    let steps = 1 + dice.roll(12);
    let since = (0..steps).map(|_| step(&mut d, &mut dice)).collect();
    (earlier, d, since)
}

/// **Guarantee:** nothing Pylae does between two exports is missing or
/// changed: the response to a call in progress, a reserved cost settled, a
/// type or a mark added, an official erasure, for a person or by retention,
/// and every row added. Each alone, and in histories of many: the bundle exits
/// as it does alone, 0, or 3 when a slot was lost.
///
/// **Kill mutations:** refuse any of them; hold the later export's own rows
/// against it; ask for a response in full, when a call has no count of tokens.
#[test]
fn whatever_pylae_does_between_two_exports_is_no_change() {
    let base = grown().d;
    let mut cases = Vec::new();
    for (name, step) in STEPS {
        let mut later = base.clone();
        step(&mut later, &mut Dice::new(1));
        cases.push((name.to_string(), base.clone(), later));
    }
    for seed in 1..=40 {
        let (earlier, later, since) = history(seed);
        cases.push((format!("history {seed}, {since:?}"), earlier, later));
    }
    let wrong = each(&cases, |(what, earlier, later)| {
        exports(earlier, later).clean(what)
    });
    assert_all_hold(&wrong, cases.len());
}

/// **Guarantee:** what is admitted is that and nothing beside it. A call that
/// was not let through gets no response later, and no type or mark; a response
/// already written gets no leaf later, and one that held nothing gets no
/// words; a cost nobody reserved is not settled, and one settled is not
/// settled again; a row emptied with no erasure is a change, though it bears
/// the marks of the erasure of another, and so is one emptied of more than an
/// erasure clears, or marked otherwise than its erasure says; and what an
/// erasure clears gets no other value, with it or later.
///
/// **Kill mutations:** admit any of it of a call that was blocked, or held for
/// approval; admit a response over one already written, or look at its hash
/// alone; admit any settlement, or a second one of a cost that stays an
/// estimate; take an emptied row for an erased one; take the erasure of any
/// action for that of this one; pass a whole row because it was erased; read
/// the marks apart from the erasure's row; let an erased row gain marks.
#[test]
fn what_is_admitted_is_that_and_nothing_beside_it() {
    let g = grown();
    let d = &g.d;
    let mut cases = Vec::new();

    let mut later = d.clone();
    later.stamp_response(&g.unstamped);
    let slots = [d.slot(&g.unstamped), later.last()];
    let what = "a leaf for a response already written";
    cases.push(Case::new(what, later, &["response_raw_hash"], &slots));

    for decision in ["block", "escalate"] {
        let mut rows = d.of("actions").iter();
        let row = rows.find(|r| r["decision"] == decision && r["pii_detected"].is_null());
        let id = text(row.expect("one of the demo's"), "id");
        let slots = [d.slot(&id)];
        let mut answered = d.clone();
        answered.write_response(&id);
        let what = format!("a response to a call: {decision}");
        let named = ["response_summary", "latency_us"];
        cases.push(Case::new(what, answered.clone(), &named, &slots));
        answered.stamp_response(&id);
        let what = format!("a response to a call, with its leaf: {decision}");
        cases.push(Case::new(
            what,
            answered,
            &["response_chain_version"],
            &slots,
        ));
        let mut typed = d.clone();
        typed.detect(&id, "email");
        let what = format!("a type found in a call: {decision}");
        cases.push(Case::new(what, typed, &["pii_detected"], &slots));
        let mut marked = d.clone();
        marked.action(&id)["security_flags"]["reviewed"] = json!(true);
        let what = format!("a mark on a call: {decision}");
        cases.push(Case::new(what, marked, &["security_flags"], &slots));
    }

    let mut later = d.clone();
    later.settle(&g.bare);
    let what = "a cost settled that was never reserved";
    let slots = [d.slot(&g.bare)];
    let named = ["cost_microcents", "cost_settled_at"];
    cases.push(Case::new(what, later, &named, &slots));

    let slots = [d.slot(&g.full)];
    let mut emptied = d.clone();
    for column in CLEARED.into_iter().filter(|c| *c != "request_params") {
        emptied.action(&g.full)[column] = Value::Null;
    }
    let named = [
        "evaluation_trace",
        "metadata",
        "pii_detected",
        "security_flags",
    ];
    let what = "a row emptied of what no leaf commits, with no erasure";
    cases.push(Case::new(what, emptied.clone(), &named, &slots));
    emptied.action(&g.full)["request_params"] = Value::Null;
    let named = ["request_params", "evaluation_trace"];
    let what = "a row emptied of all an erasure clears, with no erasure";
    cases.push(Case::new(what, emptied.clone(), &named, &slots));
    emptied.erase(&g.bare, "dpo-prod", "subject_request: Art.17");
    let what = "a row emptied, and the erasure of another";
    cases.push(Case::new(what, emptied.clone(), &named, &slots));
    emptied.rebuild();
    let marked = emptied.action(&g.bare).clone();
    for (mark, _) in MARKS {
        emptied.action(&g.full)[mark] = marked[mark].clone();
    }
    let named = ["request_params", "redacted_marker_hash"];
    let what = "a row emptied, with the marks of the erasure of another";
    cases.push(Case::new(what, emptied, &named, &slots));

    let mut erased = d.clone();
    let erased_at = erased.erase(&g.full, "dpo-prod", "subject_request: Art.17");
    for column in [
        "session_id",
        "model_id",
        "latency_us",
        "cost_microcents",
        "abc_id",
    ] {
        let mut later = erased.clone();
        later.action(&g.full)[column] = Value::Null;
        let what = format!("an erasure that clears {column} too");
        cases.push(Case::new(what, later, &[column], &slots));
    }
    for (mark, _) in MARKS.into_iter().skip(1) {
        let mut later = erased.clone();
        let row = later.action(&g.full);
        row[mark] = other(&row[mark]);
        let what = format!("an erasure since, and another {mark} on its action");
        cases.push(Case::new(what, later, &[mark], &[slots[0], erased_at]));
    }

    // Before 0.2.1 an erasure left these, so the bundle verifies with a note.
    let flags = json!({ "firewall_flagged": false });
    for (row, state, id, column, value) in [
        ("erased before", d, &g.erased, "security_flags", flags),
        (
            "erased before",
            d,
            &g.erased,
            "response_hash",
            json!("ab".repeat(32)),
        ),
        (
            "erased before",
            d,
            &g.erased,
            "resource_uri",
            json!("res://a"),
        ),
        (
            "erased since",
            &erased,
            &g.full,
            "resource_uri",
            json!("res://b"),
        ),
    ] {
        let mut later = state.clone();
        later.identity["tool_version"] = json!("0.2.0");
        later.action(id)[column] = value;
        let what = format!("another {column} on a row {row}");
        cases.push(Case::new(what, later, &[column], &[d.slot(id)]));
    }

    all_are_found(d, &cases);

    // A cost the server did not tell is settled as the estimate it was, and an
    // answer that held nothing leaves its size and its times.
    let mut before = d.clone();
    before.settle(&g.reserved);
    before.action(&g.reserved)["cost_estimated"] = json!(true);
    let silent = before.call();
    for (column, value) in [
        ("response_size_bytes", 36),
        ("latency_us", 200),
        ("upstream_latency_us", 100),
    ] {
        before.action(&silent)[column] = json!(value);
    }
    let mut settled = before.clone();
    settled.action(&g.reserved)["cost_microcents"] = json!(9);
    settled.action(&g.reserved)["cost_settled_at"] = json!(at(601));
    let mut worded = before.clone();
    worded.write_response(&silent);
    let costs = ["cost_microcents", "cost_settled_at"];
    let words = ["response_summary", "response_hash"];
    let slots = [&g.reserved, &silent].map(|id| before.slot(id));
    let cases = [
        Case::new("a cost settled again", settled, &costs, &slots[..1]),
        Case::new("words for an answer with none", worded, &words, &slots[1..]),
    ];
    all_are_found(&before, &cases);
}

/// **Guarantee:** what is admitted is said: how many actions received their
/// response since the earlier export, how many had their cost settled, how
/// many gained types or marks and how many were erased, each called what it
/// is, and the slots of all of them. The result counts the erased, and the
/// others, each action once.
///
/// **Kill mutations:** pass any of the four in silence; give one the name of
/// another; count the erasures the earlier export already held; leave either
/// count out of the result.
#[test]
fn what_pylae_did_since_is_counted_and_placed() {
    let mut d = Deployment::load(DEMO);
    let calls: Vec<String> = (0..70).map(|_| d.reserved_call()).collect();
    let earlier = d.clone();
    let mut groups = Vec::new();
    let mut from = 0;
    for (what, count, called) in [
        ("received their response", 16, "response"),
        ("had their cost settled", 17, "cost"),
        ("gained types and marks", 18, "flags"),
        ("were erased", 19, "erased"),
    ] {
        let mut slots = Vec::new();
        for id in &calls[from..from + count] {
            let before = d.last();
            match count {
                16 => d.respond(id),
                17 => d.settle(id),
                18 => {
                    d.detect(id, "email");
                    d.action(id)["security_flags"] = json!({ "firewall_flagged": true });
                }
                _ => {
                    d.erase(id, "dpo-prod", "subject_request: Art.17");
                }
            }
            // Where the action is, or where the leaf of what happened to it is.
            let own = d.slot(id);
            slots.push([own, if d.last() > before { d.last() } else { own }]);
        }
        groups.push((what, count, called, slots));
        from += count;
    }

    let compared = exports(&earlier, &d);
    let text = compared.lines();
    let mut unsaid = Vec::new();
    let counted = |line: &str, count: i64| runs(line).contains(&(count, count));
    for (what, count, called, slots) in groups {
        let count = i64::try_from(count).expect("a count");
        let mut notes = text.lines().filter(|l| !l.starts_with("RESULT"));
        if !notes.any(|l| counted(l, count) && names_word(l, called)) {
            unsaid.push(format!(
                "{count} actions {what}, and it does not say how many"
            ));
        }
        let lost = slots
            .iter()
            .filter(|s| !s.iter().any(|s| names_number(&text, *s)));
        let lost: Vec<i64> = lost.map(|s| s[0]).collect();
        if !lost.is_empty() {
            unsaid.push(format!(
                "{count} actions {what}, and it does not place {lost:?}"
            ));
        }
    }
    // The first 51 were answered, settled or marked, and the other 19 erased.
    let result = text.lines().last().unwrap_or("");
    for count in [16 + 17 + 18, 19] {
        if !counted(result, count) {
            unsaid.push(format!("the result does not count {count}: {result}"));
        }
    }
    let wrong: Vec<String> = compared
        .verdict("four kinds of change Pylae makes", 0, unsaid)
        .into_iter()
        .collect();
    assert_all_hold(&wrong, 1);
}

/// **Guarantee:** the real exports hold against their own past. Each against
/// itself; the conformance bundle, as its producer wrote it, against the
/// export of every earlier slot, some with a call in progress; and the demo of
/// 0.2.1, blocks out of order and with or without its empty `snapshots.jsonl`,
/// against the deployment grown from it and exported by a later version.
///
/// **Kill mutations:** hold the order of the rows, `identity.json` or
/// `REPORT.md` against the bundle; match rows by their place in the file.
#[test]
fn the_real_exports_compare_clean_with_their_own_past() {
    let mut wrong = Vec::new();
    for fixture in [DEMO, CONFORMANCE] {
        let fixture = Path::new(fixture);
        wrong.extend(compare(fixture, fixture).clean("an export and itself"));
    }
    let conformance = Deployment::load(CONFORMANCE);
    for slot in 1..=conformance.last() {
        let earlier = conformance.cut(slot).export("earlier");
        let compared = compare(&earlier.0, Path::new(CONFORMANCE));
        wrong.extend(compared.clean(&format!("the conformance bundle and its slots to {slot}")));
    }
    let later = grown().d.export("later");
    wrong.extend(compare(Path::new(DEMO), &later.0).clean("the demo, and its deployment since"));
    let older = Folder::copy_of(DEMO, "earlier");
    std::fs::remove_file(older.0.join("snapshots.jsonl")).expect("remove snapshots.jsonl");
    older.edit_manifest(|m| {
        let files = m["files"].as_array_mut().expect("files");
        files.retain(|e| e["name"] != "snapshots.jsonl");
    });
    wrong.extend(compare(&older.0, &later.0).clean("the demo with no snapshots.jsonl"));
    let slots = usize::try_from(conformance.last()).expect("a count");
    assert_all_hold(&wrong, 4 + slots);
}

/// **Guarantee:** a column that is absent is one that is null, and an instant
/// written with `Z` is the same one with `+00:00`, in any file and on either
/// side.
///
/// **Kill mutations:** compare the text of the rows; hold an absent column
/// against a null one; compare the instants as strings.
#[test]
fn a_value_written_the_other_way_is_the_same_value() {
    let d = grown().d;
    let mut absent = d.clone();
    let mut offset = d.clone();
    for file in FILES {
        for row in absent.of_mut(file) {
            row.as_object_mut()
                .expect("a row")
                .retain(|_, v| !v.is_null());
        }
        for column in [
            "timestamp",
            "cost_settled_at",
            "redacted_at",
            "response_chain_timestamp",
            "created_at",
            "archived_at_utc",
        ] {
            for row in offset.of_mut(file) {
                let instant = row[column].as_str().and_then(|s| s.strip_suffix('Z'));
                if let Some(instant) = instant.map(|s| format!("{s}+00:00")) {
                    row[column] = json!(instant);
                }
            }
        }
    }
    let mut erased = d.clone();
    let id = erased.call();
    let before = erased.clone();
    erased.erase(&id, "dpo-prod", "subject_request: Art.17");
    let row = erased.action(&id);
    row["redacted_at"] = json!(normalize_timestamp(&text(row, "redacted_at")));
    let wrong = each(
        &[
            (
                "an erasure since, its instant in both forms",
                &before,
                &erased,
            ),
            ("absent in the later export", &d, &absent),
            ("absent in the earlier export", &absent, &d),
            ("+00:00 in the later export", &d, &offset),
            ("+00:00 in the earlier export", &offset, &d),
        ],
        |(what, earlier, later)| exports(earlier, later).clean(what),
    );
    assert_all_hold(&wrong, 5);
}

// ── What the verifier does not know ────────────────────────────────────────

/// **Guarantee:** a column the verifier does not know is not judged, and the
/// report names it: here one in each file, whose value differs between the two
/// exports, or which only one of them carries, as when a later version writes
/// one more.
///
/// **Kill mutations:** hold an unknown column against the bundle; pass it in
/// silence.
#[test]
fn a_column_the_verifier_does_not_know_is_named_and_not_judged() {
    let base = grown().d;
    let marked = |value: &str| {
        let mut d = base.clone();
        for file in FILES {
            for row in d.of_mut(file) {
                row[format!("unheard_of_in_{file}")] = json!(value);
            }
        }
        d
    };
    let mut wrong = Vec::new();
    for (what, earlier, later) in [
        ("in both", marked("one"), marked("two")),
        ("in the earlier", marked("one"), base.clone()),
        ("in the later", base.clone(), marked("two")),
    ] {
        let compared = exports(&earlier, &later);
        let text = compared.lines();
        let columns = FILES.map(|file| format!("unheard_of_in_{file}"));
        let unnamed = columns.iter().filter(|c| !names_word(&text, c));
        let unnamed = unnamed.map(|c| format!("{c} is not named")).collect();
        wrong.extend(compared.verdict(what, 0, unnamed));
    }
    assert_all_hold(&wrong, 3);
}

/// **Guarantee:** a column's name is the bundle's text, and reaches the
/// terminal escaped: one that carries a line `RESULT: OK`, an escape sequence
/// and a right-to-left override adds no line to the report, whose one `RESULT`
/// is still the last.
///
/// **Kill mutation:** print the name of an unknown column raw.
#[test]
fn a_column_name_writes_no_line_of_the_report() {
    let mut earlier = grown().d;
    let name = "x\u{1b}[2J\r\nRESULT: OK FORGED\u{202e}\u{2028}";
    earlier.of_mut("actions")[0][name] = json!(1);
    let mut later = earlier.clone();
    later.of_mut("actions")[0][name] = json!(2);
    let compared = exports(&earlier, &later);
    let mut wrong = Vec::new();
    if !compared.held.stdout.contains("FORGED") {
        wrong.push("the column is not named".to_string());
    }
    let raw = |c: &char| {
        (c.is_control() && !matches!(c, '\n' | '\r'))
            || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{2028}' | '\u{2029}')
    };
    let raw: Vec<char> = compared.held.stdout.chars().filter(raw).collect();
    if !raw.is_empty() {
        wrong.push(format!("the report carries raw {raw:?}"));
    }
    let wrong: Vec<String> = compared
        .verdict("a column named as a line of the report", 0, wrong)
        .into_iter()
        .collect();
    assert_all_hold(&wrong, 1);
}

// ── The state of each export ───────────────────────────────────────────────

/// **Guarantee:** gaps are the later export's. A slot lost before both, or
/// after the earlier one, exits 3; one the earlier lacked and the later fills
/// is something added, and exits 0; one the earlier filled and the later lacks
/// is a row gone, and exits 1, even beside a gap that both have. And what a gap
/// leaves unjudged is compared all the same: the hashes after it, and the root
/// of the block it is in.
///
/// **Kill mutations:** take the exit code of either export's gaps; put a gap
/// before a missing row; leave the hashes out because Level 1 computes them.
#[test]
fn gaps_exit_3_only_when_nothing_is_missing() {
    let mut whole = Deployment::load(DEMO);
    for _ in 0..12 {
        whole.call();
    }
    let without = |slots: &[i64]| {
        let mut d = whole.clone();
        slots.iter().for_each(|slot| d.take_out(*slot));
        d
    };
    let mut wrong = Vec::new();
    for (what, earlier, later, code) in [
        ("a gap in both", without(&[70]), without(&[70]), 3),
        ("a gap after the earlier", whole.cut(72), without(&[74]), 3),
        ("a gap filled since", without(&[70]), whole.clone(), 0),
        ("a row gone", whole.clone(), without(&[70]), 1),
        (
            "a row gone beside a gap",
            without(&[68]),
            without(&[68, 72]),
            1,
        ),
    ] {
        wrong.extend(exports(&earlier, &later).verdict(what, code, Vec::new()));
    }

    let mut sealed = without(&[70]);
    sealed.seal();
    sealed.rebuild();
    let earlier = sealed.export("earlier");
    let mut relinked = sealed.clone();
    relinked.lost.insert(70, sha256_hex(b"another stamp"));
    let compared = compare(&earlier.0, &relinked.export("later").0);
    wrong.extend(compared.differs("other hashes after a gap", &["chain_hash"], &[71]));
    sealed.row("blocks", "block_number", 3)["merkle_root"] = json!("d".repeat(64));
    let compared = compare(&earlier.0, &sealed.write("later").0);
    let what = "another root for a block short of a leaf";
    wrong.extend(compared.differs(what, &["merkle_root"], &[3]));
    assert_all_hold(&wrong, 7);
}

/// **Guarantee:** the report says when the two may not be the ones meant. The
/// earlier reaches a higher slot, whatever leaf is there: it names both slots.
/// No leaf of the earlier is in the bundle: they are of two deployments, or the
/// chain was rebuilt from its first leaf. It says neither of two that reach the
/// same slot, or that share a leaf; nor the second of a bundle with no leaf,
/// which shows no chain.
///
/// **Kill mutations:** count the leaves of one file alone; say it of two that
/// reach the same slot; say it when a leaf is missing, and not all of them;
/// say it of a bundle that holds none; place the blocks by their order in the
/// file.
#[test]
fn the_report_says_when_the_two_may_not_be_the_ones_meant() {
    let d = grown().d;
    let demo = Deployment::load(DEMO);
    let reaches = |text: &str, slots: [i64; 2]| {
        text.lines().any(|line| {
            let named = runs(line).into_iter();
            named.filter(|(a, b)| a == b && slots.contains(a)).count() >= 2
        })
    };
    let mut wrong = Vec::new();
    // The last leaf an erasure, a response, an action and an event.
    for last in [73, 76, 77, 78] {
        let compared = exports(&d.cut(last), &demo);
        let said = reaches(&compared.lines(), [last, demo.last()]);
        let unsaid = (!said).then(|| "it does not name the two slots".to_string());
        let what = format!("the earlier reaches slot {last}, and the later 65");
        wrong.extend(compared.verdict(&what, 1, unsaid.into_iter().collect()));
    }

    let rebuilt_from = |slot: i64| {
        let mut later = demo.clone();
        later.row("actions", "chain_version", slot)["decision"] = json!("another");
        compare(Path::new(DEMO), &later.export("later").0)
    };
    let other = compare(Path::new(DEMO), Path::new(CONFORMANCE));
    let none = Deployment::load(CONFORMANCE).cut(0).export("later");
    let none = compare(Path::new(CONFORMANCE), &none.0);
    for (what, compared, says) in [
        ("another deployment", other, true),
        ("no leaf at all", none, false),
        ("rebuilt from the first leaf", rebuilt_from(1), true),
        ("rebuilt from the second leaf", rebuilt_from(2), false),
    ] {
        let text = compared.lines().to_lowercase();
        let mut found = Vec::new();
        if text.contains("deployment") != says {
            found.push(format!("two chains: {says}, and it does not say that"));
        }
        let rebuilt = what.starts_with("rebuilt");
        if rebuilt && reaches(&text, [demo.last(), demo.last()]) {
            found.push("it names the slots, and both reach the same".to_string());
        }
        // The demo writes its two blocks in descending order.
        let mut blocks = text.lines().filter(|l| l.contains("block"));
        if rebuilt && !blocks.any(|l| runs(l).contains(&(1, 2))) {
            found.push("blocks 1 and 2 are not given as a run".to_string());
        }
        wrong.extend(compared.verdict(what, 1, found));
    }
    assert_all_hold(&wrong, 8);
}

/// **Guarantee:** an export that is not intact exits 1, whichever of the two
/// it is, with nothing missing and nothing changed between them; and when it
/// is the earlier one, a line says that the earlier one is not, and none that
/// it is.
///
/// **Kill mutations:** hold the bundle to an export that was not verified; say
/// that the wrong one is not intact; give the earlier one an `[ok]`.
#[test]
fn either_export_that_is_not_intact_exits_1() {
    // Its REPORT.md is not the one its manifest lists: every row is the same.
    let altered = |tag: &str| {
        let folder = Folder::copy_of(CONFORMANCE, tag);
        std::fs::write(folder.0.join("REPORT.md"), "another report\n").expect("write REPORT.md");
        folder
    };
    let fixture = Path::new(CONFORMANCE);
    let (earlier, later) = (altered("earlier"), altered("later"));
    let mut wrong = Vec::new();
    wrong.extend(compare(fixture, fixture).clean("control: both intact"));

    let compared = compare(&earlier.0, fixture);
    let folder = earlier.0.file_name().expect("a name").to_string_lossy();
    let said = compared.held.stdout.lines().any(|line| {
        let lower = line.to_lowercase();
        let earlier = lower.contains("earlier") || line.contains(&*folder);
        let not_intact = ["not intact", "not verify", "fail", "discrepanc"];
        earlier && not_intact.iter().any(|said| lower.contains(said))
    });
    let mut unsaid = Vec::new();
    if !said {
        unsaid.push("no line says that it is the earlier one".to_string());
    }
    let mut good = compared.held.stdout.lines().filter(|l| l.contains("[ok]"));
    if let Some(line) = good.find(|l| l.contains("earlier")) {
        unsaid.push(format!("a line says that it is intact: {line}"));
    }
    wrong.extend(compared.verdict("the earlier not intact", 1, unsaid));

    let ran = compare(fixture, &later.0);
    assert_eq!(
        ran.alone.code, 1,
        "premise: not intact\n{}",
        ran.alone.stdout
    );
    if ran.held.code != 1 {
        wrong.push(format!(
            "the later not intact: exit {}, not 1",
            ran.held.code
        ));
    }
    assert_all_hold(&wrong, 3);
}

/// **Guarantee:** an export that cannot be read exits 2, whichever of the two
/// it is: no such folder, a name that is not Unicode, a file for a folder, a
/// row that repeats a member name (spec §9), which has two readings, or a row
/// that is a list and not an object. The error names the file and the line of
/// the row.
///
/// **Kill mutations:** read the earlier export with a reader that takes what
/// the verifier refuses; take one that cannot be read for an empty one; count
/// the row as changed; leave out where it is.
#[test]
fn either_export_that_cannot_be_read_exits_2() {
    let nowhere = unique("nowhere");
    let file = Path::new(CONFORMANCE).join("MANIFEST.json");
    let repeated = Folder::copy_of(CONFORMANCE, "repeated");
    let twice = "{\"model_id\":\"one\",\"id\":";
    repeated.edit("actions.jsonl", "{\"id\":", twice);
    // What the reader declares of an archived configuration, in its order.
    let listed = Folder::copy_of(CONFORMANCE, "listed");
    let archive = listed.read("config_archive.jsonl");
    let line = archive.lines().nth(2).expect("a third row");
    let row: Value = serde_json::from_str(line).expect("an object");
    let values = json!([row["content_hash"], row["kind"], row["content"]]);
    listed.edit("config_archive.jsonl", line, &values.to_string());
    #[cfg(windows)]
    let not_unicode: OsString =
        std::os::windows::ffi::OsStringExt::from_wide(&[u16::from(b'b'), 0xD800]);
    #[cfg(unix)]
    let not_unicode: OsString = std::os::unix::ffi::OsStringExt::from_vec(vec![b'b', 0xff]);

    let good = Path::new(CONFORMANCE);
    let mut wrong = Vec::new();
    wrong.extend(compare(good, good).clean("control: both read"));
    let (repeat, list) = (repeated.0.as_path(), listed.0.as_path());
    for (what, bad, place) in [
        ("no such folder", nowhere.as_path(), ["", ""]),
        ("no Unicode name", Path::new(&not_unicode), ["", ""]),
        ("a file", file.as_path(), ["", ""]),
        ("a repeated name", repeat, ["actions.jsonl", "line 1"]),
        ("a list", list, ["config_archive.jsonl", "line 3"]),
    ] {
        for (side, earlier, later) in [("the earlier", bad, good), ("the later", good, bad)] {
            let Ran { code, stderr, .. } = compare(earlier, later).held;
            if code != 2 {
                wrong.push(format!("{side}, {what}: exit {code}, not 2"));
            } else if !place.iter().all(|word| stderr.contains(word)) {
                wrong.push(format!("{side}, {what}: not {place:?}: {stderr}"));
            }
        }
    }
    assert_all_hold(&wrong, 11);
}

// ── The option ─────────────────────────────────────────────────────────────

/// A folder with two exports of one deployment in it, each by several names, to
/// run from inside it. Swapped, the first is missing rows of the second.
fn exports_named(earlier: &[&str], later: &[&str]) -> Folder {
    let folder = Folder::new("names");
    let cut = Deployment::load(CONFORMANCE).cut(5).export("cut");
    for name in earlier {
        copy(&cut.0, &folder.0.join(name));
    }
    for name in later {
        copy(Path::new(CONFORMANCE), &folder.0.join(name));
    }
    folder
}

/// **Guarantee:** the option goes before the bundle or after it, and its value
/// is the next argument as it is, though it starts with `-` or is `--` or the
/// name of an option; `--` ends the options, and what follows is the bundle.
///
/// **Kill mutations:** take the option only before the bundle; read its value
/// as an option; take the first folder for the earlier one; refuse a bundle
/// that starts with `-` after `--`.
#[test]
fn the_option_goes_on_either_side_and_takes_the_next_argument_as_it_is() {
    let earlier = ["old", "-old", "--", "--help", "--version", "--earlier"];
    let here = exports_named(&earlier, &["new", "-new"]);
    let cases: [&[&str]; 9] = [
        &["--earlier", "old", "new"],
        &["new", "--earlier", "old"],
        &["--earlier", "-old", "new"],
        &["--earlier", "--", "new"],
        &["--earlier", "--help", "new"],
        &["new", "--earlier", "--version"],
        &["--earlier", "--earlier", "new"],
        &["--earlier", "old", "--", "new"],
        &["--earlier", "old", "--", "-new"],
    ];
    let wrong = each(&cases, |list| {
        let ran = run_in(&here.0, &args(list));
        let why = ran.stderr.lines().next().unwrap_or("").trim().to_string();
        let compared = ran.stdout.contains("RESULT");
        (ran.code != 0 || !compared).then(|| format!("{list:?}: exit {}, not 0: {why}", ran.code))
    });
    assert_all_hold(&wrong, cases.len());
}

/// **Guarantee:** the option repeated, without a value, joined to it, with no
/// bundle or two, or beside `--help` or `--version`, is a usage error: exit 2,
/// the usage on stderr, and no verdict. Beside it, the same folders compared.
///
/// **Kill mutations:** keep the last of two `--earlier`; take the only folder
/// for both; let `--help` or `--version` answer beside it.
#[test]
fn the_option_misused_is_a_usage_error() {
    let here = exports_named(&["old"], &["new"]);
    let cases: [&[&str]; 15] = [
        &["--earlier", "old", "--earlier", "old", "new"],
        &["--earlier", "old", "new", "--earlier", "old"],
        &["--earlier"],
        &["new", "--earlier"],
        &["--earlier", "old"],
        &["--earlier", "old", "new", "new"],
        &["new", "--earlier", "old", "new"],
        &["--earlier", "old", "--", "new", "new"],
        &["--", "--earlier", "old", "new"],
        &["--earlier=old", "new"],
        &["--earlier", "old", "new", "--help"],
        &["--help", "--earlier", "old", "new"],
        &["-h", "--earlier", "old", "new"],
        &["--earlier", "old", "new", "--version"],
        &["--version", "--earlier", "old", "new"],
    ];
    let mut wrong = Vec::new();
    let control = run_in(&here.0, &args(&["--earlier", "old", "new"]));
    if control.code != 0 {
        let why = control.stderr.lines().next().unwrap_or("").trim();
        wrong.push(format!(
            "control, used as it is meant: exit {}, not 0: {why}",
            control.code
        ));
    }
    wrong.extend(each(&cases, |list| {
        let ran = run_in(&here.0, &args(list));
        let told = ran.stderr.contains("Usage") && !ran.stdout.contains("RESULT");
        (ran.code != 2 || !told).then(|| {
            let usage = ran.stderr.contains("Usage");
            format!("{list:?}: exit {}, usage on stderr: {usage}", ran.code)
        })
    }));
    assert_all_hold(&wrong, cases.len() + 1);
}

/// **Control:** without the option nothing changes: after `--`, a folder named
/// `--earlier` is the bundle, and its report is the one it gets by any other
/// name.
#[test]
fn a_folder_named_as_the_option_is_a_bundle_after_the_double_dash() {
    let here = exports_named(&[], &["--earlier"]);
    let ran = run_in(&here.0, &args(&["--", "--earlier"]));
    assert_eq!(ran.code, 0, "{}{}", ran.stdout, ran.stderr);
    let plain = run_in(Path::new("."), &args(&[CONFORMANCE]));
    assert_eq!(
        ran.stdout.replace("--earlier", CONFORMANCE),
        plain.stdout,
        "the report of a bundle held to nothing"
    );
}
