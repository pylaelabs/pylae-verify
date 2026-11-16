//! What the report prints is what the bundle is, and only that: its leaves
//! add up by class; a hash that is not ASCII is a discrepancy, not a crash;
//! and no string a bundle carries reaches the auditor's terminal raw — no
//! control character, no bidirectional or line-separator character, and no
//! line the bundle wrote.
//!
//! Each test runs the binary with a deadline, stdin closed, and reads what it
//! prints on both streams.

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

fn run(arg: impl AsRef<std::ffi::OsStr>, tag: &str) -> Ran {
    let path = std::env::temp_dir().join(format!(
        "pylae-verify-report-out-{tag}-{}.txt",
        std::process::id()
    ));
    let file = std::fs::File::create(&path).expect("an output file");
    let mut child = Command::new(env!("CARGO_BIN_EXE_pylae-verify"))
        .arg(arg.as_ref())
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
    let bytes = std::fs::read(&path).unwrap_or_default();
    let _ = std::fs::remove_file(&path);
    Ran {
        code: status.code().expect("an exit code"),
        out: String::from_utf8_lossy(&bytes).into_owned(),
    }
}

struct Copy(PathBuf);

impl Copy {
    fn of(src: &str, tag: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("pylae-verify-report-{tag}-{}", std::process::id()));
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

    fn append(&self, name: &str, rows: &[Value]) {
        let mut text = std::fs::read_to_string(self.0.join(name)).expect("read");
        for row in rows {
            text.push_str(&format!("{row}\n"));
        }
        self.write(name, &text);
    }

    fn first_row(&self, name: &str) -> Value {
        let text = std::fs::read_to_string(self.0.join(name)).expect("read");
        serde_json::from_str(text.lines().next().expect("a row")).expect("a row")
    }
}

impl Drop for Copy {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ── The leaves, by class ───────────────────────────────────────────────────

/// `leaves: N (actions A, responses R, erasures E, events V)`, read off the
/// report: N and the four classes.
fn leaves(out: &str) -> (u64, [u64; 4]) {
    let line = out
        .lines()
        .find(|l| l.starts_with("leaves: "))
        .unwrap_or_else(|| panic!("no leaves line\n{out}"));
    let number = |after: &str| -> u64 {
        let at = line
            .find(after)
            .unwrap_or_else(|| panic!("the leaves line names no {after:?}: {line}"))
            + after.len();
        line[at..]
            .chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>()
            .parse()
            .unwrap_or_else(|_| panic!("no number after {after:?}: {line}"))
    };
    (
        number("leaves: "),
        [
            number("actions "),
            number("responses "),
            number("erasures "),
            number("events "),
        ],
    )
}

/// **Guarantee:** the leaves line counts every leaf by its class — actions,
/// responses, erasures, events — and the four add up to the total. The
/// conformance bundle carries response leaves, so it names some.
#[test]
fn the_leaves_line_counts_every_class_and_adds_up() {
    for (fixture, tag) in [(CONFORMANCE, "leaves-conformance"), (DEMO, "leaves-demo")] {
        let ran = run(fixture, tag);
        let (total, classes) = leaves(&ran.out);
        assert_eq!(
            classes.iter().sum::<u64>(),
            total,
            "{fixture}: the classes add up to the total\n{}",
            ran.out
        );
        if fixture == CONFORMANCE {
            assert!(
                classes[1] > 0,
                "the conformance bundle's responses are counted"
            );
        }
    }
}

/// **Guarantee, with a slot two leaves hold:** the classes are counted over
/// the leaves placed in the chain, so they still add up to the total.
#[test]
fn the_leaves_line_adds_up_when_two_leaves_hold_a_slot() {
    let c = Copy::of(CONFORMANCE, "leaves-doubled");
    let mut twin = c.first_row("events.jsonl");
    twin["id"] = json!("a-second-row-for-the-slot");
    twin["chain_hash"] = json!("d".repeat(64));
    c.append("events.jsonl", &[twin]);
    let ran = run(&c.0, "leaves-doubled");
    assert_eq!(
        ran.code, 1,
        "premise: a slot two leaves hold fails\n{}",
        ran.out
    );
    let (total, classes) = leaves(&ran.out);
    assert_eq!(
        classes.iter().sum::<u64>(),
        total,
        "the classes add up to the total\n{}",
        ran.out
    );
}

// ── A hash that is not ASCII ───────────────────────────────────────────────

/// **Guarantee:** a hash of the bundle that is not ASCII is a value that does
/// not match, reported: exit 1, never a crash (exit 101).
#[test]
fn a_hash_that_is_not_ascii_is_a_discrepancy_not_a_crash() {
    let c = Copy::of(CONFORMANCE, "non-ascii-hash");
    let text = std::fs::read_to_string(c.0.join("config_archive.jsonl")).expect("read");
    let mut rows: Vec<Value> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("a row"))
        .collect();
    assert!(!rows.is_empty(), "premise: an archived row");
    // A one-byte character, then two-byte ones: the twelfth byte falls
    // inside a character.
    rows[0]["content_hash"] = json!(format!("a{}", "é".repeat(31)));
    let rewritten: String = rows.iter().map(|r| format!("{r}\n")).collect();
    c.write("config_archive.jsonl", &rewritten);
    let ran = run(&c.0, "non-ascii-hash");
    assert_eq!(
        ran.code, 1,
        "a hash that is not ASCII is a discrepancy\n{}",
        ran.out
    );
}

// ── No string of the bundle reaches the terminal raw ───────────────────────

/// The characters a terminal acts on or shows as something else: C0 controls
/// but the line feed between lines, DEL, C1 controls, the bidirectional
/// formatting characters, and the line and paragraph separators.
fn raw_control(out: &str) -> Vec<String> {
    out.chars()
        .filter(|c| {
            let u = *c as u32;
            (u < 0x20 && *c != '\n')
                || (0x7f..=0x9f).contains(&u)
                || matches!(
                    u,
                    0x061c | 0x200e | 0x200f | 0x202a..=0x202e | 0x2066..=0x2069 | 0x2028 | 0x2029
                )
        })
        .map(|c| format!("U+{:04X}", c as u32))
        .collect()
}

/// What a bundle injects: an escape sequence, a carriage return, a line
/// feed that would start a forged `[ok]` line, and a right-to-left override.
const INJECTED: &str = "\u{1b}[2J\r\n  [ok]   INJECTED\u{202e}";

/// Neither a raw control character nor a line the bundle wrote.
fn assert_nothing_raw(ran: &Ran, channel: &str) {
    let raw = raw_control(&ran.out);
    assert!(
        raw.is_empty(),
        "{channel}: the output carries raw {raw:?}\n{}",
        ran.out
    );
    assert!(
        !ran.out
            .lines()
            .any(|l| l.trim_start().starts_with("[ok]") && l.contains("INJECTED")),
        "{channel}: a line the bundle wrote\n{}",
        ran.out
    );
    assert!(
        ran.out.contains("INJECTED"),
        "{channel}: premise, the injected value is printed, escaped\n{}",
        ran.out
    );
}

/// **Guarantee:** an action's `id` the report names is printed escaped. Two
/// rows sharing an injected `id`, which the report names.
#[test]
fn an_action_id_reaches_the_terminal_escaped() {
    let c = Copy::of(CONFORMANCE, "raw-action-id");
    let mut row = c.first_row("actions.jsonl");
    row["id"] = json!(format!("id-{INJECTED}"));
    c.append("actions.jsonl", &[row.clone(), row]);
    let ran = run(&c.0, "raw-action-id");
    assert_nothing_raw(&ran, "an action id");
}

/// **Guarantee:** a note the report prints is printed escaped. An erased
/// row that keeps `response_hash`, exported by a version before the one
/// that clears it, is a note naming that version; the version carries the
/// injected value after a `-`, so it still reads as that version.
#[test]
fn a_note_reaches_the_terminal_escaped() {
    let c = Copy::of(DEMO, "raw-note");
    let text = std::fs::read_to_string(c.0.join("actions.jsonl")).expect("read");
    let mut kept = false;
    let rows: String = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let mut v: Value = serde_json::from_str(l).expect("a row");
            if !kept && !v["redacted_marker_hash"].is_null() {
                v["response_hash"] = json!("ab".repeat(32));
                kept = true;
            }
            format!("{v}\n")
        })
        .collect();
    assert!(kept, "premise: the demo erased an action");
    c.write("actions.jsonl", &rows);
    let version = format!("0.2.1-{INJECTED}");
    let mut identity = c.json("identity.json");
    identity["tool_version"] = json!(version);
    c.write("identity.json", &identity.to_string());
    let mut m = c.json("MANIFEST.json");
    m["tool_version"] = json!(version);
    std::fs::write(c.0.join("MANIFEST.json"), m.to_string()).expect("write MANIFEST");
    let ran = run(&c.0, "raw-note");
    assert!(
        ran.out
            .lines()
            .any(|l| l.starts_with("  [note]") && l.contains("response_hash")),
        "premise: the erasure is a note\n{}",
        ran.out
    );
    assert_nothing_raw(&ran, "a note");
}

/// **Guarantee:** the producer's version the report prints is printed
/// escaped — the same injected value in both files that name it.
#[test]
fn the_producer_version_reaches_the_terminal_escaped() {
    let c = Copy::of(DEMO, "raw-tool-version");
    let mut identity = c.json("identity.json");
    identity["tool_version"] = json!(format!("0.2.1{INJECTED}"));
    c.write("identity.json", &identity.to_string());
    let mut m = c.json("MANIFEST.json");
    m["tool_version"] = json!(format!("0.2.1{INJECTED}"));
    std::fs::write(c.0.join("MANIFEST.json"), m.to_string()).expect("write MANIFEST");
    let ran = run(&c.0, "raw-tool-version");
    assert_nothing_raw(&ran, "the producer version");
}

/// **Guarantee:** an archived row's unknown `kind`, which the report names,
/// is printed escaped.
#[test]
fn an_unknown_config_kind_reaches_the_terminal_escaped() {
    let c = Copy::of(CONFORMANCE, "raw-kind");
    let mut row = c.first_row("config_archive.jsonl");
    row["kind"] = json!(format!("kind-{INJECTED}"));
    c.append("config_archive.jsonl", &[row]);
    let ran = run(&c.0, "raw-kind");
    assert_nothing_raw(&ran, "a config kind");
}

/// **Guarantee:** a manifest entry's name, which the report names, is
/// printed escaped.
#[test]
fn a_manifest_entry_name_reaches_the_terminal_escaped() {
    let c = Copy::of(CONFORMANCE, "raw-entry");
    let mut m = c.json("MANIFEST.json");
    m["files"].as_array_mut().expect("files").push(json!({
        "name": format!("entry-{INJECTED}"),
        "sha256": sha256_hex(b""),
        "bytes": 0,
    }));
    std::fs::write(c.0.join("MANIFEST.json"), m.to_string()).expect("write MANIFEST");
    let ran = run(&c.0, "raw-entry");
    assert_nothing_raw(&ran, "a manifest entry name");
}

/// **Guarantee:** the folder named in the message of an unreadable bundle
/// (exit 2) is printed escaped: a folder that does not exist, whose name
/// carries an escape and a right-to-left override.
#[test]
fn the_folder_of_an_unreadable_bundle_reaches_the_terminal_escaped() {
    let name = std::env::temp_dir().join(format!(
        "pylae-verify-nowhere-\u{1b}[31m-INJECTED\u{202e}-{}",
        std::process::id()
    ));
    assert!(!name.exists(), "premise: the folder does not exist");
    let ran = run(&name, "raw-folder-exit-2");
    assert_eq!(ran.code, 2, "premise: unreadable\n{}", ran.out);
    let raw = raw_control(&ran.out);
    assert!(
        raw.is_empty(),
        "the output carries raw {raw:?}\n{}",
        ran.out
    );
}

/// **Guarantee:** a real bundle folder whose name carries what a terminal
/// acts on is printed escaped on the report's `bundle:` line. On Unix the
/// name carries the whole injected value; Windows refuses control characters
/// in a name, so there it carries a right-to-left override and a line
/// separator.
#[test]
fn a_bundle_folder_name_reaches_the_terminal_escaped() {
    let parent =
        std::env::temp_dir().join(format!("pylae-verify-report-folder-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&parent);
    std::fs::create_dir_all(&parent).expect("a parent");
    let injected = if cfg!(windows) {
        "\u{202e}INJECTED\u{2028}".to_string()
    } else {
        INJECTED.to_string()
    };
    let dir = parent.join(format!("bundle-{injected}"));
    std::fs::create_dir_all(&dir).expect("the folder");
    for e in std::fs::read_dir(DEMO).expect("read the fixture") {
        let e = e.expect("an entry");
        std::fs::copy(e.path(), dir.join(e.file_name())).expect("copy");
    }
    let ran = run(&dir, "raw-folder");
    let _ = std::fs::remove_dir_all(&parent);
    assert_nothing_raw(&ran, "the bundle folder");
}

/// **Control:** the fixtures' reports carry no raw control character.
#[test]
fn the_fixtures_reports_carry_nothing_raw() {
    for (fixture, tag) in [(DEMO, "plain-demo"), (CONFORMANCE, "plain-conformance")] {
        let ran = run(Path::new(fixture), tag);
        assert_eq!(ran.code, 0, "{fixture}\n{}", ran.out);
        assert!(raw_control(&ran.out).is_empty(), "{fixture}\n{}", ran.out);
    }
}
