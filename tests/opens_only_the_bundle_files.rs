//! The verifier opens, in the folder it is given, only the files spec §9
//! lists. Nothing else a bundle brings is opened: a `MANIFEST.json` entry
//! naming anything else is a discrepancy, and a bundle folder that is a link,
//! or one of its nine files that is a link or not a regular file, leaves the
//! bundle unreadable. An honest bundle verifies, copied in any ordinary way.
//!
//! Each test runs the binary with a deadline — stdin closed, polled with
//! `try_wait`, killed when the deadline passes, which fails the test — so a
//! regression that hangs never hangs CI. None touches the network or
//! `/dev/zero`.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use pylae_verify::canonical::sha256_hex;
use serde_json::{json, Value};

const DEMO: &str = "tests/fixtures/demo-bundle";
const CONFORMANCE: &str = "tests/fixtures/conformance-bundle";

/// The nine files spec §9 lists.
#[cfg_attr(not(unix), allow(dead_code))]
const NINE: [&str; 9] = [
    "MANIFEST.json",
    "identity.json",
    "actions.jsonl",
    "erasures.jsonl",
    "events.jsonl",
    "blocks.jsonl",
    "config_archive.jsonl",
    "snapshots.jsonl",
    "REPORT.md",
];

const DEADLINE: Duration = Duration::from_secs(30);

/// What the binary did: its exit code and its report.
struct Ran {
    code: i32,
    report: String,
}

/// Run the binary on `arg` with stdin closed, its output to a file, polled
/// until it exits or the deadline passes. Passing the deadline kills it and
/// fails the test.
fn run(arg: impl AsRef<std::ffi::OsStr>, tag: &str) -> Ran {
    let out_path = std::env::temp_dir().join(format!(
        "pylae-verify-opens-out-{tag}-{}.txt",
        std::process::id()
    ));
    let out = std::fs::File::create(&out_path).expect("an output file");
    let err = out.try_clone().expect("the same file for stderr");
    let mut child = Command::new(env!("CARGO_BIN_EXE_pylae-verify"))
        .arg(arg.as_ref())
        .stdin(Stdio::null())
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err))
        .spawn()
        .expect("spawn pylae-verify");
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll pylae-verify") {
            break status;
        }
        if started.elapsed() > DEADLINE {
            let _ = child.kill();
            let _ = child.wait();
            let report = std::fs::read_to_string(&out_path).unwrap_or_default();
            let _ = std::fs::remove_file(&out_path);
            panic!("{tag}: pylae-verify did not finish within {DEADLINE:?}:\n{report}");
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    let report = std::fs::read_to_string(&out_path).unwrap_or_default();
    let _ = std::fs::remove_file(&out_path);
    Ran {
        code: status.code().expect("an exit code"),
        report,
    }
}

/// A scratch folder, removed on drop. `bundle()` is a copy of a fixture in
/// it; `path()` is the folder itself, for files beside the bundle.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("pylae-verify-opens-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create the scratch folder");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    /// A copy of fixture `src` at `name` inside the scratch folder.
    fn copy_of(&self, src: &str, name: &str) -> PathBuf {
        let to = self.0.join(name);
        std::fs::create_dir_all(&to).expect("create the copy");
        for e in std::fs::read_dir(src).expect("read the fixture") {
            let e = e.expect("an entry");
            std::fs::copy(e.path(), to.join(e.file_name())).expect("copy a file");
        }
        to
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn manifest(bundle: &Path) -> Value {
    serde_json::from_str(
        &std::fs::read_to_string(bundle.join("MANIFEST.json")).expect("read MANIFEST.json"),
    )
    .expect("parse MANIFEST.json")
}

fn write_manifest(bundle: &Path, m: &Value) {
    std::fs::write(bundle.join("MANIFEST.json"), m.to_string()).expect("write MANIFEST.json");
}

/// Add an entry to the bundle's manifest naming `name`, with the hash and
/// size of `content`.
fn add_entry(bundle: &Path, name: &str, content: &[u8]) {
    let mut m = manifest(bundle);
    m["files"].as_array_mut().expect("files").push(json!({
        "name": name,
        "sha256": sha256_hex(content),
        "bytes": content.len(),
    }));
    write_manifest(bundle, &m);
}

/// Drop the manifest's entry for `name`.
#[cfg_attr(not(unix), allow(dead_code))]
fn drop_entry(bundle: &Path, name: &str) {
    let mut m = manifest(bundle);
    m["files"]
        .as_array_mut()
        .expect("files")
        .retain(|e| e["name"] != name);
    write_manifest(bundle, &m);
}

/// The report's manifest line, `[ok]` or `[FAIL]`.
fn manifest_line(report: &str) -> &str {
    report
        .lines()
        .find(|l| l.contains("bundle manifest"))
        .unwrap_or_else(|| panic!("no manifest line in:\n{report}"))
}

/// An entry naming anything but the eight files the manifest covers is a
/// discrepancy: exit 1, the manifest line fails, the report names the entry,
/// and no line says the verifier read a path, which is how it says it opened
/// one. `None` when all of it holds; otherwise what does not.
fn discrepancy_not_opened(ran: &Ran, name: &str) -> Option<String> {
    let mut wrong = Vec::new();
    if ran.code != 1 {
        wrong.push(format!("exit {}, not 1", ran.code));
    }
    if !manifest_line(&ran.report).contains("[FAIL]") {
        wrong.push(format!(
            "manifest line {:?}",
            manifest_line(&ran.report).trim()
        ));
    }
    let shown = format!("{name:?}");
    if !(ran.report.contains(&shown) || ran.report.contains(name)) {
        wrong.push("the report does not name the entry".to_string());
    }
    if let Some(line) = ran
        .report
        .lines()
        .find(|l| l.contains("read ") && l.contains(name))
    {
        wrong.push(format!("opened: {:?}", line.trim()));
    }
    (!wrong.is_empty()).then(|| format!("{name:?}: {}", wrong.join("; ")))
}

/// Every case of `cases` (an entry name and the content whose hash it
/// carries) added to its own copy of the conformance bundle, run, and held to
/// [`discrepancy_not_opened`]; the cases that do not hold are listed together.
fn every_entry_is_a_discrepancy(tag: &str, cases: &[(&str, Vec<u8>)], beside: Option<&[u8]>) {
    let s = Scratch::new(tag);
    if let Some(content) = beside {
        std::fs::write(s.path().join("x"), content).expect("write the file outside");
    }
    let mut wrong = Vec::new();
    for (i, (name, content)) in cases.iter().enumerate() {
        let bundle = s.copy_of(CONFORMANCE, &format!("bundle-{i}"));
        add_entry(&bundle, name, content);
        let ran = run(&bundle, &format!("{tag}-{i}"));
        if let Some(problem) = discrepancy_not_opened(&ran, name) {
            wrong.push(problem);
        }
    }
    assert!(
        wrong.is_empty(),
        "entries that name no file of the bundle must be discrepancies, never opened:\n  {}",
        wrong.join("\n  ")
    );
}

/// The true content of the conformance bundle's `actions.jsonl`.
fn conformance_actions() -> Vec<u8> {
    std::fs::read(format!("{CONFORMANCE}/actions.jsonl")).expect("read actions.jsonl")
}

const OUTSIDE: &[u8] = b"a file beside the bundle\n";

// ── the manifest names only the bundle's own files ─────────────────────────

/// **Promise:** "A `MANIFEST.json` entry naming anything else is a
/// discrepancy (exit 1), and is not opened." An entry `../x` naming a file
/// beside the bundle, with that file's true hash, does not verify it.
#[test]
fn an_entry_outside_the_folder_is_a_discrepancy() {
    every_entry_is_a_discrepancy("parent", &[("../x", OUTSIDE.to_vec())], Some(OUTSIDE));
}

/// **Promise:** an entry naming a path that is not one of the bundle's
/// files is not opened, whatever it names: an absolute path that does not
/// exist is reported as a discrepancy, not as a failed read; and an entry
/// naming `MANIFEST.json` itself, which the manifest does not cover, is a
/// discrepancy too.
#[test]
fn an_absolute_path_or_the_manifest_itself_is_a_discrepancy_never_opened() {
    let absent = std::env::temp_dir()
        .join(format!("pylae-verify-nowhere-{}", std::process::id()))
        .join("absent.jsonl");
    assert!(!absent.exists(), "premise: the absolute path names nothing");
    let absent = absent.to_str().expect("a UTF-8 path").to_string();
    every_entry_is_a_discrepancy(
        "absolute",
        &[
            (absent.as_str(), Vec::new()),
            ("MANIFEST.json", b"anything".to_vec()),
        ],
        None,
    );
}

/// **Promise:** the comparison is exact — no case folding, no trimming, no
/// normalisation. `./actions.jsonl` and `ACTIONS.JSONL`, with the true hash
/// of `actions.jsonl`, are other names, and discrepancies.
#[test]
fn names_that_only_resemble_a_bundle_file_are_discrepancies() {
    every_entry_is_a_discrepancy(
        "resemble",
        &[
            ("./actions.jsonl", conformance_actions()),
            ("ACTIONS.JSONL", conformance_actions()),
        ],
        None,
    );
}

/// **Promise, on Windows:** the names Windows reads as something else are
/// other names too, and are never opened: the null device (`NUL`,
/// `nul.jsonl`, `\\.\NUL`, each with the hash of nothing), a parent path
/// with a backslash (`..\x`, with the true hash of `x`), and the default
/// stream of a bundle file (`actions.jsonl::$DATA`, with its true hash).
/// `CON` and the other console devices are left out: a test must never risk
/// waiting on a console.
#[cfg(windows)]
#[test]
fn windows_devices_streams_and_parent_paths_are_discrepancies() {
    every_entry_is_a_discrepancy(
        "windows-names",
        &[
            ("NUL", Vec::new()),
            ("nul.jsonl", Vec::new()),
            (r"\\.\NUL", Vec::new()),
            (r"..\x", OUTSIDE.to_vec()),
            ("actions.jsonl::$DATA", conformance_actions()),
        ],
        Some(OUTSIDE),
    );
}

// ── the bundle folder ──────────────────────────────────────────────────────────────

/// **Promise:** "A bundle folder that is a link … leaves the bundle
/// unreadable: exit 2." A junction to a valid copy (no privilege needed),
/// given with and without a trailing separator.
#[cfg(windows)]
#[test]
fn a_bundle_folder_that_is_a_junction_is_unreadable() {
    let s = Scratch::new("junction");
    let real = s.copy_of(DEMO, "real");
    let link = s.path().join("link");
    let made = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&link)
        .arg(&real)
        .stdin(Stdio::null())
        .output()
        .expect("run mklink");
    assert!(
        made.status.success(),
        "premise: the junction was made: {made:?}"
    );
    let with_sep = format!("{}\\", link.display());
    let mut wrong = Vec::new();
    for (arg, tag) in [
        (link.display().to_string(), "junction"),
        (with_sep, "junction-sep"),
    ] {
        let ran = run(&arg, tag);
        if ran.code != 2 {
            wrong.push(format!("{arg}: exit {}", ran.code));
        }
    }
    assert!(
        wrong.is_empty(),
        "a folder that is a junction is unreadable, exit 2: {wrong:?}"
    );
    // Control half: the folder the junction points at verifies.
    let ran = run(&real, "junction-target");
    assert_eq!(
        ran.code, 0,
        "control: the real folder verifies\n{}",
        ran.report
    );
}

/// **Promise:** a bundle folder that is a symlink is unreadable: exit 2,
/// with and without a trailing separator.
#[cfg(unix)]
#[test]
fn a_bundle_folder_that_is_a_symlink_is_unreadable() {
    let s = Scratch::new("symlink-dir");
    let real = s.copy_of(DEMO, "real");
    let link = s.path().join("link");
    std::os::unix::fs::symlink(&real, &link).expect("make the symlink");
    let with_sep = format!("{}/", link.display());
    for (arg, tag) in [
        (link.display().to_string(), "symlink"),
        (with_sep, "symlink-sep"),
    ] {
        let ran = run(&arg, tag);
        assert_eq!(
            ran.code, 2,
            "{arg}: a folder that is a symlink is unreadable\n{}",
            ran.report
        );
    }
    let ran = run(&real, "symlink-target");
    assert_eq!(
        ran.code, 0,
        "control: the real folder verifies\n{}",
        ran.report
    );
}

/// **Control:** a real folder still verifies, given with or
/// without a trailing separator.
#[test]
fn a_real_folder_with_or_without_a_trailing_separator_still_verifies() {
    let mut args = vec![DEMO.to_string(), format!("{DEMO}/")];
    if cfg!(windows) {
        args.push(format!("{}\\", DEMO.replace('/', "\\")));
    }
    for (i, arg) in args.into_iter().enumerate() {
        let ran = run(&arg, &format!("real-{i}"));
        assert_eq!(
            ran.code, 0,
            "{arg}: the demo bundle verifies\n{}",
            ran.report
        );
    }
}

// ── each of the nine files is a regular file of the folder ─────────────────

/// **Promise:** "one of the nine files that is a link … leaves the bundle
/// unreadable: exit 2, always, whatever the file." Each of the nine as a
/// symlink to an identical copy outside the folder: exit 2, not 0 and not 1.
#[cfg(unix)]
#[test]
fn each_of_the_nine_as_a_symlink_leaves_the_bundle_unreadable() {
    let s = Scratch::new("symlink-files");
    let mut wrong = Vec::new();
    for (i, name) in NINE.into_iter().enumerate() {
        let bundle = s.copy_of(CONFORMANCE, &format!("bundle-{i}"));
        let elsewhere = s.path().join(format!("elsewhere-{i}"));
        std::fs::create_dir_all(&elsewhere).expect("a folder outside");
        let target = elsewhere.join(name);
        std::fs::rename(bundle.join(name), &target).expect("move the file out");
        std::os::unix::fs::symlink(&target, bundle.join(name)).expect("link it back");
        let ran = run(&bundle, &format!("symlink-{i}"));
        if ran.code != 2 {
            wrong.push(format!("{name}: exit {}", ran.code));
        }
    }
    assert!(
        wrong.is_empty(),
        "a bundle file that is a symlink must give exit 2: {wrong:?}"
    );
}

/// **Promise:** a bundle file that is a link is unreadable even when it is a
/// link to nothing and the manifest does not list it: `snapshots.jsonl` as a
/// dangling symlink, its entry dropped, gives exit 2.
#[cfg(unix)]
#[test]
fn a_dangling_snapshots_link_without_its_entry_is_unreadable() {
    let s = Scratch::new("dangling");
    let bundle = s.copy_of(DEMO, "bundle");
    std::fs::remove_file(bundle.join("snapshots.jsonl")).expect("remove snapshots.jsonl");
    drop_entry(&bundle, "snapshots.jsonl");
    std::os::unix::fs::symlink(
        s.path().join("nothing-here"),
        bundle.join("snapshots.jsonl"),
    )
    .expect("a dangling link");
    let ran = run(&bundle, "dangling");
    assert_eq!(ran.code, 2, "a dangling link is unreadable\n{}", ran.report);
}

/// **Promise:** a bundle file that is not a regular file is unreadable, and
/// is never read: `snapshots.jsonl` as a FIFO, its entry dropped, gives exit
/// 2 within the deadline.
#[cfg(unix)]
#[test]
fn a_fifo_for_snapshots_without_its_entry_is_unreadable() {
    let s = Scratch::new("fifo");
    let bundle = s.copy_of(DEMO, "bundle");
    std::fs::remove_file(bundle.join("snapshots.jsonl")).expect("remove snapshots.jsonl");
    drop_entry(&bundle, "snapshots.jsonl");
    let made = Command::new("mkfifo")
        .arg(bundle.join("snapshots.jsonl"))
        .stdin(Stdio::null())
        .output()
        .expect("run mkfifo");
    assert!(
        made.status.success(),
        "premise: the FIFO was made: {made:?}"
    );
    let ran = run(&bundle, "fifo");
    assert_eq!(ran.code, 2, "a FIFO is unreadable\n{}", ran.report);
}

/// **Promise, on Windows:** a bundle file that is a junction (a folder link
/// named `actions.jsonl`, no privilege needed) is unreadable: exit 2, not 1.
#[cfg(windows)]
#[test]
fn a_bundle_file_that_is_a_junction_is_unreadable() {
    let s = Scratch::new("junction-file");
    let bundle = s.copy_of(CONFORMANCE, "bundle");
    let elsewhere = s.copy_of(DEMO, "elsewhere");
    std::fs::remove_file(bundle.join("actions.jsonl")).expect("remove actions.jsonl");
    let made = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(bundle.join("actions.jsonl"))
        .arg(&elsewhere)
        .stdin(Stdio::null())
        .output()
        .expect("run mklink");
    assert!(
        made.status.success(),
        "premise: the junction was made: {made:?}"
    );
    let ran = run(&bundle, "junction-file");
    assert_eq!(
        ran.code, 2,
        "a bundle file that is a junction is unreadable\n{}",
        ran.report
    );
}

/// **Promise, on Windows:** a bundle file that is a link is unreadable even
/// when it is a link to nothing and the manifest does not list it:
/// `snapshots.jsonl` as a junction to a folder that does not exist (no
/// privilege needed), its entry dropped, gives exit 2 — not read as absent.
#[cfg(windows)]
#[test]
fn a_dangling_junction_for_snapshots_without_its_entry_is_unreadable() {
    let s = Scratch::new("dangling-junction");
    let bundle = s.copy_of(DEMO, "bundle");
    std::fs::remove_file(bundle.join("snapshots.jsonl")).expect("remove snapshots.jsonl");
    drop_entry(&bundle, "snapshots.jsonl");
    let nowhere = s.path().join("nothing-here");
    assert!(!nowhere.exists(), "premise: the target does not exist");
    let made = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(bundle.join("snapshots.jsonl"))
        .arg(&nowhere)
        .stdin(Stdio::null())
        .output()
        .expect("run mklink");
    assert!(
        made.status.success(),
        "premise: the junction was made: {made:?}"
    );
    let ran = run(&bundle, "dangling-junction");
    assert_eq!(
        ran.code, 2,
        "a dangling junction is unreadable\n{}",
        ran.report
    );
}

/// **Promise, on Windows:** a bundle file that is a file symlink is
/// unreadable: exit 2. Making one needs a privilege; without it (error 1314)
/// the test is skipped, with a line saying so, unless `CI` is set, where it
/// must run.
#[cfg(windows)]
#[test]
fn a_bundle_file_that_is_a_file_symlink_is_unreadable() {
    let s = Scratch::new("symlink-file-windows");
    let bundle = s.copy_of(CONFORMANCE, "bundle");
    let elsewhere = s.path().join("elsewhere");
    std::fs::create_dir_all(&elsewhere).expect("a folder outside");
    let target = elsewhere.join("actions.jsonl");
    std::fs::rename(bundle.join("actions.jsonl"), &target).expect("move the file out");
    match std::os::windows::fs::symlink_file(&target, bundle.join("actions.jsonl")) {
        Ok(()) => {}
        Err(e) if e.raw_os_error() == Some(1314) && std::env::var_os("CI").is_none() => {
            eprintln!("SKIPPED: creating a file symlink needs a privilege this session lacks");
            return;
        }
        Err(e) => panic!("make the file symlink: {e}"),
    }
    let ran = run(&bundle, "symlink-file-windows");
    assert_eq!(
        ran.code, 2,
        "a bundle file that is a symlink is unreadable\n{}",
        ran.report
    );
}

/// **Guarantee, on Unix:** an entry naming a path outside the folder is
/// never opened, and a FIFO is the witness: opening one with no writer
/// waits forever, so an entry `../fifo`, or the FIFO's absolute path, that
/// were opened would pass the deadline. Each gives exit 1 within it.
#[cfg(unix)]
#[test]
fn an_entry_naming_a_fifo_beside_the_bundle_is_never_opened() {
    let s = Scratch::new("fifo-entry");
    let fifo = s.path().join("fifo");
    let made = Command::new("mkfifo")
        .arg(&fifo)
        .stdin(Stdio::null())
        .output()
        .expect("run mkfifo");
    assert!(
        made.status.success(),
        "premise: the FIFO was made: {made:?}"
    );
    let absolute = fifo.to_str().expect("a UTF-8 path").to_string();
    let mut wrong = Vec::new();
    for (i, name) in ["../fifo", absolute.as_str()].into_iter().enumerate() {
        let bundle = s.copy_of(CONFORMANCE, &format!("bundle-{i}"));
        add_entry(&bundle, name, b"");
        let ran = run(&bundle, &format!("fifo-entry-{i}"));
        if ran.code != 1 {
            wrong.push(format!("{name:?}: exit {}", ran.code));
        }
    }
    assert!(wrong.is_empty(), "entries naming a FIFO: {wrong:?}");
}

/// **Guarantee, on Unix:** a bundle file that is a regular file and cannot
/// be read leaves the bundle unreadable: `actions.jsonl` with no permission
/// to read it gives exit 2. Skipped, with a line saying so, where the file
/// stays readable (a process running as root).
#[cfg(unix)]
#[test]
fn a_bundle_file_that_cannot_be_read_leaves_the_bundle_unreadable() {
    use std::os::unix::fs::PermissionsExt;
    let s = Scratch::new("unreadable");
    let bundle = s.copy_of(CONFORMANCE, "bundle");
    let file = bundle.join("actions.jsonl");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000))
        .expect("take every permission");
    if std::fs::read(&file).is_ok() {
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).ok();
        eprintln!("SKIPPED: this process reads a file with no permission (root)");
        return;
    }
    let ran = run(&bundle, "unreadable");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).ok();
    assert_eq!(
        ran.code, 2,
        "a file that cannot be read is unreadable\n{}",
        ran.report
    );
}

// ── Guards: an honest bundle still reads ───────────────────────────────────

/// **Control:** a copy made of hard links still verifies — a
/// hard link is the file itself, as `cp -al` and `rsync --link-dest` make.
/// The links are made inside one temporary folder, from a copy there, so
/// the fixture and the temporary folder may be on different volumes.
#[test]
fn a_copy_of_hard_links_still_verifies() {
    let s = Scratch::new("hardlinks");
    let original = s.copy_of(CONFORMANCE, "original");
    let bundle = s.path().join("bundle");
    std::fs::create_dir_all(&bundle).expect("the copy");
    for e in std::fs::read_dir(&original).expect("read the copy") {
        let e = e.expect("an entry");
        std::fs::hard_link(e.path(), bundle.join(e.file_name())).expect("a hard link");
    }
    let ran = run(&bundle, "hardlinks");
    assert_eq!(ran.code, 0, "a copy of hard links verifies\n{}", ran.report);
}

/// **Control:** a copy with files the system adds beside the
/// bundle's still verifies: they are not the bundle's, and not opened.
#[test]
fn a_copy_with_system_files_beside_still_verifies() {
    let s = Scratch::new("system-files");
    let bundle = s.copy_of(CONFORMANCE, "bundle");
    for name in [".DS_Store", "Thumbs.db", "._actions.jsonl"] {
        std::fs::write(bundle.join(name), b"\0\x01 not a bundle file").expect("a system file");
    }
    let ran = run(&bundle, "system-files");
    assert_eq!(
        ran.code, 0,
        "system files beside the bundle are ignored\n{}",
        ran.report
    );
}

/// **Control:** the fixtures read as they did.
#[test]
fn the_fixtures_still_verify() {
    for (fixture, tag) in [(DEMO, "demo"), (CONFORMANCE, "conformance")] {
        let ran = run(fixture, tag);
        assert_eq!(ran.code, 0, "{fixture}\n{}", ran.report);
    }
}
