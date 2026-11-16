//! What builds, tests and signs the published binary is what the source
//! says: every action is pinned to a commit, a release runs only when its tag
//! is the version `Cargo.toml` declares, the tests run on every branch that
//! ships, and the oldest Rust the crate declares is the one CI tests with.
//! And the README says what the verifier checks of a demoted pin's anchors.
//!
//! These read the repository's own files: they are the behaviour under test.
//! The workflows are read by their structure — a job's keys, a step's `run:`,
//! the `push` branches — never by a word found anywhere in the text.

use std::path::Path;

fn read(rel: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(rel))
        .unwrap_or_else(|e| panic!("{rel}: {e}"))
        .replace("\r\n", "\n")
}

fn workflows() -> Vec<(String, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(".github/workflows");
    let mut out: Vec<(String, String)> = std::fs::read_dir(&dir)
        .expect("the workflows folder")
        .map(|e| e.expect("an entry").path())
        .filter(|p| p.extension().is_some_and(|x| x == "yml" || x == "yaml"))
        .map(|p| {
            let name = p.file_name().unwrap().to_string_lossy().to_string();
            let text = std::fs::read_to_string(&p)
                .expect("a workflow")
                .replace("\r\n", "\n");
            (name, text)
        })
        .collect();
    out.sort();
    assert!(!out.is_empty(), "premise: the workflows were read");
    out
}

/// A line without its YAML comment.
fn uncommented(line: &str) -> &str {
    if line.trim_start().starts_with('#') {
        return "";
    }
    match line.find(" #") {
        Some(at) => &line[..at],
        None => line,
    }
}

/// The jobs of a workflow: each name and the lines of its block, comments
/// removed.
fn jobs(text: &str) -> Vec<(String, Vec<String>)> {
    let mut jobs = Vec::new();
    let mut in_jobs = false;
    let mut current: Option<(String, Vec<String>)> = None;
    for raw in text.lines() {
        let line = uncommented(raw);
        if line.starts_with("jobs:") {
            in_jobs = true;
            continue;
        }
        if !in_jobs || line.trim().is_empty() {
            continue;
        }
        if !line.starts_with(' ') {
            break;
        }
        let is_job =
            line.starts_with("  ") && !line.starts_with("   ") && line.trim_end().ends_with(':');
        if is_job {
            jobs.extend(current.take());
            current = Some((line.trim().trim_end_matches(':').to_string(), Vec::new()));
        } else if let Some((_, block)) = current.as_mut() {
            block.push(line.to_string());
        }
    }
    jobs.extend(current);
    jobs
}

/// The value of a job-level key (indented four spaces), if the job has it.
fn job_key<'a>(block: &'a [String], key: &str) -> Option<&'a str> {
    block.iter().find_map(|l| {
        l.strip_prefix("    ")
            .filter(|rest| !rest.starts_with(' '))
            .and_then(|rest| rest.strip_prefix(key))
            .and_then(|rest| rest.strip_prefix(':'))
            .map(str::trim)
    })
}

/// A YAML scalar or flow list as names: `a`, `[a, b]`, quotes removed.
fn names(value: &str) -> Vec<String> {
    value
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .split(',')
        .map(|n| n.trim().trim_matches('"').trim_matches('\'').to_string())
        .filter(|n| !n.is_empty())
        .collect()
}

/// **Guarantee:** every action a workflow uses is pinned to a commit: each
/// `uses:` names a 40-character hexadecimal SHA, never a tag or a branch,
/// which can be moved under the signing workflow.
#[test]
fn every_action_is_pinned_to_a_commit() {
    let mut wrong = Vec::new();
    for (name, text) in workflows() {
        for line in text
            .lines()
            .filter(|l| l.trim_start().trim_start_matches("- ").starts_with("uses:"))
        {
            let value = line.split("uses:").nth(1).unwrap_or("").trim();
            let value = value.split('#').next().unwrap_or("").trim();
            let pinned = value
                .rsplit_once('@')
                .is_some_and(|(_, r)| r.len() == 40 && r.chars().all(|c| c.is_ascii_hexdigit()));
            if !pinned {
                wrong.push(format!("{name}: {}", line.trim()));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "actions not pinned to a commit:\n  {}",
        wrong.join("\n  ")
    );
}

/// **Guarantee:** a release runs only when its tag is the version
/// `Cargo.toml` declares. One job of `release.yml` runs `.github/check-tag.sh`
/// on the tag, as its whole command, with nothing that lets it pass on
/// failure; every other job names that job, exactly, among its `needs`, and
/// every name a `needs` lists is a job of the workflow; and no job of the
/// release is made conditional or allowed to fail.
#[test]
fn a_release_checks_its_tag_before_any_other_job() {
    let release = read(".github/workflows/release.yml");
    let jobs = jobs(&release);
    assert!(
        jobs.len() >= 2,
        "premise: the release's jobs were read: {jobs:?}"
    );
    let job_names: Vec<&str> = jobs.iter().map(|(n, _)| n.as_str()).collect();

    // The check, as the whole command of one step.
    let mut checkers = Vec::new();
    for (name, block) in &jobs {
        for line in block {
            let Some(run) = line
                .trim_start()
                .trim_start_matches("- ")
                .strip_prefix("run:")
            else {
                continue;
            };
            if !run.contains(".github/check-tag.sh") {
                continue;
            }
            let tokens: Vec<&str> = run.split_whitespace().collect();
            let whole = tokens.len() == 3
                && tokens[0] == "bash"
                && tokens[1] == ".github/check-tag.sh"
                && !tokens[2].contains(['|', ';', '&']);
            assert!(
                whole,
                "{name}: the tag check must be the step's whole command: {}",
                line.trim()
            );
            checkers.push(name.clone());
        }
    }
    assert_eq!(
        checkers.len(),
        1,
        "one job of release.yml runs .github/check-tag.sh: {checkers:?}"
    );
    let checker = checkers[0].clone();

    let mut wrong = Vec::new();
    for (name, block) in &jobs {
        for key in ["if", "continue-on-error"] {
            if job_key(block, key).is_some() {
                wrong.push(format!("{name}: a job-level {key}"));
            }
        }
        if *name == checker {
            if block.iter().any(|l| {
                let t = l.trim_start().trim_start_matches("- ");
                t.starts_with("if:") || t.starts_with("continue-on-error:")
            }) {
                wrong.push(format!(
                    "{name}: a step of the check is conditional or may fail"
                ));
            }
            continue;
        }
        let needs = names(job_key(block, "needs").unwrap_or(""));
        for n in &needs {
            if !job_names.contains(&n.as_str()) {
                wrong.push(format!("{name}: needs {n:?}, which is no job"));
            }
        }
        if !needs.contains(&checker) {
            wrong.push(format!("{name}: does not need {checker}"));
        }
    }
    assert!(wrong.is_empty(), "release.yml: {wrong:#?}");
}

/// The version `Cargo.toml` declares.
#[cfg_attr(not(unix), allow(dead_code))]
fn crate_version() -> String {
    read("Cargo.toml")
        .lines()
        .find_map(|l| l.strip_prefix("version = "))
        .expect("a version")
        .trim()
        .trim_matches('"')
        .to_string()
}

/// **Guarantee, on Unix:** the tag check passes the tag of the declared
/// version, and refuses any other.
#[cfg(unix)]
#[test]
fn the_tag_check_passes_the_declared_version_only() {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join(".github/check-tag.sh");
    let run = |tag: &str| -> i32 {
        let mut child = Command::new("bash")
            .arg(&script)
            .arg(tag)
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("run bash");
        let started = Instant::now();
        loop {
            if let Some(status) = child.try_wait().expect("poll") {
                return status.code().unwrap_or(-1);
            }
            if started.elapsed() > Duration::from_secs(30) {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the tag check did not finish");
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    };
    let version = crate_version();
    assert_eq!(
        run(&format!("v{version}")),
        0,
        "the tag of the declared version passes"
    );
    assert_ne!(run(&format!("v{version}.1")), 0, "another tag is refused");
    assert_ne!(run("v0.0.0"), 0, "another tag is refused");
}

/// The branches a push to which runs the workflow: the `branches` of `push`
/// under `on:`, as a flow list or a block list.
fn push_branches(text: &str) -> Vec<String> {
    let lines: Vec<&str> = text.lines().map(uncommented).collect();
    let on = lines
        .iter()
        .position(|l| l.trim_end() == "on:")
        .expect("an on: block");
    let push = (on + 1..lines.len())
        .take_while(|i| lines[*i].is_empty() || lines[*i].starts_with(' '))
        .find(|i| lines[*i].trim_end() == "  push:")
        .expect("a push trigger");
    let branches = (push + 1..lines.len())
        .take_while(|i| lines[*i].is_empty() || lines[*i].starts_with("    "))
        .find(|i| lines[*i].trim_start().starts_with("branches:"))
        .expect("push names its branches");
    let inline = lines[branches].trim_start().trim_start_matches("branches:");
    if !inline.trim().is_empty() {
        return names(inline);
    }
    (branches + 1..lines.len())
        .map(|i| lines[i].trim())
        .take_while(|l| l.starts_with("- "))
        .map(|l| l.trim_start_matches("- ").trim_matches('"').to_string())
        .collect()
}

/// **Guarantee:** the tests run on every branch that ships: the `push`
/// trigger of `ci.yml` lists `develop` and `main` among its branches.
#[test]
fn ci_runs_on_develop_and_main() {
    let branches = push_branches(&read(".github/workflows/ci.yml"));
    for branch in ["main", "develop"] {
        assert!(
            branches.iter().any(|b| b == branch),
            "a push to {branch} does not run ci.yml: {branches:?}"
        );
    }
}

/// **Guarantee:** the oldest Rust the crate declares is the one CI tests
/// with. `Cargo.toml` declares `rust-version`, and a job of `ci.yml` asks
/// for that toolchain (its `toolchain:` input), checks that the toolchain
/// running is it (`rustc --version` held to the version), and runs
/// `cargo test`.
#[test]
fn ci_tests_with_the_declared_minimum_rust() {
    let manifest = read("Cargo.toml");
    let version = manifest
        .lines()
        .find_map(|l| l.strip_prefix("rust-version = "))
        .unwrap_or_else(|| panic!("Cargo.toml declares no rust-version"))
        .trim()
        .trim_matches('"')
        .to_string();
    let ci = read(".github/workflows/ci.yml");
    let tested = jobs(&ci).iter().any(|(_, block)| {
        let asks = block.iter().any(|l| {
            l.trim_start()
                .strip_prefix("toolchain:")
                .is_some_and(|v| v.trim().trim_matches('"').trim_matches('\'') == version)
        });
        let checks = block
            .iter()
            .any(|l| l.contains("rustc --version") && l.contains(&format!("rustc {version}")));
        let tests = block.iter().any(|l| l.contains("cargo test"));
        asks && checks && tests
    });
    assert!(
        tested,
        "no job of ci.yml asks for Rust {version}, checks it runs, and runs cargo test"
    );
}

/// **Guarantee:** the README says what the verifier does with the anchors a
/// demoted tool pin names: the whole sentence, not a word of it.
#[test]
fn the_readme_says_demoted_pin_anchors_are_checked() {
    let readme = read("README.md")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        readme.contains(
            "Tool pins are not exported; the rule-set fingerprints a demoted pin names are \
             anchors too, and a missing one is reported like the others."
        ),
        "the README does not say a demoted pin's anchors are checked like the others"
    );
}
