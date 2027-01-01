//! What `pylae-verify` says of a bundle of evidence format 5, and of one that
//! declares its format, over the bytes of the bundle: the verdict, the exit
//! code and the text.
//!
//! The bundles are built from the specification by `build`, which takes no
//! construction from the verifier. Format 4 is built by the same code, so that
//! a bundle of format 5 differs from one the verifier already reads in what
//! format 5 changes and in nothing else.

mod build;

mod declared_format;
mod event_types;
mod salted_content;
mod sealed_fields;
mod signed_blocks;
mod specification;

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::process::Command;

use build::Chain;

struct Ran {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

fn run<S: AsRef<OsStr>>(args: &[S]) -> Ran {
    let out = Command::new(env!("CARGO_BIN_EXE_pylae-verify"))
        .args(args)
        .output()
        .expect("run pylae-verify");
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).replace("\r\n", "\n");
    Ran {
        code: out.status.code(),
        stdout: text(&out.stdout),
        stderr: text(&out.stderr),
    }
}

fn verify(c: &Chain) -> Ran {
    run(&[c.write().path()])
}

fn verify_with_key(c: &Chain, key: &str) -> Ran {
    run(&[OsStr::new("--key"), key.as_ref(), c.write().path().as_ref()])
}

/// The bundle passes before anything is changed in it. Without this, a bundle
/// the verifier cannot read at all would pass for one whose change it saw.
#[track_caller]
fn intact(c: &Chain) {
    verify(c).concludes(0, "OK", "the bundle before any change");
}

impl Ran {
    fn all(&self) -> String {
        format!("{}{}", self.stdout, self.stderr)
    }

    fn result(&self) -> &str {
        self.stdout
            .lines()
            .find(|l| l.starts_with("RESULT: "))
            .unwrap_or("no RESULT line")
    }

    /// The exit code and the verdict.
    #[track_caller]
    fn concludes(&self, code: i32, result: &str, case: &str) -> &Self {
        assert!(
            self.code == Some(code) && self.result().starts_with(&format!("RESULT: {result}")),
            "{case}: expected exit {code} and {result}, got exit {:?}:\n{}",
            self.code,
            self.all()
        );
        self
    }

    /// Not intact, and the leaf at `slot` is named as one that does not
    /// recompute.
    #[track_caller]
    fn finds_the_leaf(&self, slot: i64, case: &str) -> &Self {
        self.concludes(1, "FAILED", case);
        assert!(
            self.stdout
                .contains(&format!("- chain_version {slot} (action): recomputed hash")),
            "{case}: the action at slot {slot} is the finding:\n{}",
            self.stdout
        );
        self
    }

    /// The report without the folder it was given.
    fn report(&self) -> String {
        self.stdout
            .lines()
            .filter(|l| !l.starts_with("bundle: "))
            .map(|l| format!("{l}\n"))
            .collect()
    }

    /// The slots the line that opens with `label` names: `slots 1-4, 8`.
    fn slots(&self, label: &str) -> Option<BTreeSet<i64>> {
        let line = self
            .stdout
            .lines()
            .find_map(|l| Some(l.split_once(label)?.1))?;
        let line = line.split('(').next().unwrap_or(line);
        let mut slots = BTreeSet::new();
        for run in line.split(|c: char| !c.is_ascii_digit() && c != '-') {
            let (first, last) = run.split_once('-').unwrap_or((run, run));
            if let (Ok(first), Ok(last)) = (first.parse::<i64>(), last.parse::<i64>()) {
                slots.extend(first..=last);
            }
        }
        Some(slots)
    }
}
