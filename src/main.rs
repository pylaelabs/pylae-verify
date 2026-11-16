//! pylae-verify — independent verifier for Pylae audit-evidence bundles.
//!
//! Re-checks a `pylae chain export` bundle using only the published Pylae
//! Evidence Format Specification and standard cryptography — no Pylae source,
//! no private keys. Implements the STRUCTURAL (keyless) verification level;
//! the ATTRIBUTION level is seed-keyed and out of scope by design (spec §8, §10).
//!
//! Exit codes:
//! - 0: structural verification passed, or `--help` / `--version` asked for;
//! - 1: a discrepancy was found;
//! - 2: usage error, or the bundle could not be read;
//! - 3: no discrepancy, and slots no leaf holds remain at Level 1: gaps
//!   that leave linkage unproven, or a sealed block whose root is then not
//!   judged (spec §10).

use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::Path;
use std::process::ExitCode;

use pylae_verify::bundle::Bundle;
use pylae_verify::verify::{self, Outcome, Report};
use pylae_verify::SPEC_VERSION;

fn main() -> ExitCode {
    // `args_os`: a folder name need not be Unicode, and reading it must not
    // stop the verifier.
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let dir = match args.as_slice() {
        [one] if one == "-h" || one == "--help" => {
            print!("{}", usage());
            return ExitCode::SUCCESS;
        }
        [one] if one == "--version" => {
            println!(
                "pylae-verify {} (evidence format spec {SPEC_VERSION})",
                env!("CARGO_PKG_VERSION")
            );
            return ExitCode::SUCCESS;
        }
        [one] if one.to_string_lossy().starts_with('-') => {
            eprintln!(
                "error: unknown option {} (a folder whose name starts with '-' goes after --)",
                shown(&one.to_string_lossy())
            );
            eprint!("{}", usage());
            return ExitCode::from(2);
        }
        [one] => Path::new(one),
        [dashes, one] if dashes == "--" => Path::new(one),
        [] => {
            eprint!("{}", usage());
            return ExitCode::from(2);
        }
        _ => {
            eprintln!("error: one bundle folder, and nothing else");
            eprint!("{}", usage());
            return ExitCode::from(2);
        }
    };

    let bundle = match Bundle::load(dir) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: {}", shown(&e));
            return ExitCode::from(2);
        }
    };

    let report = verify::verify(&bundle);
    print_report(&bundle, &report);

    match report.outcome() {
        Outcome::Ok => ExitCode::SUCCESS,
        Outcome::Failed => ExitCode::from(1),
        Outcome::Gaps => ExitCode::from(3),
    }
}

fn usage() -> String {
    format!(
        "pylae-verify {}\n\
         Independent structural verifier for Pylae evidence bundles.\n\n\
         Usage:\n  \
         pylae-verify <bundle-dir>     verify an exported evidence bundle\n  \
         pylae-verify -- <bundle-dir>  the same, for a folder whose name starts with '-'\n  \
         pylae-verify --version\n  \
         pylae-verify --help\n",
        env!("CARGO_PKG_VERSION")
    )
}

/// A value the bundle supplied, as the report prints it: every character
/// `char::escape_debug` escapes is written as `\u{…}`, so nothing the bundle
/// carries moves the cursor, starts a line or reorders the text in the
/// auditor's terminal. That is a control character, a line or paragraph
/// separator, a bidirectional or other format character, a space other than
/// U+0020, a combining mark, and a private-use or unassigned code point.
/// Backslashes and quotes stay as they are: a Windows path reads as one.
///
/// TRADEOFF: a folder name written with combining marks (decomposed, as some
/// macOS paths are) prints them as `\u{…}` too. Escaping by a narrower set
/// would need a Unicode category table this crate does not carry, and an
/// invisible character the narrower set missed would reach the terminal.
fn shown(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        if matches!(c, '\\' | '"' | '\'') || c.escape_debug().nth(1).is_none() {
            out.push(c);
        } else {
            let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
        }
    }
    out
}

fn section(title: &str, problems: &[String]) {
    if problems.is_empty() {
        println!("  [ok]   {title}");
    } else {
        println!("  [FAIL] {title}");
        list(problems);
    }
}

fn list(lines: &[String]) {
    for l in lines {
        println!("           - {}", shown(l));
    }
}

fn notes(lines: &[String]) {
    for l in lines {
        println!("  [note] {}", shown(l));
    }
}

fn print_report(b: &Bundle, r: &Report) {
    println!(
        "pylae-verify {} — structural verification (evidence format spec {SPEC_VERSION})",
        env!("CARGO_PKG_VERSION")
    );
    println!("bundle: {}", shown(&b.dir.display().to_string()));
    // The manifest's version is the one the erasure rule judges by; a
    // different one in identity.json is a discrepancy, listed below.
    if !b.manifest.tool_version.is_empty() {
        println!("exported by Pylae {}", shown(&b.manifest.tool_version));
    }
    let by_class = r.leaves_by_class;
    println!(
        "leaves: {} (actions {}, responses {}, erasures {}, events {}) · blocks: {} · \
         snapshots: {} · config artifacts: {}",
        r.leaf_count,
        by_class.actions,
        by_class.responses,
        by_class.erasures,
        by_class.events,
        r.block_count,
        r.snapshot_count,
        b.configs.len(),
    );
    println!("\nLevel 1 — structural (keyless):");

    match &r.genesis_error {
        Some(e) => section("genesis", std::slice::from_ref(e)),
        None => section("genesis", &[]),
    }
    section(
        "bundle manifest (SHA-256 of every file)",
        &r.manifest_problems,
    );
    // A gap is not a discrepancy (spec §10): it is reported as what it is,
    // under its own tag, and never as passing.
    if r.linkage_gaps.is_empty() {
        println!("  [ok]   chain linkage (no gaps)");
    } else {
        println!(
            "  [gap]  chain linkage: slots no leaf holds — gaps at Level 1, not threaded \
             (spec §10)"
        );
        list(&r.linkage_gaps);
    }
    notes(&r.claim_notes);
    let leaf_lines: Vec<String> = r
        .leaf_mismatches
        .iter()
        .cloned()
        .chain(
            r.leaves_not_recomputed
                .iter()
                .map(|l| format!("{l}: not recomputed")),
        )
        .collect();
    let leaf_title = "leaf recomputation (all leaves re-hash)";
    if r.leaf_mismatches.is_empty()
        && !r.leaves_not_recomputed.is_empty()
        && r.genesis_error.is_none()
        && !r.linkage_gaps.is_empty()
    {
        // Only the leaves after a gap went unchecked: not passing, and not
        // a discrepancy either.
        println!("  [gap]  {leaf_title}");
        list(&leaf_lines);
    } else {
        section(leaf_title, &leaf_lines);
    }
    let merkle_title = "Merkle blocks (roots + actions_count binding)";
    if r.block_problems.is_empty() && !r.blocks_short_of_a_leaf.is_empty() {
        // A root the evidence cannot judge is neither a mismatch nor
        // verified (spec §10, Sealing): never under [ok].
        println!(
            "  [gap]  {merkle_title}: sealed block(s) {} hold a slot no leaf holds, their roots \
             not judged (spec §10)",
            r.blocks_short_of_a_leaf
                .iter()
                .map(i64::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        );
    } else {
        section(merkle_title, &r.block_problems);
    }
    notes(&r.block_notes);
    section(
        "tombstone consistency (GDPR erasure)",
        &r.tombstone_problems,
    );
    notes(&r.erasure_notes);
    section(
        "forensic snapshots (inputs recompute their hash)",
        &r.snapshot_problems,
    );
    section("config anchors (content-addressed)", &r.config_problems);

    if r.config_anchors > 0 {
        // `[ok]` only when every anchor has its row; otherwise the count is
        // a note, and the rows it lacks are listed under the next heading.
        let tag = if r.config_anchors_without_row == 0 {
            "[ok]  "
        } else {
            "[note]"
        };
        println!(
            "  {tag} config anchors named by the chain: {}, {} without a row (spec §9.2)",
            r.config_anchors, r.config_anchors_without_row
        );
    }
    if !r.config_unresolved.is_empty() {
        println!(
            "  [note] {} config anchor(s) not resolvable (report-only, spec §9.2):",
            r.config_unresolved.len()
        );
        list(&r.config_unresolved);
    }

    println!("\nLevel 2 — attribution (authorship / anti-operator tamper):");
    println!(
        "  [skip] requires the per-deployment seed; not verifiable by a third party (spec §8, §10)"
    );

    println!();
    match r.outcome() {
        Outcome::Ok => println!(
            "RESULT: OK — structural integrity verified ({} leaves, {} blocks).",
            r.leaf_count, r.block_count
        ),
        Outcome::Gaps => {
            let mut what = Vec::new();
            if !r.linkage_gaps.is_empty() {
                what.push(format!(
                    "{} gap(s) — slots no leaf holds — leave linkage unproven across them",
                    r.linkage_gaps.len()
                ));
            }
            if !r.blocks_short_of_a_leaf.is_empty() {
                what.push(format!(
                    "sealed block(s) {} hold a slot no leaf holds, their roots not judged",
                    r.blocks_short_of_a_leaf
                        .iter()
                        .map(i64::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            println!(
                "RESULT: GAPS — no discrepancy found, and {}. Whether something explains them \
                 is a Level 2 question (spec §10).",
                what.join("; ")
            );
        }
        Outcome::Failed => println!(
            "RESULT: FAILED — {} discrepancy(ies) found. This bundle is not intact.",
            r.discrepancies()
        ),
    }
}
