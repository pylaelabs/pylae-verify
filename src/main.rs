//! pylae-verify — independent verifier for Pylae audit-evidence bundles.
//!
//! Re-checks a `pylae chain export` bundle using only the published Pylae
//! Evidence Format Specification and standard cryptography — no Pylae source,
//! no private keys. Implements the STRUCTURAL (keyless) verification level;
//! the ATTRIBUTION level is seed-keyed and out of scope by design (spec §8, §10).
//! It reads evidence formats 4 and 5, and says which one it read.
//!
//! Exit codes:
//! - 0: structural verification passed, or `--help` / `--version` asked for;
//! - 1: a discrepancy was found;
//! - 2: usage error, or the bundle could not be read, or it declares an
//!   evidence format this version does not read;
//! - 3: no discrepancy, and slots no leaf holds remain at Level 1: gaps
//!   that leave linkage unproven, or a sealed block whose root is then not
//!   judged (spec §10).
//!
//! With `--earlier`, 1 is also a row of the earlier bundle missing or changed,
//! or that bundle not intact, and 2 that bundle not read. Its gaps are a note.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::Path;
use std::process::ExitCode;

use pylae_verify::bundle::{Bundle, BundleWithText};
use pylae_verify::chain::Format;
use pylae_verify::compare::{compare, Comparison};
use pylae_verify::records::{named_records, named_slots, Records};
use pylae_verify::verify::{self, BeganOnFree, Outcome, Report};
use pylae_verify::SPEC_VERSION;

fn main() -> ExitCode {
    // `args_os`: a folder name need not be Unicode, and reading it must not
    // stop the verifier.
    let mut args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let earlier = match take_earlier(&mut args) {
        Ok(earlier) => earlier,
        Err(problem) => {
            eprintln!("error: {problem}");
            eprint!("{}", usage());
            return ExitCode::from(2);
        }
    };
    let dir = match args.as_slice() {
        [one] if earlier.is_none() && (one == "-h" || one == "--help") => {
            print!("{}", usage());
            return ExitCode::SUCCESS;
        }
        [one] if earlier.is_none() && one == "--version" => {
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
        [] if earlier.is_none() => {
            eprint!("{}", usage());
            return ExitCode::from(2);
        }
        _ => {
            eprintln!("error: one bundle folder, and nothing else");
            eprint!("{}", usage());
            return ExitCode::from(2);
        }
    };

    let outcome = match &earlier {
        None => verify_alone(dir),
        Some(earlier) => verify_and_compare(dir, Path::new(earlier)),
    };
    match outcome {
        Ok(Outcome::Ok) => ExitCode::SUCCESS,
        Ok(Outcome::Failed) => ExitCode::from(1),
        Ok(Outcome::Gaps) => ExitCode::from(3),
        Err(e) => {
            eprintln!("error: {}", shown(&e));
            ExitCode::from(2)
        }
    }
}

/// Takes `--earlier` out of `args`, with its value: the argument after it,
/// whatever that is. From `--` on there are no options.
fn take_earlier(args: &mut Vec<OsString>) -> Result<Option<OsString>, &'static str> {
    let mut earlier = None;
    let mut at = 0;
    while at < args.len() && args[at] != "--" {
        if args[at] != "--earlier" {
            at += 1;
        } else if earlier.is_some() {
            return Err("--earlier goes once");
        } else if at + 1 == args.len() {
            return Err("--earlier needs the folder of the earlier bundle after it");
        } else {
            earlier = args.drain(at..at + 2).nth(1);
        }
    }
    Ok(earlier)
}

fn verify_alone(dir: &Path) -> Result<Outcome, String> {
    let bundle = Bundle::load(dir)?;
    let report = verify::verify(&bundle);
    print_report(&bundle, &report);
    print_result(&report);
    Ok(report.outcome())
}

/// Verifies the bundle, and holds it to an earlier one, which is verified on
/// its own. Nothing is printed unless both were read.
fn verify_and_compare(dir: &Path, earlier: &Path) -> Result<Outcome, String> {
    let bundle = BundleWithText::load(dir)?;
    let earlier = BundleWithText::load(earlier).map_err(|e| format!("the earlier bundle: {e}"))?;
    let comparison = compare(&earlier, &bundle);
    let report = verify::verify(&bundle.bundle);
    let earlier_report = verify::verify(&earlier.bundle);
    let failed = !comparison.problems.is_empty() || earlier_report.outcome() == Outcome::Failed;
    let outcome = if failed {
        Outcome::Failed
    } else {
        report.outcome()
    };
    print_report(&bundle.bundle, &report);
    print_comparison(&earlier, &earlier_report, &comparison);
    print_result_of_both(outcome, &report, &earlier_report, &comparison);
    Ok(outcome)
}

fn usage() -> String {
    format!(
        "pylae-verify {}\n\
         Independent structural verifier for Pylae evidence bundles.\n\n\
         Usage:\n  \
         pylae-verify <bundle-dir>     verify an exported evidence bundle\n  \
         pylae-verify -- <bundle-dir>  the same, for a folder whose name starts with '-'\n  \
         pylae-verify --earlier <earlier-bundle-dir> <bundle-dir>\n                                \
         the same, and whether anything in a bundle exported\n                                \
         earlier is missing from this one, or changed\n  \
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

/// The genesis line: bare when the chain is read from the declared
/// fingerprint, and otherwise with the record that says it began on Free. That
/// it began there is said only when its first leaf links to the Free genesis.
fn genesis_title(began: Option<BeganOnFree>) -> String {
    let Some(BeganOnFree {
        slot,
        record_recomputed,
        first_leaf_recomputed,
    }) = began
    else {
        return "genesis".to_string();
    };
    let mut why = if first_leaf_recomputed {
        format!(
            "this chain began on Free: a chain.identity_upgraded leaf at slot {slot} records the \
             move to the fingerprint identity.json declares"
        )
    } else {
        format!(
            "read from the Free fingerprint: a chain.identity_upgraded leaf at slot {slot} \
             records the move from it to the one identity.json declares; no first leaf here \
             is established to link to it"
        )
    };
    if !record_recomputed {
        why.push_str(&format!(
            "; the leaf at slot {slot} does not recompute here, or another row claims that slot"
        ));
    }
    format!("genesis ({why})")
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
    println!("read as evidence format {}", r.format.number());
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
        None => section(&genesis_title(r.began_on_free), &[]),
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
    note_allowed_actions(r);

    println!("\nLevel 2 — attribution (authorship / anti-operator tamper):");
    println!(
        "  [skip] requires the per-deployment seed; not verifiable by a third party (spec §8, §10)"
    );
}

/// The note of spec §10, "The records beside an allowed action". Its first
/// line says what it is worth, which is what Level 1 concluded; its labels
/// name the records and never say what became of a call.
fn note_allowed_actions(r: &Report) {
    let worth = match r.outcome() {
        Outcome::Ok => "Level 1 shows the bundle consistent, not who wrote it (spec §10)",
        Outcome::Gaps => {
            "Level 1 concludes GAPS: it has not shown the bundle consistent throughout, and never \
             shows who wrote it (spec §10); what it could not check is listed above"
        }
        Outcome::Failed => {
            "Level 1 concludes FAILED: it has not shown the bundle consistent, and never shows \
             who wrote it (spec §10)"
        }
    };
    let allowed = &r.allowed_actions;
    println!(
        "  [note] allowed actions in this bundle's sealed blocks: {}, by the records the rows \
         hold for each — as the rows state it; {worth}",
        allowed.counted()
    );
    let line = |text: String| println!("           - {text}");
    let of = |records: Records| allowed.sealed.get(&records);
    let none = Records::default();
    if let Some(slots) = of(Records {
        responses: 1,
        ..none
    }) {
        // The only slots of counted actions not listed: those of every other one are.
        let joined = match r.format {
            Format::Four => "matched by row, which no leaf seals",
            Format::Five => {
                "matched by row: the action leaf and the response leaf both seal its id"
            }
        };
        line(format!(
            "a response leaf, the server's or Pylae's, and nothing else ({joined}): {}",
            slots.len()
        ));
    }
    if let Some(slots) = of(Records {
        indeterminate: 1,
        ..none
    }) {
        line(format!(
            "an indeterminate-delivery event, and nothing else (its details may say more): {}, \
             at {}",
            slots.len(),
            named_slots(slots)
        ));
    }
    if let Some(slots) = of(Records {
        not_sealed: 1,
        ..none
    }) {
        line(format!(
            "a response-not-sealed event, and nothing else: {}, at {} (matched by slot alone)",
            slots.len(),
            named_slots(slots)
        ));
    }
    if let Some(slots) = of(Records {
        not_sent: 1,
        ..none
    }) {
        line(format!(
            "a not-sent event, and nothing else: {}, at {}",
            slots.len(),
            named_slots(slots)
        ));
    }
    let several = || allowed.sealed.iter().filter(|(rec, _)| rec.total() > 1);
    line(format!(
        "more than one record: {}",
        several().map(|(_, slots)| slots.len()).sum::<usize>()
    ));
    for (records, slots) in several() {
        let mut text = format!(
            "{}: {}, at {}",
            named_records(records),
            slots.len(),
            named_slots(slots)
        );
        if records.not_sealed > 0 {
            text.push_str(" (response-not-sealed event: matched by slot alone)");
        }
        if records.contradict() {
            text.push_str(" (one contradicts the other)");
        }
        println!("               {text}");
    }
    line(match of(none) {
        None => "none of these records: 0".to_string(),
        Some(slots) => format!(
            "none of these records: {}, at {}; this note does not say what became of {}",
            slots.len(),
            named_slots(slots),
            if slots.len() == 1 { "it" } else { "each" }
        ),
    });
    let outside = "outside every sealed block of this bundle, so not counted above";
    line(match allowed.outside_slots {
        None => format!("{outside}: 0"),
        Some((first, last)) if first == last => {
            format!("{outside}: {}, at slot {first}", allowed.outside)
        }
        Some((first, last)) => format!(
            "{outside}: {}, in slots {first} to {last}; other leaves may sit in between",
            allowed.outside
        ),
    });
}

/// What of an earlier bundle is missing from the one verified, or changed.
fn print_comparison(earlier: &BundleWithText, r: &Report, c: &Comparison) {
    println!("\nComparison with an earlier bundle:");
    let dir = earlier.bundle.dir.display().to_string();
    println!("  earlier bundle: {}", shown(&dir));
    let mut exported = String::new();
    if !earlier.bundle.manifest.tool_version.is_empty() {
        let version = shown(&earlier.bundle.manifest.tool_version);
        let _ = write!(exported, " by Pylae {version}");
    }
    if let Some(at) = &earlier.created_at {
        let _ = write!(exported, " at {}", shown(at));
    }
    if !exported.is_empty() {
        println!("  exported{exported}");
    }
    let format = earlier.bundle.format.number();
    println!("  read as evidence format {format}");
    let sha256 = &earlier.manifest_sha256;
    println!("  SHA-256 of its MANIFEST.json: {sha256}");
    let classes: Vec<String> = c.rows.iter().map(|(of, n)| format!("{of} {n}")).collect();
    println!(
        "  rows compared: {} ({}), up to slot {}",
        rows_compared(c),
        classes.join(", "),
        c.reach
    );
    if r.outcome() == Outcome::Failed {
        println!(
            "  [FAIL] the earlier bundle on its own, Level 1: {} discrepancy(ies)",
            r.discrepancies()
        );
    } else {
        println!("  [ok]   the earlier bundle on its own, Level 1: no discrepancy");
    }
    if !r.linkage_gaps.is_empty() || !r.blocks_short_of_a_leaf.is_empty() {
        println!("  [note] the earlier bundle has slots no leaf holds: nothing is said of those");
    }
    if c.problems.is_empty() {
        println!("  [ok]   none of its rows is missing or changed");
    }
    for problem in &c.problems {
        println!("  [FAIL] {}", shown(problem));
    }
    notes(&c.notes);
    println!("  [note] identity.json and REPORT.md are not compared");
}

fn rows_compared(c: &Comparison) -> usize {
    c.rows.iter().map(|(_, count)| count).sum()
}

/// The result of a bundle held to an earlier one, in one line for the whole.
/// A failure says what failed: the bundle, the comparison or the earlier one.
fn print_result_of_both(outcome: Outcome, r: &Report, earlier: &Report, c: &Comparison) {
    let rows = rows_compared(c);
    let mut held = format!("none of the {rows} row(s) of the earlier bundle is missing or changed");
    if c.written > 0 {
        let _ = write!(held, "; {} action(s) written to since, as noted", c.written);
    }
    if c.erased > 0 {
        let _ = write!(held, "; {} action(s) erased since", c.erased);
    }
    println!();
    match outcome {
        Outcome::Ok => println!(
            "RESULT: OK — structural integrity verified ({} leaves, {} blocks), and {held}.",
            r.leaf_count, r.block_count
        ),
        Outcome::Gaps => println!(
            "RESULT: GAPS — no discrepancy found, and {held}. This bundle has slots no leaf \
             holds: whether something explains them is a Level 2 question (spec §10)."
        ),
        Outcome::Failed => {
            let mut failed = Vec::new();
            if r.outcome() == Outcome::Failed {
                let found = r.discrepancies();
                failed.push(format!(
                    "this bundle is not intact: {found} discrepancy(ies)"
                ));
            }
            if !c.problems.is_empty() {
                failed.push(format!(
                    "of the {rows} row(s) of the earlier bundle, {} missing and {} changed",
                    c.missing, c.changed
                ));
            }
            if earlier.outcome() == Outcome::Failed {
                failed.push(format!(
                    "the earlier bundle is not intact: {} discrepancy(ies), and anything the \
                     comparison found may come from it",
                    earlier.discrepancies()
                ));
            }
            println!("RESULT: FAILED — {}.", failed.join("; "));
        }
    }
}

fn print_result(r: &Report) {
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The line says that a chain began on Free only when its first leaf links
    /// to the Free genesis, and never calls recomputed a record that was not.
    #[test]
    fn the_genesis_line_says_no_more_than_the_walk_found() {
        let line = |record_recomputed, first_leaf_recomputed| {
            genesis_title(Some(BeganOnFree {
                slot: 5,
                record_recomputed,
                first_leaf_recomputed,
            }))
        };
        assert_eq!(genesis_title(None), "genesis");
        for record in [true, false] {
            for first in [true, false] {
                let line = line(record, first);
                assert!(line.contains("at slot 5 "), "{line}");
                assert_eq!(line.contains("began on Free"), first, "{line}");
                assert_eq!(line.contains("does not recompute"), !record, "{line}");
            }
        }
    }
}
