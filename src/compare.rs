//! Comparison of a bundle with an earlier one of the same deployment.
//!
//! The rule: every row of the earlier bundle is in the later one, and every
//! column of it says the same. What the later one adds is not looked at. Pylae
//! writes to an action after storing it, in the four ways listed here: any
//! other difference is a change.
//!
//! Every hash Level 1 recomputes is keyless, so whoever can rewrite every row
//! can rebuild the chain, and it passes on its own (spec §10). Held to a copy
//! that someone else kept, it shows what changed since.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde::de::{Deserializer as _, IgnoredAny, MapAccess, Visitor};
use serde_json::Value;

use crate::bundle::{Bundle, BundleWithText, ErasureRow};
use crate::chain::{normalize_timestamp, Format};
use crate::verify::{format_runs, recomputed_tombstone, CLEARED_BY_ERASURE, DOMAIN_MAX, SALT};

// ── What is compared ────────────────────────────────────────────────────────

/// One of the six row files (spec §9).
struct RowFile {
    name: &'static str,
    /// What the report calls its rows, and what it places them by.
    rows: &'static str,
    by: &'static str,
    /// The key and the place of every row, in file order.
    keys: fn(&Bundle) -> Vec<Key<'_>>,
    /// The columns this version knows, which are the ones the export writes.
    /// Any other is not judged (spec §9), and named when its row differs.
    columns: &'static [&'static str],
    /// Those evidence format 5 adds to them (spec §9). In format 4 they are
    /// columns this version does not know, as they always were.
    added_by_format_5: &'static [&'static str],
}

impl RowFile {
    /// The columns known in a comparison of bundles of `format`.
    fn known(&self, format: Format) -> impl Iterator<Item = &'static str> {
        let added: &'static [&'static str] = match format {
            Format::Four => &[],
            Format::Five => self.added_by_format_5,
        };
        self.columns.iter().chain(added).copied()
    }
}

#[rustfmt::skip]
const FILES: [RowFile; 6] = [
    RowFile { name: "actions.jsonl", rows: "actions", by: "slot(s)",
        // Its own slot, or its response's when that is its only leaf.
        keys: |b| b.actions.iter().map(|a| (a.id.as_str().into(), a.chain_version.or(a.response_chain_version)
            .map_or_else(|| Place::Name(format!("none ({})", a.id)), Place::Number))).collect(),
        columns: &[
            "id", "agent_id", "server_id", "session_id", "internal_session_id", "method",
            "tool_name", "resource_uri", "prompt_name", "model_id", "request_params",
            "response_summary", "response_hash", "request_size_bytes", "response_size_bytes",
            "decision", "policy_id", "policy_evaluation_us", "latency_us", "upstream_latency_us",
            "request_tokens", "response_tokens", "cost_microcents", "cost_estimated",
            "cost_settled_at", "currency", "metadata", "decision_source", "abc_id", "chain_hash",
            "chain_version", "evaluation_trace", "pii_detected", "security_flags",
            "blast_radius_score", "blast_radius_cumulative", "redacted_at", "redacted_actor",
            "redacted_reason", "redacted_marker_hash", "timestamp", "request_params_truncated",
            "request_params_original_size", "request_params_raw_hash", "response_chain_hash",
            "response_chain_version", "response_raw_hash", "response_truncated",
            "response_original_size", "response_chain_timestamp", "snapshot_hash",
        ],
        added_by_format_5: &[
            "mcp_protocol_version", "forwarded_params_hash", "approved_escalation_id",
            "evaluation_trace_hash", SALT,
        ] },
    RowFile { name: "events.jsonl", rows: "events", by: "slot(s)",
        keys: |b| b.events.iter().map(|e| (e.id.as_str().into(), Place::Number(e.chain_version))).collect(),
        columns: &[
            "id", "event_type", "timestamp", "details", "signature", "event_uid", "chain_hash",
            "chain_version",
        ],
        added_by_format_5: &[] },
    RowFile { name: "erasures.jsonl", rows: "erasures", by: "slot(s)",
        keys: |b| b.erasures.iter().map(|e| (e.id.as_str().into(), Place::Number(e.chain_version))).collect(),
        columns: &[
            "id", "target_action_id", "actor", "reason", "timestamp", "chain_hash",
            "chain_version", "tombstone_hash", "original_params_hash",
        ],
        added_by_format_5: &[] },
    RowFile { name: "snapshots.jsonl", rows: "snapshots", by: "slot(s)",
        keys: |b| b.snapshots.iter().map(|s| (s.action_id.as_str().into(), Place::Number(s.chain_version))).collect(),
        columns: &[
            "action_id", "chain_version", "security_posture", "cost_ceiling", "agent_profile_id",
            "active_policy_ids", "active_contract_id", "damage_estimate", "snapshot_hash",
            "created_at",
        ],
        added_by_format_5: &[] },
    RowFile { name: "blocks.jsonl", rows: "blocks", by: "block(s)",
        keys: |b| b.blocks.iter().map(|b| (b.block_number.to_string().into(), Place::Number(b.block_number))).collect(),
        columns: &[
            "block_number", "merkle_root", "prev_block_merkle", "actions_count",
            "first_action_id", "last_action_id", "first_chain_version", "last_chain_version",
            "last_chain_hash", "created_at",
        ],
        // A signature taken away since is a change, the first block's too.
        added_by_format_5: &["signature"] },
    RowFile { name: "config_archive.jsonl", rows: "config artifacts", by: "hash(es)",
        // Cut at a character: the hash is the bundle's word, and need not be ASCII.
        keys: |b| b.configs.iter().map(|c| (c.content_hash.as_str().into(),
            Place::Name(c.content_hash.chars().take(12).collect()))).collect(),
        columns: &["content_hash", "kind", "content", "metadata", "archived_at_utc"],
        added_by_format_5: &[] },
];

/// The columns that hold an instant. A bundle may write one in either of two
/// forms, `Z` and `+00:00` (spec §9), and both say the same.
#[rustfmt::skip]
const INSTANTS: [&str; 6] = [
    "timestamp", "created_at", "archived_at_utc", "redacted_at", "cost_settled_at",
    "response_chain_timestamp",
];

// ── What Pylae writes to an action after storing it ─────────────────────────
//
// Each write in the words of the report, with the columns it touches.

/// An erasure, made once: it clears the columns of [`CLEARED_BY_ERASURE`] and,
/// in format 5, the [`SALT`], and sets four markers (spec §6).
const ERASED: &str = "erased since";
#[rustfmt::skip]
const MARKERS: [&str; 4] = ["redacted_marker_hash", "redacted_at", "redacted_actor", "redacted_reason"];

/// The response to a call that was let through: it fills twelve columns in one
/// write.
const ANSWERED: &str = "response received since";
#[rustfmt::skip]
const RESPONSE: [&str; 12] = [
    "response_summary", "response_hash", "response_size_bytes", "response_tokens", "latency_us",
    "upstream_latency_us", "response_chain_version", "response_raw_hash", "response_truncated",
    "response_original_size", "response_chain_timestamp", "response_chain_hash",
];

/// The settlement of a reserved cost.
const SETTLED: &str = "reserved cost settled since";
const COST: [&str; 3] = ["cost_microcents", "cost_estimated", "cost_settled_at"];

/// What is found once a call was let through, merged into these: the merge
/// takes nothing away, and may add nothing.
const FLAGGED: &str = "PII types or security flags merged since";
const FLAGS: [&str; 2] = ["pii_detected", "security_flags"];

/// The write that leaves `column` as `b` has it in an action that was as `a`
/// has it, if one does. `erased` is [`erased_since`] of the two. Each write
/// depends on columns no row of another file has, so none is found in those.
fn later_write(column: &str, a: &Columns, b: &Columns, erased: bool) -> Option<&'static str> {
    let unset = |columns: &[&str]| columns.iter().all(|c| !a.contains_key(*c));
    // The salt is a column only in format 5: in format 4 none is compared.
    let clearable = column == SALT || CLEARED_BY_ERASURE.iter().any(|(name, _)| *name == column);
    let marker = MARKERS.contains(&column);
    let reserved =
        a.get("cost_estimated") == Some(&Value::Bool(true)) && unset(&["cost_settled_at"]);
    // No other call reaches a server, so nothing comes back for one.
    let sent = a.get("decision").and_then(Value::as_str) == Some("allow");
    if clearable && !unset(&MARKERS) {
        // Erased already in the earlier bundle: it stays as it was left.
        None
    } else if erased && (marker || (clearable && !b.contains_key(column))) {
        Some(ERASED)
    } else if sent && RESPONSE.contains(&column) && unset(&RESPONSE) {
        Some(ANSWERED)
    } else if COST.contains(&column) && reserved && b.contains_key("cost_settled_at") {
        Some(SETTLED)
    } else if sent && FLAGS.contains(&column) && only_adds(a.get(column), b.get(column)) {
        Some(FLAGGED)
    } else {
        None
    }
}

/// Whether `a` carries no marker, and `b` the four that one of `erasures`, by
/// its tombstone, sets on the `id` of `a`.
fn erased_since(a: &Columns, b: &Columns, erasures: &HashMap<&str, &ErasureRow>) -> bool {
    let marker = |column: &str| b.get(column).and_then(Value::as_str);
    let erasure = marker("redacted_marker_hash").and_then(|hash| erasures.get(hash));
    MARKERS.iter().all(|m| !a.contains_key(*m))
        && erasure.is_some_and(|e| {
            let at = normalize_timestamp(&e.timestamp);
            a.get("id").and_then(Value::as_str) == Some(&e.target_action_id)
                && marker("redacted_at") == Some(&at)
                && marker("redacted_actor") == Some(&e.actor)
                && marker("redacted_reason") == Some(&e.reason)
        })
}

/// Whether `b` holds all of `a`: the items of an array, or the members of an
/// object with the value they had. Null holds nothing.
fn only_adds(a: Option<&Value>, b: Option<&Value>) -> bool {
    match (a, b) {
        (None, Some(_)) => true,
        (Some(Value::Array(a)), Some(Value::Array(b))) if a.len() <= b.len() => {
            let b: HashSet<&Value> = b.iter().collect();
            a.iter().all(|item| b.contains(item))
        }
        (Some(Value::Object(a)), Some(Value::Object(b))) => {
            a.iter().all(|(name, value)| b.get(name) == Some(value))
        }
        _ => false,
    }
}

// ── Rows ────────────────────────────────────────────────────────────────────

/// Where the report says a row is: its slot or its block number, or what
/// stands for one in a row that has neither.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Place {
    Number(i64),
    Name(String),
}

/// What finds a row in the other bundle, and its place in this one.
type Key<'a> = (Cow<'a, str>, Place);

struct Row<'a> {
    key: Cow<'a, str>,
    /// Its position among the rows of its file, by place.
    at: usize,
    /// Its text.
    line: &'a str,
}

/// The rows of a file, sorted by key, and the places of all of them, in order.
fn rows_of<'a>(file: &RowFile, b: &'a BundleWithText) -> (Vec<Row<'a>>, Vec<Place>) {
    let keys = (file.keys)(&b.bundle).into_iter();
    let mut by_place: Vec<_> = keys.zip(b.rows(file.name)).collect();
    by_place.sort_by(|((_, a), _), ((_, b), _)| a.cmp(b));
    let row = |(at, ((key, place), line))| (Row { key, at, line }, place);
    let (mut rows, places): (Vec<_>, _) = by_place.into_iter().enumerate().map(row).unzip();
    rows.sort_by(|a, b| a.key.cmp(&b.key));
    (rows, places)
}

/// The columns of a row that this version knows and that hold a value: an
/// absent column and a null one say the same. Instants are in one form.
type Columns = HashMap<String, Value>;

// ── The comparison ──────────────────────────────────────────────────────────

/// What is found of a row of the earlier bundle.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Finding {
    Missing,
    /// The two differ, and one holds a value that cannot be read.
    Unreadable,
    /// This column says something else.
    Changed(&'static str),
    /// One of the later writes, in its words.
    Written(&'static str),
}

/// Each finding, with the rows it is of: their positions by place.
type Findings = BTreeMap<Finding, BTreeSet<usize>>;

/// The rows of one file, held to the later bundle's.
struct Held<'a> {
    file: &'a RowFile,
    /// The format the two bundles are compared as.
    format: Format,
    /// The later bundle's whose tombstone recomputes, by tombstone.
    erasures: &'a HashMap<&'a str, &'a ErasureRow>,
    found: Findings,
    /// The columns this version does not know, of the rows read.
    unknown: &'a mut BTreeSet<String>,
}

impl Held<'_> {
    /// Holds `rows` to `twins`, the later bundle's, both sorted by key. Where a
    /// key repeats, the first row of the earlier bundle that has it is held to
    /// every one of the later bundle, and its other rows to the first of
    /// those. That finds any two that differ, and reads each row once: the
    /// cost is that of the two files.
    fn hold(&mut self, rows: &[Row<'_>], twins: &[Row<'_>]) {
        for of_key in rows.chunk_by(|a, b| a.key == b.key) {
            let (first, others) = (&of_key[0], &of_key[1..]);
            let twins = &twins[twins.partition_point(|t| t.key < first.key)..];
            let twins = &twins[..twins.partition_point(|t| t.key == first.key)];
            let Some((twin, more)) = twins.split_first() else {
                let missing = self.found.entry(Finding::Missing).or_default();
                missing.extend(of_key.iter().map(|row| row.at));
                continue;
            };
            if others.iter().chain(twins).all(|row| row.line == first.line) {
                continue;
            }
            let (a, b) = (self.read(first), self.read(twin));
            self.compare(first.at, &a, &b);
            for twin in more {
                let b = self.read(twin);
                self.compare(first.at, &a, &b);
            }
            for row in others {
                let a = self.read(row);
                self.compare(row.at, &a, &b);
            }
        }
    }

    /// The columns of a row, or its text when it cannot be read: it holds a
    /// number no double does, a lone surrogate or more nesting than the parser
    /// follows.
    fn read<'a>(&mut self, row: &Row<'a>) -> Result<Columns, &'a str> {
        let columns = serde_json::Deserializer::from_str(row.line).deserialize_map(self);
        columns.map_err(|_| row.line)
    }

    /// Compares `a`, the row at `at`, with a row of the later bundle that has
    /// its key: column by column, or by their text when one cannot be read.
    fn compare(&mut self, at: usize, a: &Result<Columns, &str>, b: &Result<Columns, &str>) {
        let mut find = |finding| self.found.entry(finding).or_default().insert(at);
        let (Ok(a), Ok(b)) = (a, b) else {
            if a != b {
                find(Finding::Unreadable);
            }
            return;
        };
        let erased = erased_since(a, b, self.erasures);
        for column in self.file.known(self.format) {
            if a.get(column) != b.get(column) {
                let write = later_write(column, a, b, erased);
                find(write.map_or(Finding::Changed(column), Finding::Written));
            }
        }
    }
}

/// Reads the columns of a row. Of one this version does not know it takes the
/// name alone: the value may be one no parser holds.
impl<'de> Visitor<'de> for &mut Held<'_> {
    type Value = Columns;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a row")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut row: A) -> Result<Columns, A::Error> {
        let mut columns = Columns::new();
        while let Some(name) = row.next_key::<String>()? {
            if !self.file.known(self.format).any(|known| known == name) {
                row.next_value::<IgnoredAny>()?;
                let unknown = format!("{name} ({})", self.file.name);
                self.unknown.insert(unknown);
                continue;
            }
            let mut value: Value = row.next_value()?;
            if let (true, Value::String(at)) = (INSTANTS.contains(&name.as_str()), &mut value) {
                *at = normalize_timestamp(at);
            }
            if !value.is_null() {
                columns.insert(name, value);
            }
        }
        Ok(columns)
    }
}

/// What the comparison found, worded for the report.
#[derive(Default)]
pub struct Comparison {
    /// The rows of the earlier bundle, by class: every one was compared.
    pub rows: Vec<(&'static str, usize)>,
    /// The highest slot a leaf of it holds, 0 with none.
    pub reach: i64,
    /// How many of its rows are missing, or changed, and how many of its
    /// actions were written to since, or erased: one erased is not in both.
    pub missing: usize,
    pub changed: usize,
    pub written: usize,
    pub erased: usize,
    /// One line for the rows missing from a class, one for a column changed,
    /// one for the rows changed that cannot be read.
    pub problems: Vec<String>,
    /// What is no change: what Pylae wrote since, the columns this version
    /// does not know, and which two bundles these may be.
    pub notes: Vec<String>,
}

impl Comparison {
    fn add(&mut self, file: &RowFile, places: &[Place], found: &Findings) {
        let mut changed: BTreeSet<&usize> = BTreeSet::new();
        let mut written: BTreeSet<&usize> = BTreeSet::new();
        let mut erased: BTreeSet<&usize> = BTreeSet::new();
        for (finding, ats) in found {
            let count = ats.len();
            let (lines, what) = match finding {
                Finding::Missing => {
                    self.missing += count;
                    (&mut self.problems, "missing".to_string())
                }
                Finding::Unreadable => {
                    changed.extend(ats);
                    let what = "changed, with a value that cannot be read";
                    (&mut self.problems, what.to_string())
                }
                Finding::Changed(column) => {
                    changed.extend(ats);
                    (&mut self.problems, format!("{column} changed"))
                }
                Finding::Written(write) => {
                    let since = if *write == ERASED {
                        &mut erased
                    } else {
                        &mut written
                    };
                    since.extend(ats);
                    (&mut self.notes, write.to_string())
                }
            };
            let (class, at) = (file.rows, in_runs(file.by, places, ats));
            lines.push(format!("{class}: {what} — {count} row(s), {at}"));
        }
        self.rows.push((file.rows, places.len()));
        self.changed += changed.len();
        self.written += written.difference(&erased).count();
        self.erased += erased.len();
    }

    /// Notes that the two may be the wrong way round, or of two chains.
    fn add_which_two(&mut self, earlier: &Bundle, later: &Bundle) {
        let (earlier, later) = (leaves(earlier), leaves(later));
        let reaches = reach(&later);
        self.reach = reach(&earlier);
        if self.reach > reaches {
            self.notes.push(format!(
                "the earlier bundle reaches slot {} and this one slot {reaches}: the two may \
                 have been given the wrong way round",
                self.reach
            ));
        }
        // A leaf's hash commits to every leaf before it (spec §5): two chains
        // that share none differ from their first leaf on. A bundle with no
        // leaf shows no chain.
        let both = !earlier.is_empty() && !later.is_empty();
        if both && !earlier.keys().any(|hash| later.contains_key(hash)) {
            let line = "no leaf of the earlier bundle is in this one: it is of another \
                        deployment, or the chain was rebuilt from its first leaf";
            self.notes.push(line.to_string());
        }
    }
}

/// Holds every row of `earlier` to `later`.
///
/// The two are bundles of one deployment, and so of one evidence format: a
/// database holds one. The columns format 5 adds are compared when either
/// declares it, so that one of format 5 held to one that declares another
/// shows what differs.
pub fn compare(earlier: &BundleWithText, later: &BundleWithText) -> Comparison {
    let format = if earlier.bundle.format == Format::Five {
        Format::Five
    } else {
        later.bundle.format
    };
    let erasures = later.bundle.erasures.iter();
    let erasures = erasures
        .filter(|e| recomputed_tombstone(later.bundle.format, e) == e.tombstone_hash)
        .map(|e| (e.tombstone_hash.as_str(), e))
        .collect();
    let mut comparison = Comparison::default();
    let mut unknown = BTreeSet::new();
    for file in &FILES {
        let (rows, places) = rows_of(file, earlier);
        let (twins, _) = rows_of(file, later);
        let mut held = Held {
            file,
            format,
            erasures: &erasures,
            found: Findings::new(),
            unknown: &mut unknown,
        };
        held.hold(&rows, &twins);
        comparison.add(file, &places, &held.found);
    }
    if !unknown.is_empty() {
        let unknown = Vec::from_iter(unknown).join(", ");
        let line = format!("columns this version does not know, not compared: {unknown}");
        comparison.notes.push(line);
    }
    comparison.add_which_two(&earlier.bundle, &later.bundle);
    comparison
}

/// Where the rows at `ats` are, in runs of rows that follow one another in the
/// file, whatever leaves of other files hold slots between them: a chain
/// rebuilt from slot 45 on reads `all there are in slot(s) 45–1204`.
fn in_runs(by: &str, places: &[Place], ats: &BTreeSet<usize>) -> String {
    let mut runs: Vec<(i64, i64)> = Vec::new();
    let mut words = Vec::new();
    for at in ats {
        let follows = *at > 0 && ats.contains(&(at - 1));
        match (&places[*at], runs.last_mut()) {
            (Place::Name(name), _) => words.push(name.clone()),
            (Place::Number(n), Some(run)) if follows => run.1 = *n,
            (Place::Number(n), _) => runs.push((*n, *n)),
        }
    }
    if !runs.is_empty() {
        words.insert(0, format_runs(&runs));
    }
    let joined = runs.iter().any(|(from, to)| from != to);
    // Two rows of a forged bundle may share a slot, and `ats` hold only one of
    // them: the report then does not say that these are all there are.
    let whole = joined && places.windows(2).all(|two| two[0] != two[1]);
    let all = if whole { "all there are in " } else { "" };
    format!("{all}{by} {}", words.join(", "))
}

/// The slot of every leaf of the bundle that has one and a hash, by its hash.
fn leaves(b: &Bundle) -> HashMap<&str, i64> {
    let mut leaves = HashMap::new();
    for a in &b.actions {
        let response = a.response_chain_hash.as_deref();
        leaves.extend(a.chain_hash.as_deref().zip(a.chain_version));
        leaves.extend(response.zip(a.response_chain_version));
    }
    for e in &b.events {
        leaves.extend(e.chain_hash.as_deref().map(|hash| (hash, e.chain_version)));
    }
    for e in &b.erasures {
        leaves.insert(&e.chain_hash, e.chain_version);
    }
    leaves
}

/// The highest slot of the domain (spec §10) a leaf holds, 0 with none.
fn reach(leaves: &HashMap<&str, i64>) -> i64 {
    let slots = leaves.values().copied();
    let slots = slots.filter(|slot| (1..=DOMAIN_MAX).contains(slot));
    slots.max().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    /// A column the export gains is one this version does not know, and so
    /// does not compare, until it is listed: this fails first.
    #[test]
    fn the_columns_known_are_the_ones_the_export_writes() {
        let fixtures = ["demo-bundle", "conformance-bundle"].map(|name| {
            let root = Path::new(env!("CARGO_MANIFEST_DIR"));
            BundleWithText::load(&root.join("tests/fixtures").join(name)).unwrap()
        });
        for file in &FILES {
            let known: BTreeSet<&str> = file.columns.iter().copied().collect();
            let rows = fixtures.iter().flat_map(|b| b.rows(file.name));
            let mut read = 0;
            for line in rows {
                let row: HashMap<String, Value> = serde_json::from_str(line).unwrap();
                let written: BTreeSet<&str> = row.keys().map(String::as_str).collect();
                assert_eq!(written, known, "{}: {line}", file.name);
                read += 1;
            }
            assert!(read > 0, "no fixture holds a row of {}", file.name);
        }
    }

    /// A name written wrong in a list would match no column, and what it is
    /// there for would never apply. The columns a write depends on are in no
    /// other file, where it would hide a change.
    #[test]
    fn every_column_the_lists_name_is_one_an_export_writes() {
        for column in [&MARKERS[..], &RESPONSE, &COST, &FLAGS].concat() {
            let files = FILES.iter().filter(|f| f.columns.contains(&column));
            let files: Vec<&str> = files.map(|f| f.name).collect();
            assert_eq!(files, ["actions.jsonl"], "{column}");
        }
        for (column, _) in CLEARED_BY_ERASURE {
            assert!(FILES[0].columns.contains(&column), "{column}");
        }
        for column in INSTANTS {
            let written = FILES.iter().any(|f| f.columns.contains(&column));
            assert!(written, "{column}");
        }
    }
}
