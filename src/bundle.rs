//! Evidence-bundle reading and parsing — Pylae Evidence Format Spec §9.
//!
//! Reads a `pylae chain export` directory into typed rows. Only the fields the
//! verifier needs are deserialized; the exporter's other columns are ignored.
//! All I/O and parsing is fallible — nothing here panics on malformed input.
#![allow(dead_code)]

use serde::Deserialize;
use serde_json::Value;
use std::path::{Path, PathBuf};

use crate::canonical::sha256_hex;

// ── MANIFEST.json ───────────────────────────────────────────────────────────
#[derive(Debug, Deserialize)]
pub struct Manifest {
    pub files: Vec<ManifestEntry>,
    /// The version of the Pylae product that wrote the bundle — the exporter's,
    /// which is not necessarily the version that performed an erasure in it.
    #[serde(default)]
    pub tool_version: String,
}

#[derive(Debug, Deserialize)]
pub struct ManifestEntry {
    pub name: String,
    pub sha256: String,
    pub bytes: u64,
}

// ── identity.json ───────────────────────────────────────────────────────────
#[derive(Debug, Deserialize)]
pub struct Identity {
    pub stored_seed_fingerprint: Option<String>,
    pub instance_id: Option<String>,
    /// The sealed frontier the producer recorded: the highest
    /// `last_chain_version` of a block whose header is in the domain, 0 with
    /// none (spec §9). `None` when the field is absent, which no producer
    /// writes.
    #[serde(default)]
    pub last_sealed_version: Option<i64>,
    #[serde(default)]
    pub tool_version: String,
}

// ── Leaf rows ───────────────────────────────────────────────────────────────
#[derive(Debug, Deserialize)]
pub struct ActionRow {
    pub id: String,
    /// The action leaf's slot. Null on a row whose only leaf is its response:
    /// the chain stamped the response of an action it did not stamp (spec §9).
    #[serde(default)]
    pub chain_version: Option<i64>,
    pub agent_id: String,
    pub method: String,
    #[serde(default)]
    pub tool_name: Option<String>,
    #[serde(default)]
    pub request_params: Option<Value>,
    /// The hash of the params as they arrived, before the producer applied any
    /// truncation — the value the leaf committed (spec §9, precedence rule 1).
    /// Absent on rows written before the producer recorded it.
    #[serde(default)]
    pub request_params_raw_hash: Option<String>,
    pub decision: String,
    #[serde(default)]
    pub decision_source: Option<String>,
    #[serde(default)]
    pub policy_id: Option<String>,
    pub server_id: String,
    pub timestamp: String,
    /// Present once the exporter includes it (spec §9 / snapshot gap). Absent
    /// rows verify with the empty-sentinel snapshot the stamp path uses.
    #[serde(default)]
    pub snapshot_hash: Option<String>,
    #[serde(default)]
    pub request_params_truncated: Option<bool>,
    #[serde(default)]
    pub request_params_original_size: Option<i64>,
    /// Set on an erased action; drives tombstone resolution (spec §6).
    #[serde(default)]
    pub redacted_marker_hash: Option<String>,
    /// Null with `chain_version` on a response-only row. With a slot and no
    /// hash, the row is a leaf that does not recompute.
    #[serde(default)]
    pub chain_hash: Option<String>,
    // Response-leaf fields (spec §5.4); all absent when no response was captured.
    #[serde(default)]
    pub response_chain_version: Option<i64>,
    #[serde(default)]
    pub response_raw_hash: Option<String>,
    #[serde(default)]
    pub response_truncated: Option<bool>,
    #[serde(default)]
    pub response_original_size: Option<i64>,
    #[serde(default)]
    pub response_chain_timestamp: Option<String>,
    #[serde(default)]
    pub response_chain_hash: Option<String>,
    // The columns an erasure clears (spec §6). Read only to check that an
    // erased row no longer carries them; no leaf commits any of them.
    #[serde(default)]
    pub response_summary: Option<Value>,
    #[serde(default)]
    pub evaluation_trace: Option<Value>,
    #[serde(default)]
    pub pii_detected: Option<Value>,
    #[serde(default)]
    pub metadata: Option<Value>,
    #[serde(default)]
    pub resource_uri: Option<Value>,
    #[serde(default)]
    pub prompt_name: Option<Value>,
    #[serde(default)]
    pub security_flags: Option<Value>,
    #[serde(default)]
    pub response_hash: Option<Value>,
}

#[derive(Debug, Deserialize)]
pub struct ErasureRow {
    pub id: String,
    pub target_action_id: String,
    pub actor: String,
    pub reason: String,
    pub timestamp: String,
    pub chain_version: i64,
    pub tombstone_hash: String,
    pub original_params_hash: String,
    pub chain_hash: String,
}

#[derive(Debug, Deserialize)]
pub struct EventRow {
    pub id: String,
    pub event_type: String,
    pub timestamp: String,
    pub details: Value,
    pub chain_version: i64,
    /// Nullable on the wire: the export writes a slotted event row as it
    /// finds it, and one without its hash or its uid is a leaf that does not
    /// recompute, which the walk reports — never a bundle that cannot be read.
    #[serde(default)]
    pub chain_hash: Option<String>,
    #[serde(default)]
    pub event_uid: Option<String>,
    /// The `v1:`-prefixed HMAC tag of spec §8. Nullable: a leaf stamped
    /// without a signing context carries none.
    ///
    /// Level 2 is out of scope for this verifier, so nothing here checks
    /// it — but §9 lists it as a field of `events.jsonl`, and a reader
    /// that does not even deserialize a listed field cannot report that
    /// it went missing. Carrying it keeps that reportable, and lets a
    /// caller distinguish a signed anchor from an unsigned one.
    #[serde(default)]
    pub signature: Option<String>,
}

/// One row of `snapshots.jsonl` (spec §9): the six inputs of
/// `snapshot_hash` plus the hash they produce, so the construction is
/// recomputable from the bundle alone.
#[derive(Debug, Deserialize)]
pub struct SnapshotRow {
    pub action_id: String,
    #[serde(default)]
    pub chain_version: i64,
    pub security_posture: Value,
    pub cost_ceiling: Value,
    #[serde(default)]
    pub agent_profile_id: Option<String>,
    /// In stored order — the preimage writes them as they arrive.
    #[serde(default)]
    pub active_policy_ids: Vec<String>,
    #[serde(default)]
    pub active_contract_id: Option<String>,
    pub damage_estimate: Value,
    pub snapshot_hash: String,
    #[serde(default)]
    pub created_at: String,
}

#[derive(Debug, Deserialize)]
pub struct BlockRow {
    pub block_number: i64,
    pub merkle_root: String,
    pub prev_block_merkle: Option<String>,
    /// Signed, so a header claiming a negative count is a block the verifier
    /// reports rather than a bundle it cannot read.
    pub actions_count: i64,
    pub first_chain_version: i64,
    pub last_chain_version: i64,
    pub last_chain_hash: String,
}

#[derive(Debug, Deserialize)]
pub struct ConfigRow {
    pub content_hash: String,
    pub kind: String,
    pub content: String,
}

// ── The bundle ──────────────────────────────────────────────────────────────
pub struct Bundle {
    /// The folder as it was given, which is what the report prints.
    pub dir: PathBuf,
    pub manifest: Manifest,
    pub identity: Identity,
    pub actions: Vec<ActionRow>,
    pub erasures: Vec<ErasureRow>,
    pub events: Vec<EventRow>,
    pub blocks: Vec<BlockRow>,
    pub configs: Vec<ConfigRow>,
    pub snapshots: Vec<SnapshotRow>,
    /// What each file `MANIFEST.json` covers held when [`Bundle::load`] read
    /// it: its SHA-256 and size, `None` when absent. The manifest is held to
    /// these bytes, the ones the rows were parsed from, and no file is
    /// opened twice.
    covered: Vec<(&'static str, Option<(String, u64)>)>,
}

/// Whether one file of the bundle, by a name spec §9 lists, is present, read
/// without following a link (`symlink_metadata`): `false` when absent. A link
/// of any kind, a folder, a device or a FIFO is refused, unopened, and the
/// bundle is then unreadable (spec §9.1). On Windows a junction or a symbolic
/// link is a link, and a cloud placeholder or a compressed file is a regular
/// file, as std reads them.
fn bundle_file_present(dir: &Path, name: &'static str) -> Result<bool, String> {
    match std::fs::symlink_metadata(dir.join(name)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("{name}: {e}")),
        Ok(meta) if !meta.file_type().is_file() => Err(format!(
            "{name} is not a regular file of the bundle folder (a link, a folder, a device or \
             a FIFO): not opened (spec §9.1)"
        )),
        Ok(_) => Ok(true),
    }
}

/// One file of the bundle, read only if [`bundle_file_present`] says it is
/// a regular file: `None` when absent. A file that cannot be read leaves the
/// bundle unreadable.
fn read_bundle_file(dir: &Path, name: &'static str) -> Result<Option<Vec<u8>>, String> {
    if !bundle_file_present(dir, name)? {
        return Ok(None);
    }
    std::fs::read(dir.join(name))
        .map(Some)
        .map_err(|e| format!("{name}: {e}"))
}

fn parse_json<T: for<'de> Deserialize<'de>>(name: &str, bytes: Option<&[u8]>) -> Result<T, String> {
    let bytes = bytes.ok_or_else(|| format!("{name}: absent from the bundle folder"))?;
    serde_json::from_slice(bytes).map_err(|e| format!("parse {name}: {e}"))
}

/// Parse a JSONL file into typed rows. An absent file is treated as empty
/// (the exporter always writes the file, possibly zero-length); the manifest
/// check reports a required one that is missing.
fn parse_jsonl<T: for<'de> Deserialize<'de>>(
    name: &str,
    bytes: Option<&[u8]>,
) -> Result<Vec<T>, String> {
    let Some(bytes) = bytes else {
        return Ok(Vec::new());
    };
    let text = std::str::from_utf8(bytes).map_err(|e| format!("{name}: not UTF-8: {e}"))?;
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let row = serde_json::from_str(line).map_err(|e| format!("{name} line {}: {e}", i + 1))?;
        out.push(row);
    }
    Ok(out)
}

/// Files `pylae chain export` always writes (spec §9), other than
/// `MANIFEST.json` itself.
const REQUIRED_FILES: [&str; 7] = [
    "blocks.jsonl",
    "actions.jsonl",
    "events.jsonl",
    "erasures.jsonl",
    "config_archive.jsonl",
    "identity.json",
    "REPORT.md",
];

/// Files a bundle may lack. `snapshots.jsonl` is absent from bundles
/// exported before it existed (spec §9); when present it is consumed, so it
/// must be covered like any other.
const OPTIONAL_FILES: [&str; 1] = ["snapshots.jsonl"];

/// Whether `dir`, read without following a link, is a folder and not a link
/// to one (spec §9.1). Its trailing separators are dropped first: with them,
/// a POSIX `lstat` resolves the link it was asked not to follow.
fn check_bundle_folder(dir: &Path) -> Result<(), String> {
    let bare: PathBuf = dir.components().collect();
    let meta = std::fs::symlink_metadata(&bare)
        .map_err(|e| format!("cannot read the bundle folder {}: {e}", dir.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "the bundle folder {} is a link (a symbolic link or a junction): not followed \
             (spec §9.1). Pass the folder it points to, or copy it",
            dir.display()
        ));
    }
    if !meta.is_dir() {
        return Err(format!("not a directory: {}", dir.display()));
    }
    Ok(())
}

impl Bundle {
    /// Load and parse a bundle directory. Fails on any read or parse error,
    /// and on a folder, or a file spec §9 lists, that is a link or not a
    /// regular file (spec §9.1). Each file is read once.
    pub fn load(dir: &Path) -> Result<Self, String> {
        check_bundle_folder(dir)?;
        // Every file spec §9 lists is typed before any is opened, so a link
        // leaves the bundle unreadable whichever file it is, `REPORT.md`
        // included. Then each is read, hashed and parsed in turn, and its
        // bytes are let go before the next is read: the bundle is never held
        // twice in memory.
        for name in ["MANIFEST.json"]
            .into_iter()
            .chain(REQUIRED_FILES)
            .chain(OPTIONAL_FILES)
        {
            bundle_file_present(dir, name)?;
        }
        let mut covered: Vec<(&'static str, Option<(String, u64)>)> = Vec::new();
        let mut read = |name: &'static str| -> Result<Option<Vec<u8>>, String> {
            let bytes = read_bundle_file(dir, name)?;
            covered.push((
                name,
                bytes.as_deref().map(|b| (sha256_hex(b), b.len() as u64)),
            ));
            Ok(bytes)
        };
        let manifest = parse_json(
            "MANIFEST.json",
            read_bundle_file(dir, "MANIFEST.json")?.as_deref(),
        )?;
        let identity = parse_json("identity.json", read("identity.json")?.as_deref())?;
        let actions = parse_jsonl("actions.jsonl", read("actions.jsonl")?.as_deref())?;
        let erasures = parse_jsonl("erasures.jsonl", read("erasures.jsonl")?.as_deref())?;
        let events = parse_jsonl("events.jsonl", read("events.jsonl")?.as_deref())?;
        let blocks = parse_jsonl("blocks.jsonl", read("blocks.jsonl")?.as_deref())?;
        let configs = parse_jsonl(
            "config_archive.jsonl",
            read("config_archive.jsonl")?.as_deref(),
        )?;
        // Absent on bundles exported before the file existed. Those carry no
        // `snapshot_hash` either, so the empty vec is the truthful reading; a
        // bundle that DOES commit to a snapshot and ships no row is caught by
        // the verifier, not here.
        let snapshots = parse_jsonl("snapshots.jsonl", read("snapshots.jsonl")?.as_deref())?;
        // Not parsed: only its bytes are held to the manifest.
        read("REPORT.md")?;
        Ok(Self {
            dir: dir.to_path_buf(),
            manifest,
            identity,
            actions,
            erasures,
            events,
            blocks,
            configs,
            snapshots,
            covered,
        })
    }

    /// The SHA-256 and size of a file the manifest covers, as `load` read
    /// it; `None` when the file is absent or `name` is none of them.
    fn covered(&self, name: &str) -> Option<&(String, u64)> {
        self.covered
            .iter()
            .find(|(n, _)| *n == name)
            .and_then(|(_, d)| d.as_ref())
    }

    /// Verify every file listed in `MANIFEST.json` against its recorded
    /// SHA-256 and byte length (spec §9.1), over the bytes `load` read.
    /// An entry may name only one of the files spec §9 lists, other than
    /// `MANIFEST.json`, compared exactly; any other name is a discrepancy and
    /// nothing is opened for it. Returns the list of mismatches.
    pub fn verify_manifest(&self) -> Vec<String> {
        let mut problems = Vec::new();

        // Spec §9: MANIFEST.json covers every other file. A file the
        // verifier consumes but the manifest does not list is outside the
        // digest; a required file that is absent would otherwise be read as
        // empty, and an empty file verifies trivially.
        let listed: std::collections::HashSet<&str> = self
            .manifest
            .files
            .iter()
            .map(|e| e.name.as_str())
            .collect();
        for name in REQUIRED_FILES {
            if !listed.contains(name) {
                problems.push(format!(
                    "{name}: required by spec §9 but not listed in MANIFEST.json"
                ));
            }
        }
        for name in OPTIONAL_FILES {
            if self.covered(name).is_some() && !listed.contains(name) {
                problems.push(format!("{name}: present but not listed in MANIFEST.json"));
            }
        }
        for e in &self.manifest.files {
            // Exactly one of the files spec §9 lists, and the path opened is
            // that file's, never the entry's: nothing a bundle names is
            // opened (spec §9.1).
            let Some(name) = REQUIRED_FILES
                .into_iter()
                .chain(OPTIONAL_FILES)
                .find(|n| *n == e.name)
            else {
                problems.push(format!(
                    "{:?}: an entry naming no file of the bundle that MANIFEST.json covers \
                     (spec §9.1): a discrepancy, not opened",
                    e.name
                ));
                continue;
            };
            match self.covered(name) {
                Some((sha256, bytes)) => {
                    if *bytes != e.bytes {
                        problems.push(format!("{name}: size {bytes} != manifest {}", e.bytes));
                    }
                    if *sha256 != e.sha256 {
                        problems.push(format!("{name}: sha256 mismatch"));
                    }
                }
                None => problems.push(format!(
                    "{name}: listed in MANIFEST.json, and absent from the bundle folder"
                )),
            }
        }
        problems
    }
}
